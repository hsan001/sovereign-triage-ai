"""Safe defusedxml Sysmon and Linux auditd normalizer targeting OCSF v1.10.0."""

from __future__ import annotations

import binascii
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import io
import ntpath
import posixpath
import re
import socket
import struct
from typing import Any

from defusedxml import ElementTree as DET
from defusedxml.common import (
    DTDForbidden,
    DefusedXmlException,
    EntitiesForbidden,
    ExternalReferenceForbidden,
)
from pydantic import ValidationError

from stcai.normalizer.ocsf import (
    OCSF_VERSION,
    DlqRecord,
    OcsfActor,
    OcsfConnectionInfo,
    OcsfDevice,
    OcsfEndpoint,
    OcsfEvent,
    OcsfFile,
    OcsfFileSystemActivity,
    OcsfHash,
    OcsfMetadata,
    OcsfNetworkActivity,
    OcsfOs,
    OcsfProcess,
    OcsfProcessActivity,
    OcsfProduct,
    OcsfUser,
    SeverityId,
)
from stcai.normalizer.sanitization import (
    build_raw_json_envelope,
    compute_sha256_hex,
    sanitize_str_for_pg,
    sanitize_text_for_pg,
    verify_sha256_hex,
)

MAX_XML_BYTES = 256 * 1024
MAX_PAYLOAD_BYTES = 256 * 1024
MAX_XML_DEPTH = 32
MAX_XML_ELEMENTS = 512

_AUDIT_MSG_RE = re.compile(
    r"^(?:node=(?P<node>\S+)\s+)?type=(?P<type>\S+)\s+msg=audit\((?P<epoch>\d+\.\d+):(?P<serial>\d+)\):\s*(?P<body_kv>.*)$"
)
_KV_TOKEN_RE = re.compile(r'(\w+)=("[^"]*"|\S+)')
_HEX_RE = re.compile(r"^[0-9A-Fa-f]+$")
_SYSMON_NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
_PROTO_NUMS = {"icmp": 1, "tcp": 6, "udp": 17}
_SYSCALL_INFO: dict[str, tuple[str, int, int]] = {
    "59": ("execve", 1007, 1),
    "322": ("execveat", 1007, 1),
    "execve": ("execve", 1007, 1),
    "execveat": ("execveat", 1007, 1),
    "101": ("ptrace", 1007, 4),
    "105": ("setuid", 1007, 5),
    "42": ("connect", 4001, 1),
    "connect": ("connect", 4001, 1),
    "2": ("open", 1001, 14),
    "257": ("openat", 1001, 14),
    "87": ("unlink", 1001, 4),
    "263": ("unlinkat", 1001, 4),
    "90": ("chmod", 1001, 6),
}


class _NormalizationError(Exception):
    def __init__(self, error_code: str, detail: str) -> None:
        super().__init__(detail)
        self.error_code = error_code
        self.detail = detail


@dataclass(frozen=True)
class NormalizationResult:
    """Outcome of normalizing one raw frame: either validated OCSF event or DLQ record."""

    source_type: str
    raw_bytes: bytes
    raw_sha256: str
    event: OcsfEvent | None = None
    raw_envelope: dict[str, Any] | None = None
    dlq: DlqRecord | None = None

    @property
    def is_ok(self) -> bool:
        return self.event is not None and self.dlq is None

    @property
    def is_dlq(self) -> bool:
        return self.dlq is not None


def _parse_sysmon_utc(value: str) -> datetime:
    cleaned = value.strip().replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(cleaned)
    except ValueError:
        dt = datetime.strptime(cleaned, "%Y-%m-%d %H:%M:%S.%f")
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _normalize_win_guid(value: str | None) -> str | None:
    if not value:
        return None
    return value.strip().strip("{}").lower() or None


def _extract_sha256_hash(hashes_str: str) -> str | None:
    for part in hashes_str.split(","):
        if part.strip().upper().startswith("SHA256="):
            candidate = part.split("=", 1)[1].strip().lower()
            if re.fullmatch(r"[0-9a-f]{64}", candidate):
                return candidate
    return None


def _safe_parse_xml(raw_bytes: bytes) -> Any:
    """Parse XML with strict defusedxml flags plus streaming depth/element bounds."""
    if len(raw_bytes) > MAX_XML_BYTES:
        raise _NormalizationError("XML_TOO_LARGE", f"XML payload exceeds {MAX_XML_BYTES} bytes")

    depth = 0
    elem_count = 0
    root: Any = None
    try:
        context = DET.iterparse(
            io.BytesIO(raw_bytes),
            events=("start", "end"),
            forbid_dtd=True,
            forbid_entities=True,
            forbid_external=True,
        )
        for event_name, elem in context:
            if event_name == "start":
                if root is None:
                    root = elem
                depth += 1
                elem_count += 1
                if depth > MAX_XML_DEPTH:
                    raise _NormalizationError("XML_DEPTH_EXCEEDED", f"XML depth exceeded {MAX_XML_DEPTH}")
                if elem_count > MAX_XML_ELEMENTS:
                    raise _NormalizationError("XML_ELEMENT_LIMIT", f"XML element count exceeded {MAX_XML_ELEMENTS}")
            else:
                depth = max(0, depth - 1)
    except _NormalizationError:
        raise
    except DTDForbidden as exc:
        raise _NormalizationError("DTD_FORBIDDEN", f"XML DTD rejected: {exc}") from exc
    except EntitiesForbidden as exc:
        raise _NormalizationError("ENTITY_FORBIDDEN", f"XML entity expansion rejected: {exc}") from exc
    except ExternalReferenceForbidden as exc:
        raise _NormalizationError("EXTERNAL_REF_FORBIDDEN", f"XML external reference rejected: {exc}") from exc
    except DefusedXmlException as exc:
        raise _NormalizationError("XML_SECURITY_ERROR", f"Unsafe XML rejected: {exc}") from exc
    except DET.ParseError as exc:
        raise _NormalizationError("XML_PARSE_ERROR", f"Malformed XML: {exc}") from exc
    except RecursionError as exc:
        raise _NormalizationError("XML_DEPTH_EXCEEDED", "XML nesting triggered recursion limit") from exc

    if root is None:
        raise _NormalizationError("XML_PARSE_ERROR", "XML document contained no root element")
    return root


def _decode_audit_value(value: str | None) -> str | None:
    if value is None:
        return None
    val = value.strip()
    if len(val) >= 2 and val.startswith('"') and val.endswith('"'):
        return val[1:-1]
    if len(val) >= 4 and len(val) % 2 == 0 and _HEX_RE.match(val):
        try:
            raw = binascii.unhexlify(val)
            decoded = raw.replace(b"\x00", b" ").decode("utf-8", errors="replace").strip()
            if decoded and all(32 <= ord(ch) < 127 for ch in decoded):
                return decoded
        except (binascii.Error, ValueError):
            return val
    return val


def _decode_sockaddr(saddr_hex: str) -> tuple[str, int]:
    cleaned = saddr_hex.strip().strip('"')
    if len(cleaned) < 16 or not _HEX_RE.match(cleaned):
        raise _NormalizationError("AUDITD_INVALID_SOCKADDR", "Invalid or truncated SOCKADDR hex")
    try:
        raw = binascii.unhexlify(cleaned)
        family = struct.unpack("<H", raw[0:2])[0]
        if family == socket.AF_INET and len(raw) >= 8:
            port = struct.unpack(">H", raw[2:4])[0]
            ip_str = socket.inet_ntop(socket.AF_INET, raw[4:8])
            return ip_str, port
        if family == socket.AF_INET6 and len(raw) >= 24:
            port = struct.unpack(">H", raw[2:4])[0]
            ip_str = socket.inet_ntop(socket.AF_INET6, raw[8:24])
            return ip_str, port
    except (binascii.Error, struct.error, OSError, ValueError) as exc:
        raise _NormalizationError("AUDITD_INVALID_SOCKADDR", f"Failed to decode SOCKADDR: {exc}") from exc
    raise _NormalizationError("AUDITD_INVALID_SOCKADDR", f"Unsupported socket address family: {family}")


class OcsfTelemetryNormalizer:
    """Converts raw Sysmon XML and Linux auditd frames into validated OCSF v1.10.0 events."""

    def __init__(self, default_hostname: str = "unknown-linux.local") -> None:
        self.default_hostname = default_hostname.strip().lower() or "unknown-linux.local"
        self._linux_pid_uid: dict[tuple[str, int], str] = {}
        self._linux_pid_exe: dict[tuple[str, int], str] = {}

    def normalize_raw(
        self,
        raw_bytes: bytes,
        source_type: str,
        stream_id: str | None = None,
        expected_sha256: str | None = None,
    ) -> NormalizationResult:
        """Normalize raw_bytes strictly without crashing; route any failure to a DlqRecord."""
        raw_sha256 = compute_sha256_hex(raw_bytes)
        normalized_source = source_type.strip().lower() or "unknown"

        try:
            if not raw_bytes:
                raise _NormalizationError("EMPTY_PAYLOAD", "Raw telemetry payload is empty")
            if len(raw_bytes) > MAX_PAYLOAD_BYTES:
                raise _NormalizationError("PAYLOAD_TOO_LARGE", f"Payload exceeds {MAX_PAYLOAD_BYTES} bytes")
            if expected_sha256 is not None and not verify_sha256_hex(raw_bytes, expected_sha256):
                raise _NormalizationError("HASH_MISMATCH", "Pre-parse SHA-256 digest does not match raw bytes")
            if b"\x00" in raw_bytes:
                raise _NormalizationError("EMBEDDED_NULL_BYTE", "Raw telemetry contains embedded NUL byte")

            try:
                raw_bytes.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise _NormalizationError("INVALID_UTF8", f"Invalid UTF-8 byte sequence: {exc}") from exc

            if normalized_source == "sysmon":
                event, parsed_fields = self._parse_sysmon_xml(raw_bytes, raw_sha256)
            elif normalized_source == "auditd":
                event, parsed_fields = self._parse_auditd_group(raw_bytes, raw_sha256)
            else:
                raise _NormalizationError("UNSUPPORTED_SOURCE_TYPE", f"Unsupported source_type: {normalized_source!r}")

            envelope = build_raw_json_envelope(
                source_type=normalized_source,
                raw_bytes=raw_bytes,
                raw_sha256=raw_sha256,
                parsed_fields=parsed_fields,
            )
            return NormalizationResult(
                source_type=normalized_source,
                raw_bytes=raw_bytes,
                raw_sha256=raw_sha256,
                event=event,
                raw_envelope=envelope,
            )
        except _NormalizationError as exc:
            return self._to_dlq(normalized_source, stream_id, raw_bytes, raw_sha256, exc.error_code, exc.detail)
        except ValidationError as exc:
            code = f"{normalized_source.upper()}_VALIDATION_ERROR" if normalized_source in ("sysmon", "auditd") else "OCSF_VALIDATION_ERROR"
            return self._to_dlq(normalized_source, stream_id, raw_bytes, raw_sha256, code, str(exc))
        except ValueError as exc:
            return self._to_dlq(normalized_source, stream_id, raw_bytes, raw_sha256, "MALFORMED_PAYLOAD", str(exc))

    def normalize_batch(
        self,
        items: list[tuple[bytes, str, str | None, str | None]],
    ) -> list[NormalizationResult]:
        """Normalize a batch of (raw_bytes, source_type, stream_id, expected_sha256) tuples safely."""
        return [
            self.normalize_raw(raw_bytes, source_type, stream_id=stream_id, expected_sha256=expected_sha256)
            for raw_bytes, source_type, stream_id, expected_sha256 in items
        ]

    @staticmethod
    def _to_dlq(
        source_type: str,
        stream_id: str | None,
        raw_bytes: bytes,
        raw_sha256: str,
        error_code: str,
        error_detail: str,
    ) -> NormalizationResult:
        dlq = DlqRecord(
            source_type=sanitize_str_for_pg(source_type, max_chars=64) or "unknown",
            stream_id=stream_id,
            sha256_hash=raw_sha256,
            raw_payload=sanitize_text_for_pg(raw_bytes),
            raw_bytes=raw_bytes,
            error_code=sanitize_str_for_pg(error_code, max_chars=64) or "NORMALIZATION_ERROR",
            error_detail=sanitize_str_for_pg(error_detail, max_chars=1024) or "Normalization failed",
        )
        return NormalizationResult(
            source_type=dlq.source_type,
            raw_bytes=raw_bytes,
            raw_sha256=raw_sha256,
            dlq=dlq,
        )

    def _parse_sysmon_xml(self, raw_bytes: bytes, raw_sha256: str) -> tuple[OcsfEvent, dict[str, Any]]:
        root = _safe_parse_xml(raw_bytes)
        system_node = root.find("e:System", _SYSMON_NS)
        if system_node is None:
            system_node = root.find("System")
        event_data_node = root.find("e:EventData", _SYSMON_NS)
        if event_data_node is None:
            event_data_node = root.find("EventData")
        if system_node is None or event_data_node is None:
            raise _NormalizationError("SYSMON_INVALID_STRUCTURE", "Missing System or EventData element")

        def _sys_text(tag: str, default: str = "") -> str:
            node = system_node.find(f"e:{tag}", _SYSMON_NS)
            if node is None:
                node = system_node.find(tag)
            return node.text.strip() if (node is not None and node.text) else default

        event_id = _sys_text("EventID")
        if event_id not in ("1", "3", "11"):
            raise _NormalizationError("SYSMON_UNSUPPORTED_EVENT_ID", f"Unsupported Sysmon EventID: {event_id!r}")

        hostname = _sys_text("Computer", "unknown-win.local").lower()
        event_data: dict[str, str] = {}
        for child in event_data_node:
            name = child.attrib.get("Name")
            if name:
                event_data[name] = (child.text or "").strip()

        utc_str = event_data.get("UtcTime", "")
        if not utc_str:
            raise _NormalizationError("SYSMON_INVALID_STRUCTURE", "Sysmon event missing UtcTime")
        event_time = _parse_sysmon_utc(utc_str)
        time_ms = int(event_time.timestamp() * 1000)

        pid = int(event_data.get("ProcessId", "0"))
        image = event_data.get("Image", "") or "unknown.exe"
        proc_name = ntpath.basename(image) or "unknown.exe"
        proc_uid = _normalize_win_guid(event_data.get("ProcessGuid"))
        if not proc_uid:
            proc_uid = hashlib.sha256(f"{hostname}:{pid}:{utc_str}".encode("utf-8")).hexdigest()[:32]

        user_raw = event_data.get("User", "SYSTEM")
        domain, user_name = user_raw.split("\\", 1) if "\\" in user_raw else (None, user_raw)
        user = OcsfUser(name=user_name or "SYSTEM", domain=domain, uid=event_data.get("LogonId"))

        hashes: list[OcsfHash] = []
        sha256_file = _extract_sha256_hash(event_data.get("Hashes", ""))
        if sha256_file:
            hashes.append(OcsfHash(value=sha256_file))

        proc_file = OcsfFile(
            name=proc_name,
            path=image,
            parent_folder=ntpath.dirname(image) or None,
            hashes=hashes,
        )
        process = OcsfProcess(
            uid=proc_uid,
            pid=pid,
            name=proc_name,
            cmd_line=event_data.get("CommandLine") or None,
            file=proc_file,
        )
        device = OcsfDevice(hostname=hostname, os=OcsfOs(type="Windows", type_id=100))
        metadata = OcsfMetadata(
            version=OCSF_VERSION,
            product=OcsfProduct(name="Sysmon", vendor_name="Microsoft"),
            log_name="sysmon",
            log_provider="Microsoft-Windows-Sysmon",
            event_code=event_id,
            original_time=utc_str,
        )

        event: OcsfEvent
        if event_id == "1":
            parent_image = event_data.get("ParentImage") or ""
            parent_uid = _normalize_win_guid(event_data.get("ParentProcessGuid"))
            parent_proc: OcsfProcess | None = None
            if parent_uid or parent_image:
                parent_name = ntpath.basename(parent_image) or "unknown_parent.exe"
                parent_proc = OcsfProcess(
                    uid=parent_uid or hashlib.sha256(f"{hostname}:parent:{proc_uid}".encode("utf-8")).hexdigest()[:32],
                    pid=int(event_data.get("ParentProcessId", "0")),
                    name=parent_name,
                    cmd_line=event_data.get("ParentCommandLine") or None,
                    file=OcsfFile(
                        name=parent_name,
                        path=parent_image or parent_name,
                        parent_folder=ntpath.dirname(parent_image) or None,
                    ),
                )
            cmd_lower = (event_data.get("CommandLine") or "").lower()
            sev: SeverityId = 4 if ("-encodedcommand" in cmd_lower or "winword.exe" in parent_image.lower()) else 1
            event = OcsfProcessActivity(
                activity_id=1,
                type_uid=100701,
                severity_id=sev,
                event_time=event_time,
                time=time_ms,
                raw_sha256=raw_sha256,
                metadata=metadata,
                device=device,
                actor=OcsfActor(user=user, process=parent_proc),
                process=process,
            )
        elif event_id == "3":
            dst_ip = event_data.get("DestinationIp")
            dst_port_raw = event_data.get("DestinationPort")
            if not dst_ip or dst_port_raw is None:
                raise _NormalizationError("SYSMON_INVALID_STRUCTURE", "Sysmon EID 3 missing DestinationIp/Port")
            proto = event_data.get("Protocol", "tcp").strip().lower() or "tcp"
            initiated = event_data.get("Initiated", "true").strip().lower() == "true"
            sev = 4 if (dst_ip.startswith("198.51.100.") or proc_name.lower() == "powershell.exe") else 1
            event = OcsfNetworkActivity(
                activity_id=1,
                type_uid=400101,
                severity_id=sev,
                event_time=event_time,
                time=time_ms,
                raw_sha256=raw_sha256,
                metadata=metadata,
                device=device,
                actor=OcsfActor(user=user, process=process),
                src_endpoint=OcsfEndpoint(
                    ip=event_data.get("SourceIp") or None,
                    port=int(event_data["SourcePort"]) if event_data.get("SourcePort") else None,
                ),
                dst_endpoint=OcsfEndpoint(
                    ip=dst_ip,
                    port=int(dst_port_raw),
                    domain=event_data.get("DestinationHostname") or None,
                ),
                connection_info=OcsfConnectionInfo(
                    protocol_name=proto,
                    protocol_num=_PROTO_NUMS.get(proto),
                    direction_id=2 if initiated else 1,
                ),
            )
        else:
            target = event_data.get("TargetFilename", "").strip()
            if not target:
                raise _NormalizationError("SYSMON_INVALID_STRUCTURE", "Sysmon EID 11 missing TargetFilename")
            sev = 3 if "\\users\\public\\" in target.lower() else 1
            event = OcsfFileSystemActivity(
                activity_id=1,
                type_uid=100101,
                severity_id=sev,
                event_time=event_time,
                time=time_ms,
                raw_sha256=raw_sha256,
                metadata=metadata,
                device=device,
                actor=OcsfActor(user=user, process=process),
                file=OcsfFile(
                    name=ntpath.basename(target) or target,
                    path=target,
                    parent_folder=ntpath.dirname(target) or None,
                ),
            )

        parsed_fields = {"EventID": event_id, "Computer": hostname, "EventData": event_data}
        return event, parsed_fields

    def _parse_auditd_group(self, raw_bytes: bytes, raw_sha256: str) -> tuple[OcsfEvent, dict[str, Any]]:
        lines = [line.strip() for line in raw_bytes.decode("utf-8").splitlines() if line.strip()]
        if not lines:
            raise _NormalizationError("AUDITD_UNPARSEABLE_LINE", "No non-empty auditd lines present")

        records: dict[str, dict[str, str]] = {}
        paths: list[dict[str, str]] = []
        node = self.default_hostname
        epoch_str = ""
        serial_str = ""

        for line in lines:
            match = _AUDIT_MSG_RE.match(line)
            if not match:
                raise _NormalizationError("AUDITD_UNPARSEABLE_LINE", "Line does not match auditd header grammar")
            if match.group("node"):
                node = match.group("node").strip().lower()
            epoch_str = match.group("epoch")
            serial_str = match.group("serial")
            rec_type = match.group("type")
            kv = {m.group(1): m.group(2) for m in _KV_TOKEN_RE.finditer(match.group("body_kv"))}
            if rec_type == "PATH":
                paths.append(kv)
            else:
                records[rec_type] = kv

        syscall_rec = records.get("SYSCALL")
        if syscall_rec is None:
            raise _NormalizationError("AUDITD_MISSING_SYSCALL", "auditd event group missing SYSCALL record")

        raw_syscall = syscall_rec.get("syscall", "").strip()
        if raw_syscall not in _SYSCALL_INFO:
            raise _NormalizationError("AUDITD_UNSUPPORTED_SYSCALL", f"Unsupported syscall: {raw_syscall!r}")

        syscall_name, class_uid, activity_id = _SYSCALL_INFO[raw_syscall]
        pid = int(syscall_rec.get("pid", "0"))
        ppid = int(syscall_rec["ppid"]) if "ppid" in syscall_rec else None
        exe = _decode_audit_value(syscall_rec.get("exe")) or "unknown"
        proc_name = posixpath.basename(exe) or exe

        if class_uid == 1007 or (node, pid) not in self._linux_pid_uid:
            proc_uid = hashlib.sha256(f"{node}:{pid}:{epoch_str}".encode("utf-8")).hexdigest()[:32]
            self._linux_pid_uid[(node, pid)] = proc_uid
            self._linux_pid_exe[(node, pid)] = exe
        else:
            proc_uid = self._linux_pid_uid[(node, pid)]

        cmd_line = self._reconstruct_auditd_cmdline(records)
        uid_str = syscall_rec.get("uid", "0")
        euid_str = syscall_rec.get("euid", uid_str)
        auid_str = syscall_rec.get("auid")
        login_uid = None if auid_str in (None, "4294967295", "unset") else auid_str
        user = OcsfUser(
            name="root" if euid_str == "0" else f"uid_{euid_str}",
            uid=login_uid or euid_str,
            session_id=syscall_rec.get("ses"),
        )
        process = OcsfProcess(
            uid=proc_uid,
            pid=pid,
            name=proc_name,
            cmd_line=cmd_line,
            file=OcsfFile(name=proc_name, path=exe, parent_folder=posixpath.dirname(exe) or None),
        )

        success = syscall_rec.get("success", "yes") == "yes"
        event_time = datetime.fromtimestamp(float(epoch_str), tz=timezone.utc)
        time_ms = int(event_time.timestamp() * 1000)
        device = OcsfDevice(hostname=node, os=OcsfOs(type="Linux", type_id=200))
        metadata = OcsfMetadata(
            version=OCSF_VERSION,
            product=OcsfProduct(name="auditd", vendor_name="Linux"),
            log_name="auditd",
            log_provider="linux-auditd",
            event_code=f"{epoch_str}:{serial_str}",
            original_time=epoch_str,
        )

        elevated = uid_str != "0" and euid_str == "0"
        rule_key = _decode_audit_value(syscall_rec.get("key")) or ""
        sev: SeverityId = 4 if elevated else (3 if rule_key.startswith("sim_") else 1)

        event: OcsfEvent
        if class_uid == 1007:
            parent_proc: OcsfProcess | None = None
            if ppid is not None:
                parent_uid = self._linux_pid_uid.get(
                    (node, ppid),
                    hashlib.sha256(f"{node}:{ppid}:boot".encode("utf-8")).hexdigest()[:32],
                )
                parent_exe = self._linux_pid_exe.get((node, ppid), "unknown")
                parent_name = posixpath.basename(parent_exe) or parent_exe
                parent_proc = OcsfProcess(
                    uid=parent_uid,
                    pid=ppid,
                    name=parent_name,
                    file=OcsfFile(
                        name=parent_name,
                        path=parent_exe,
                        parent_folder=posixpath.dirname(parent_exe) or None,
                    ),
                )
            event = OcsfProcessActivity(
                activity_id=activity_id,  # type: ignore[arg-type]
                type_uid=1007 * 100 + activity_id,
                severity_id=sev,
                status_id=1 if success else 2,
                event_time=event_time,
                time=time_ms,
                raw_sha256=raw_sha256,
                metadata=metadata,
                device=device,
                actor=OcsfActor(user=user, process=parent_proc),
                process=process,
            )
        elif class_uid == 4001:
            saddr_hex = records.get("SOCKADDR", {}).get("saddr", "")
            dst_ip, dst_port = _decode_sockaddr(saddr_hex)
            net_activity = 1 if success else 4
            event = OcsfNetworkActivity(
                activity_id=net_activity,
                type_uid=4001 * 100 + net_activity,
                severity_id=sev,
                status_id=1 if success else 2,
                event_time=event_time,
                time=time_ms,
                raw_sha256=raw_sha256,
                metadata=metadata,
                device=device,
                actor=OcsfActor(user=user, process=process),
                src_endpoint=OcsfEndpoint(),
                dst_endpoint=OcsfEndpoint(ip=dst_ip, port=dst_port),
                connection_info=OcsfConnectionInfo(protocol_name="tcp", protocol_num=6, direction_id=2),
            )
        else:
            if not paths:
                raise _NormalizationError("AUDITD_MISSING_PATH", "File syscall group missing PATH record")
            chosen = next((p for p in paths if p.get("nametype") in ("CREATE", "NORMAL", "DELETE")), paths[-1])
            target = _decode_audit_value(chosen.get("name"))
            if not target:
                raise _NormalizationError("AUDITD_MISSING_PATH", "PATH record missing file name")
            file_act = 1 if chosen.get("nametype") == "CREATE" else activity_id
            event = OcsfFileSystemActivity(
                activity_id=file_act,  # type: ignore[arg-type]
                type_uid=1001 * 100 + file_act,
                severity_id=sev,
                status_id=1 if success else 2,
                event_time=event_time,
                time=time_ms,
                raw_sha256=raw_sha256,
                metadata=metadata,
                device=device,
                actor=OcsfActor(user=user, process=process),
                file=OcsfFile(
                    name=posixpath.basename(target) or target,
                    path=target,
                    parent_folder=posixpath.dirname(target) or None,
                    uid=chosen.get("inode"),
                ),
            )

        parsed_fields = {
            "node": node,
            "syscall": syscall_name,
            "epoch": epoch_str,
            "serial": serial_str,
            "record_types": sorted(records.keys()),
        }
        return event, parsed_fields

    @staticmethod
    def _reconstruct_auditd_cmdline(records: dict[str, dict[str, str]]) -> str | None:
        execve = records.get("EXECVE")
        if execve:
            argc = int(execve.get("argc", "0"))
            parts = [_decode_audit_value(execve.get(f"a{i}")) or "" for i in range(argc) if f"a{i}" in execve]
            if parts:
                return " ".join(parts)
        proctitle = records.get("PROCTITLE", {}).get("proctitle")
        if proctitle:
            return _decode_audit_value(proctitle)
        return None
