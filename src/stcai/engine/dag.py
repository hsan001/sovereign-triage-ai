"""Stateful sliding-window PASTE causal DAG engine over OCSF v1.10.0 telemetry."""

from __future__ import annotations

import base64
import binascii
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import ipaddress
import math
import ntpath
import posixpath
import re
from typing import Any

import networkx as nx

from stcai.engine.models import (
    CorrelatedCausalChain,
    EngineConfig,
    EvictionMetrics,
    NodeType,
    PasteDagEdge,
    PasteDagNode,
    PruningMetrics,
    SigmaLevel,
)
from stcai.normalizer.ocsf import (
    OcsfEvent,
    OcsfFileSystemActivity,
    OcsfNetworkActivity,
    OcsfProcessActivity,
)
from stcai.normalizer.sanitization import sanitize_json_value, sanitize_str_for_pg

_OFFICE_PARENTS: frozenset[str] = frozenset(
    {
        "winword.exe",
        "excel.exe",
        "powerpnt.exe",
        "outlook.exe",
        "msaccess.exe",
    }
)
_SCRIPT_INTERPRETERS: frozenset[str] = frozenset(
    {
        "powershell.exe",
        "pwsh.exe",
        "cmd.exe",
        "wscript.exe",
        "cscript.exe",
        "mshta.exe",
        "python3",
        "python",
        "perl",
        "ruby",
        "sh",
        "bash",
        "nc",
        "ncat",
        "socat",
    }
)
_LINUX_INLINE_INTERPRETERS: frozenset[str] = frozenset({"python3", "python", "perl", "ruby"})
_STANDARD_EGRESS_PORTS: frozenset[int] = frozenset({53, 80, 443})
_STAGING_MARKERS_WIN: tuple[str, ...] = ("\\users\\public\\", "\\appdata\\local\\temp\\")
# Detection-only path prefixes matched against telemetry strings (no filesystem writes).
_STAGING_MARKERS_LNX: tuple[str, ...] = (
    "/tmp/",  # nosec B108
    "/dev/shm/",  # nosec B108
    "/var/tmp/",  # nosec B108
)
_PS_ENC_RE = re.compile(r"(?:-enc|-encodedcommand)\s+([A-Za-z0-9+/=]{8,2048})", re.IGNORECASE)
_INLINE_EXEC_RE = re.compile(r"(?:^|\s)-(?:c|e)\s+", re.IGNORECASE)
_SIGMA_LEVEL_BOOST: dict[SigmaLevel, int] = {
    "informational": 10,
    "low": 35,
    "medium": 50,
    "high": 65,
    "critical": 80,
}
_FILE_ACTIVITY_RELATIONS: dict[int, str] = {
    1: "FILE_CREATE",
    2: "FILE_READ",
    3: "FILE_UPDATE",
    4: "FILE_DELETE",
    5: "FILE_RENAME",
    6: "FILE_CHMOD",
    14: "FILE_OPEN",
}
_RELATION_BASE_WEIGHTS: dict[str, float] = {
    "SPAWNED": 1.0,
    "CONNECTED_TO": 0.85,
    "FILE_CREATE": 0.80,
    "FILE_UPDATE": 0.80,
    "FILE_OPEN": 0.75,
    "FILE_DELETE": 0.75,
    "FILE_CHMOD": 0.75,
    "FILE_RENAME": 0.75,
    "FILE_READ": 0.65,
}
_MAX_CMD_SCAN_LEN = 4096
_MAX_DECODED_LEN = 512


@dataclass
class _ActiveProc:
    node_key: str
    uid: str
    exe: str
    first_ts: datetime
    last_ts: datetime
    seen_1007: bool
    generation: int


@dataclass
class _OrphanProc:
    node_key: str
    uid: str
    exe: str
    event_time: datetime
    pid: int


def _normalize_host(hostname: str) -> str:
    return sanitize_str_for_pg(hostname.strip().lower() or "unknown-host", max_chars=255)


def _normalize_utc(ts: datetime) -> datetime:
    if ts.tzinfo is None:
        return ts.replace(tzinfo=timezone.utc)
    return ts.astimezone(timezone.utc)


def _canon_file_key_path(path_value: str, is_windows: bool) -> str:
    cleaned = path_value.strip()
    if is_windows:
        return cleaned.replace("\\", "/").lower()
    return posixpath.normpath(cleaned) if cleaned.startswith("/") else cleaned


def _safe_basename(path_or_name: str, is_windows: bool) -> str:
    cleaned = path_or_name.strip()
    if not cleaned:
        return "unknown"
    if is_windows:
        return ntpath.basename(cleaned).lower()
    return posixpath.basename(cleaned).lower()


def _is_non_private_ip(ip_str: str | None) -> bool:
    if not ip_str:
        return False
    try:
        addr = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return False
    return not (addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_unspecified)


def _decode_powershell_b64(command_line: str | None) -> str | None:
    if not command_line:
        return None
    sample = command_line[:_MAX_CMD_SCAN_LEN]
    lower = sample.lower()
    if "-enc" not in lower and "-encodedcommand" not in lower:
        return None
    match = _PS_ENC_RE.search(sample)
    if not match:
        return None
    token = match.group(1).strip()
    try:
        raw = base64.b64decode(token, validate=False)
    except (binascii.Error, ValueError):
        return None
    if not raw:
        return None
    decoded = raw.decode("utf-16le", errors="replace") if b"\x00" in raw else raw.decode("utf-8", errors="replace")
    cleaned = sanitize_str_for_pg(decoded.strip(), max_chars=_MAX_DECODED_LEN)
    return cleaned or None


def _mermaid_label(text: str) -> str:
    sanitized = sanitize_str_for_pg(text, max_chars=120)
    return (
        sanitized.replace("\\", "/")
        .replace('"', "'")
        .replace("[", "(")
        .replace("]", ")")
        .replace("{", "(")
        .replace("}", ")")
        .replace("\r", " ")
        .replace("\n", " ")
    )


class SlidingWindowPasteEngine:
    """Bounded host-scoped PASTE causal DAG with PID-reuse versioning and cycle breaking."""

    def __init__(self, config: EngineConfig | None = None) -> None:
        self.config = config or EngineConfig()
        self.graph: nx.DiGraph = nx.DiGraph()
        self._node_depth: dict[str, int] = {}
        self._node_last_ts: dict[str, datetime] = {}
        self._host_watermarks: dict[str, datetime] = {}
        self._pid_generation: dict[tuple[str, int], int] = {}
        self._pid_active: dict[tuple[str, int], _ActiveProc] = {}
        self._uid_alias: dict[tuple[str, str], str] = {}
        self._orphan_linux_by_pid: dict[tuple[str, int], list[_OrphanProc]] = {}
        self._edge_records: dict[tuple[str, str, str, int | None, str], PasteDagEdge] = {}
        self._pair_edge_counts: dict[tuple[str, str], int] = {}
        self._dirty_node_keys: set[str] = set()
        self._dirty_edge_keys: set[tuple[str, str, str, int | None, str]] = set()
        self._cycle_counter = 0
        self._cycles_broken = 0
        self._pid_reuse_splits = 0
        self._evicted_nodes_total = 0
        self._evicted_edges_total = 0
        self._evicted_by_time_total = 0
        self._evicted_by_cap_total = 0

    @property
    def cycles_broken(self) -> int:
        return self._cycles_broken

    @property
    def pid_reuse_splits(self) -> int:
        return self._pid_reuse_splits

    def metrics(self) -> EvictionMetrics:
        """Return current sliding-window eviction and DAG integrity metrics."""
        return EvictionMetrics(
            window_seconds=self.config.window_seconds,
            max_nodes=self.config.max_nodes,
            max_edges=self.config.max_edges,
            evicted_nodes=self._evicted_nodes_total,
            evicted_edges=self._evicted_edges_total,
            evicted_by_time=self._evicted_by_time_total,
            evicted_by_cap=self._evicted_by_cap_total,
            active_nodes=self.graph.number_of_nodes(),
            active_edges=len(self._edge_records),
            cycles_broken=self._cycles_broken,
            pid_reuse_splits=self._pid_reuse_splits,
        )

    def ingest_events(
        self,
        events: list[tuple[OcsfEvent, int | None]] | list[OcsfEvent],
        *,
        auto_evict: bool = True,
    ) -> list[str]:
        """Ingest a batch of OCSF v1.10.0 events deterministically by (event_time, class_priority)."""
        normalized: list[tuple[OcsfEvent, int | None]] = []
        for item in events:
            if isinstance(item, tuple):
                normalized.append((item[0], item[1]))
            else:
                normalized.append((item, None))

        priority = {1007: 0, 4001: 1, 1001: 2}
        normalized.sort(key=lambda pair: (_normalize_utc(pair[0].event_time), priority.get(pair[0].class_uid, 9), pair[0].raw_sha256))

        node_keys = [self.add_event(evt, ocsf_event_id=evt_id, auto_evict=False) for evt, evt_id in normalized]
        if auto_evict:
            self.evict_expired()
        return node_keys

    def add_event(
        self,
        event: OcsfEvent,
        *,
        ocsf_event_id: int | None = None,
        auto_evict: bool = True,
    ) -> str:
        """Add one OCSF v1.10.0 event (1007/4001/1001) and return its primary DAG node key."""
        hostname = _normalize_host(event.device.hostname)
        event_time = _normalize_utc(event.event_time)
        is_windows = event.device.os.type == "Windows"

        prev_wm = self._host_watermarks.get(hostname)
        if prev_wm is None or event_time > prev_wm:
            self._host_watermarks[hostname] = event_time

        if isinstance(event, OcsfProcessActivity):
            primary_key = self._ingest_process_event(event, hostname, event_time, is_windows, ocsf_event_id)
        elif isinstance(event, OcsfNetworkActivity):
            primary_key = self._ingest_network_event(event, hostname, event_time, is_windows, ocsf_event_id)
        elif isinstance(event, OcsfFileSystemActivity):
            primary_key = self._ingest_file_event(event, hostname, event_time, is_windows, ocsf_event_id)
        else:
            raise ValueError(f"Unsupported OCSF event class: {type(event).__name__}")

        if auto_evict:
            self.evict_expired()
        return primary_key

    def add_causal_edge_manual(
        self,
        *,
        hostname: str,
        source_node_key: str,
        target_node_key: str,
        relation: str,
        raw_sha256: str,
        event_time: datetime,
        class_uid: int = 1007,
        activity_id: int = 1,
        ocsf_event_id: int | None = None,
    ) -> str:
        """Add a cycle-safe directed edge between existing nodes (used by DAG invariant tests)."""
        norm_host = _normalize_host(hostname)
        ts = _normalize_utc(event_time)
        return self._add_causal_edge_dag_safe(
            hostname=norm_host,
            source_key=source_node_key,
            target_key=target_node_key,
            relation=relation,
            class_uid=class_uid,
            activity_id=activity_id,
            raw_sha256=raw_sha256,
            event_time=ts,
            ocsf_event_id=ocsf_event_id,
        )

    def apply_sigma_match(
        self,
        *,
        node_key: str,
        level: SigmaLevel,
        rule_id: str,
        mitre_tags: tuple[str, ...] | list[str],
    ) -> None:
        """Boost node risk score and attach MITRE ATT&CK v20.2 tags from a Sigma v2 match."""
        if node_key not in self.graph:
            return
        data = self.graph.nodes[node_key]
        boost = _SIGMA_LEVEL_BOOST.get(level, 35)
        data["risk_score"] = min(100, max(int(data.get("risk_score", 0)), boost))
        reasons: list[str] = list(data.get("risk_reasons", ()))
        reason_tag = f"sigma:{rule_id}"
        if reason_tag not in reasons:
            reasons.append(reason_tag)
        data["risk_reasons"] = reasons

        tags: list[str] = list(data.get("mitre_tags", ()))
        for tag in mitre_tags:
            if tag not in tags:
                tags.append(tag)
        data["mitre_tags"] = tags

        rule_ids: list[str] = list(data.get("matched_rule_ids", ()))
        if rule_id not in rule_ids:
            rule_ids.append(rule_id)
        data["matched_rule_ids"] = rule_ids
        self._dirty_node_keys.add(node_key)

    def _ingest_process_event(
        self,
        event: OcsfProcessActivity,
        hostname: str,
        event_time: datetime,
        is_windows: bool,
        ocsf_event_id: int | None,
    ) -> str:
        proc = event.process
        exe = proc.file.path if (proc.file and proc.file.path) else proc.name
        decoded_b64 = _decode_powershell_b64(proc.cmd_line)
        score, reasons = self._score_process_event(event, is_windows, decoded_b64)

        proc_key, gen = self._resolve_proc_node_for_1007(
            hostname=hostname,
            proc_uid=proc.uid,
            pid=proc.pid,
            exe=exe,
            event_time=event_time,
            is_windows=is_windows,
        )
        attrs = {
            "name": sanitize_str_for_pg(proc.name, max_chars=255),
            "exe": sanitize_str_for_pg(exe, max_chars=512),
            "cmd_line": sanitize_str_for_pg(proc.cmd_line or "", max_chars=1024) if proc.cmd_line else None,
            "decoded_cmd_line": decoded_b64,
            "user_name": sanitize_str_for_pg(event.actor.user.name, max_chars=128) if event.actor.user else None,
            "user_uid": sanitize_str_for_pg(event.actor.user.uid, max_chars=64) if (event.actor.user and event.actor.user.uid) else None,
            "os_type": event.device.os.type,
            "severity_id": event.severity_id,
            "is_placeholder": False,
        }
        self._upsert_node(
            node_key=proc_key,
            hostname=hostname,
            node_type="process",
            entity_uid=proc.uid,
            pid=proc.pid,
            generation=gen,
            event_time=event_time,
            ocsf_event_id=ocsf_event_id,
            raw_sha256=event.raw_sha256,
            risk_score=score,
            risk_reasons=reasons,
            attrs=attrs,
        )

        self._pid_active[(hostname, proc.pid)] = _ActiveProc(
            node_key=proc_key,
            uid=proc.uid,
            exe=exe.lower() if is_windows else exe,
            first_ts=event_time,
            last_ts=event_time,
            seen_1007=True,
            generation=gen,
        )

        if not is_windows:
            self._adopt_linux_orphans(hostname, proc.pid, exe, event_time, proc_key)

        if event.actor.process is not None:
            parent = event.actor.process
            parent_exe = parent.file.path if (parent.file and parent.file.path) else parent.name
            parent_key = self._resolve_or_create_actor_node(
                hostname=hostname,
                actor_uid=parent.uid,
                actor_pid=parent.pid,
                actor_name=parent.name,
                actor_exe=parent_exe,
                actor_cmd=parent.cmd_line,
                os_type=event.device.os.type,
                event_time=event_time,
                ocsf_event_id=ocsf_event_id,
                raw_sha256=event.raw_sha256,
                is_windows=is_windows,
                is_parent_stub=True,
            )
            proc_key = self._add_causal_edge_dag_safe(
                hostname=hostname,
                source_key=parent_key,
                target_key=proc_key,
                relation="SPAWNED",
                class_uid=event.class_uid,
                activity_id=event.activity_id,
                raw_sha256=event.raw_sha256,
                event_time=event_time,
                ocsf_event_id=ocsf_event_id,
            )
            # Re-bind active pointer if cycle breaking minted a split node key.
            self._pid_active[(hostname, proc.pid)].node_key = proc_key
            self._uid_alias[(hostname, proc.uid)] = proc_key

        return proc_key

    def _ingest_network_event(
        self,
        event: OcsfNetworkActivity,
        hostname: str,
        event_time: datetime,
        is_windows: bool,
        ocsf_event_id: int | None,
    ) -> str:
        dst_ip = sanitize_str_for_pg((event.dst_endpoint.ip or "unknown").strip(), max_chars=64)
        dst_port = int(event.dst_endpoint.port or 0)
        proto = sanitize_str_for_pg(event.connection_info.protocol_name.strip().lower() or "tcp", max_chars=16)
        net_key = f"net:{hostname}:{dst_ip}:{dst_port}/{proto}"

        score, reasons = self._score_network_event(event, is_windows)
        attrs = {
            "dst_ip": dst_ip,
            "dst_port": dst_port,
            "dst_domain": sanitize_str_for_pg(event.dst_endpoint.domain, max_chars=255) if event.dst_endpoint.domain else None,
            "src_ip": sanitize_str_for_pg(event.src_endpoint.ip, max_chars=64) if event.src_endpoint.ip else None,
            "src_port": event.src_endpoint.port,
            "protocol": proto,
            "direction_id": event.connection_info.direction_id,
            "os_type": event.device.os.type,
            "severity_id": event.severity_id,
        }
        self._upsert_node(
            node_key=net_key,
            hostname=hostname,
            node_type="network",
            entity_uid=f"{dst_ip}:{dst_port}/{proto}",
            pid=None,
            generation=0,
            event_time=event_time,
            ocsf_event_id=ocsf_event_id,
            raw_sha256=event.raw_sha256,
            risk_score=score,
            risk_reasons=reasons,
            attrs=attrs,
        )

        if event.actor.process is not None:
            actor = event.actor.process
            actor_exe = actor.file.path if (actor.file and actor.file.path) else actor.name
            proc_key = self._resolve_or_create_actor_node(
                hostname=hostname,
                actor_uid=actor.uid,
                actor_pid=actor.pid,
                actor_name=actor.name,
                actor_exe=actor_exe,
                actor_cmd=actor.cmd_line,
                os_type=event.device.os.type,
                event_time=event_time,
                ocsf_event_id=ocsf_event_id,
                raw_sha256=event.raw_sha256,
                is_windows=is_windows,
                is_parent_stub=False,
            )
            net_key = self._add_causal_edge_dag_safe(
                hostname=hostname,
                source_key=proc_key,
                target_key=net_key,
                relation="CONNECTED_TO",
                class_uid=event.class_uid,
                activity_id=event.activity_id,
                raw_sha256=event.raw_sha256,
                event_time=event_time,
                ocsf_event_id=ocsf_event_id,
            )
            self._apply_multistage_bonus(proc_key)
        return net_key

    def _ingest_file_event(
        self,
        event: OcsfFileSystemActivity,
        hostname: str,
        event_time: datetime,
        is_windows: bool,
        ocsf_event_id: int | None,
    ) -> str:
        raw_path = event.file.path.strip()
        canon_path = _canon_file_key_path(raw_path, is_windows)
        file_key = f"file:{hostname}:{canon_path}"
        relation = _FILE_ACTIVITY_RELATIONS.get(event.activity_id, "FILE_ACCESS")

        score, reasons = self._score_file_event(event, is_windows)
        attrs = {
            "name": sanitize_str_for_pg(event.file.name, max_chars=255),
            "path": sanitize_str_for_pg(raw_path, max_chars=512),
            "parent_folder": sanitize_str_for_pg(event.file.parent_folder, max_chars=512) if event.file.parent_folder else None,
            "inode": sanitize_str_for_pg(event.file.uid, max_chars=64) if event.file.uid else None,
            "activity_id": event.activity_id,
            "os_type": event.device.os.type,
            "severity_id": event.severity_id,
        }
        self._upsert_node(
            node_key=file_key,
            hostname=hostname,
            node_type="file",
            entity_uid=canon_path[:255],
            pid=None,
            generation=0,
            event_time=event_time,
            ocsf_event_id=ocsf_event_id,
            raw_sha256=event.raw_sha256,
            risk_score=score,
            risk_reasons=reasons,
            attrs=attrs,
        )

        if event.actor.process is not None:
            actor = event.actor.process
            actor_exe = actor.file.path if (actor.file and actor.file.path) else actor.name
            proc_key = self._resolve_or_create_actor_node(
                hostname=hostname,
                actor_uid=actor.uid,
                actor_pid=actor.pid,
                actor_name=actor.name,
                actor_exe=actor_exe,
                actor_cmd=actor.cmd_line,
                os_type=event.device.os.type,
                event_time=event_time,
                ocsf_event_id=ocsf_event_id,
                raw_sha256=event.raw_sha256,
                is_windows=is_windows,
                is_parent_stub=False,
            )
            file_key = self._add_causal_edge_dag_safe(
                hostname=hostname,
                source_key=proc_key,
                target_key=file_key,
                relation=relation,
                class_uid=event.class_uid,
                activity_id=event.activity_id,
                raw_sha256=event.raw_sha256,
                event_time=event_time,
                ocsf_event_id=ocsf_event_id,
            )
            self._apply_multistage_bonus(proc_key)
        return file_key

    def _resolve_proc_node_for_1007(
        self,
        *,
        hostname: str,
        proc_uid: str,
        pid: int,
        exe: str,
        event_time: datetime,
        is_windows: bool,
    ) -> tuple[str, int]:
        aliased = self._uid_alias.get((hostname, proc_uid))
        if aliased is not None and aliased in self.graph:
            existing = self.graph.nodes[aliased]
            return aliased, int(existing.get("generation", 0))

        pid_key = (hostname, pid)
        active = self._pid_active.get(pid_key)
        norm_exe = exe.lower() if is_windows else exe
        if active is not None and active.seen_1007 and active.uid != proc_uid:
            next_gen = self._pid_generation.get(pid_key, active.generation) + 1
            self._pid_generation[pid_key] = next_gen
            self._pid_reuse_splits += 1
            node_key = f"proc:{hostname}:{proc_uid}#v{next_gen}"
            self._uid_alias[(hostname, proc_uid)] = node_key
            return node_key, next_gen

        if active is not None and active.seen_1007 and active.uid == proc_uid and active.exe != norm_exe:
            next_gen = self._pid_generation.get(pid_key, active.generation) + 1
            self._pid_generation[pid_key] = next_gen
            self._pid_reuse_splits += 1
            node_key = f"proc:{hostname}:{proc_uid}#v{next_gen}"
            self._uid_alias[(hostname, proc_uid)] = node_key
            return node_key, next_gen

        gen = self._pid_generation.get(pid_key, 0)
        node_key = f"proc:{hostname}:{proc_uid}" if gen == 0 else f"proc:{hostname}:{proc_uid}#v{gen}"
        self._uid_alias[(hostname, proc_uid)] = node_key
        return node_key, gen

    def _resolve_or_create_actor_node(
        self,
        *,
        hostname: str,
        actor_uid: str,
        actor_pid: int,
        actor_name: str,
        actor_exe: str,
        actor_cmd: str | None,
        os_type: str,
        event_time: datetime,
        ocsf_event_id: int | None,
        raw_sha256: str,
        is_windows: bool,
        is_parent_stub: bool,
    ) -> str:
        aliased = self._uid_alias.get((hostname, actor_uid))
        if aliased is not None and aliased in self.graph:
            return aliased

        # Out-of-order Linux auditd fix: parser.py mints different hashes if 4001/1001 arrive before 1007.
        if not is_windows and not is_parent_stub:
            active = self._pid_active.get((hostname, actor_pid))
            window_delta = timedelta(seconds=self.config.window_seconds)
            if (
                active is not None
                and active.seen_1007
                and active.node_key in self.graph
                and (active.exe == actor_exe or active.exe == "unknown" or actor_exe == "unknown")
                and active.first_ts <= event_time <= active.first_ts + window_delta
            ):
                self._uid_alias[(hostname, actor_uid)] = active.node_key
                node_attrs = self.graph.nodes[active.node_key].setdefault("attributes", {})
                aliases: list[str] = list(node_attrs.get("aliased_uids", []))
                if actor_uid not in aliases and len(aliases) < 16:
                    aliases.append(actor_uid)
                node_attrs["aliased_uids"] = aliases
                self._dirty_node_keys.add(active.node_key)
                return active.node_key

        node_key = f"proc:{hostname}:{actor_uid}"
        self._uid_alias[(hostname, actor_uid)] = node_key
        attrs = {
            "name": sanitize_str_for_pg(actor_name, max_chars=255),
            "exe": sanitize_str_for_pg(actor_exe, max_chars=512),
            "cmd_line": sanitize_str_for_pg(actor_cmd, max_chars=1024) if actor_cmd else None,
            "os_type": os_type,
            "is_placeholder": not is_parent_stub,
        }
        self._upsert_node(
            node_key=node_key,
            hostname=hostname,
            node_type="process",
            entity_uid=actor_uid,
            pid=actor_pid,
            generation=0,
            event_time=event_time,
            ocsf_event_id=ocsf_event_id,
            raw_sha256=raw_sha256,
            risk_score=0,
            risk_reasons=[],
            attrs=attrs,
        )
        if not is_windows and not is_parent_stub:
            self._orphan_linux_by_pid.setdefault((hostname, actor_pid), []).append(
                _OrphanProc(
                    node_key=node_key,
                    uid=actor_uid,
                    exe=actor_exe,
                    event_time=event_time,
                    pid=actor_pid,
                )
            )
        return node_key

    def _adopt_linux_orphans(
        self,
        hostname: str,
        pid: int,
        exe: str,
        exec_time: datetime,
        target_key: str,
    ) -> None:
        pid_key = (hostname, pid)
        orphans = self._orphan_linux_by_pid.get(pid_key)
        if not orphans:
            return
        window_delta = timedelta(seconds=self.config.window_seconds)
        remaining: list[_OrphanProc] = []
        for orphan in orphans:
            if (
                orphan.node_key != target_key
                and orphan.node_key in self.graph
                and (orphan.exe == exe or orphan.exe == "unknown" or exe == "unknown")
                and exec_time <= orphan.event_time <= exec_time + window_delta
                and self.graph.in_degree(orphan.node_key) == 0
            ):
                self._merge_orphan_into_process(hostname, orphan, target_key)
            else:
                remaining.append(orphan)
        if remaining:
            self._orphan_linux_by_pid[pid_key] = remaining
        else:
            self._orphan_linux_by_pid.pop(pid_key, None)

    def _merge_orphan_into_process(self, hostname: str, orphan: _OrphanProc, target_key: str) -> None:
        orphan_data = dict(self.graph.nodes[orphan.node_key])
        target_data = self.graph.nodes[target_key]

        if orphan_data.get("first_event_time") and orphan_data["first_event_time"] < target_data["first_event_time"]:
            target_data["first_event_time"] = orphan_data["first_event_time"]
        if orphan_data.get("last_event_time") and orphan_data["last_event_time"] > target_data["last_event_time"]:
            target_data["last_event_time"] = orphan_data["last_event_time"]
            self._node_last_ts[target_key] = target_data["last_event_time"]

        ev_list: list[str] = list(target_data.get("evidence_sha256s", []))
        for digest in orphan_data.get("evidence_sha256s", []):
            if digest not in ev_list and len(ev_list) < self.config.max_evidence_per_node:
                ev_list.append(digest)
        target_data["evidence_sha256s"] = ev_list

        target_attrs = target_data.setdefault("attributes", {})
        aliases: list[str] = list(target_attrs.get("aliased_uids", []))
        if orphan.uid not in aliases and len(aliases) < 16:
            aliases.append(orphan.uid)
        target_attrs["aliased_uids"] = aliases

        # Move outgoing edge records onto the authoritative 1007 node.
        out_records = [rec for rec in self._edge_records.values() if rec.source_node_key == orphan.node_key]
        for rec in out_records:
            old_ek = (rec.source_node_key, rec.target_node_key, rec.relation, rec.ocsf_event_id, rec.raw_sha256)
            self._remove_edge_record(old_ek)
            self._add_causal_edge_dag_safe(
                hostname=rec.hostname,
                source_key=target_key,
                target_key=rec.target_node_key,
                relation=rec.relation,
                class_uid=rec.class_uid,
                activity_id=rec.activity_id,
                raw_sha256=rec.raw_sha256,
                event_time=rec.event_time,
                ocsf_event_id=rec.ocsf_event_id,
            )

        self._uid_alias[(hostname, orphan.uid)] = target_key
        self._drop_node_only(orphan.node_key)
        self._dirty_node_keys.add(target_key)
        self._apply_multistage_bonus(target_key)

    def _upsert_node(
        self,
        *,
        node_key: str,
        hostname: str,
        node_type: NodeType,
        entity_uid: str | None,
        pid: int | None,
        generation: int,
        event_time: datetime,
        ocsf_event_id: int | None,
        raw_sha256: str,
        risk_score: int,
        risk_reasons: list[str],
        attrs: dict[str, Any],
    ) -> None:
        safe_attrs = sanitize_json_value({k: v for k, v in attrs.items() if v is not None})
        if node_key not in self.graph:
            self.graph.add_node(
                node_key,
                hostname=hostname,
                node_type=node_type,
                entity_uid=entity_uid,
                pid=pid,
                generation=generation,
                cycle_version=0,
                cycle_split_from=None,
                first_event_time=event_time,
                last_event_time=event_time,
                last_ocsf_event_id=ocsf_event_id,
                risk_score=min(100, max(0, risk_score)),
                risk_reasons=list(dict.fromkeys(risk_reasons)),
                evidence_sha256s=[raw_sha256],
                mitre_tags=[],
                matched_rule_ids=[],
                attributes=safe_attrs,
            )
            self._node_depth.setdefault(node_key, 0)
            self._node_last_ts[node_key] = event_time
        else:
            data = self.graph.nodes[node_key]
            if event_time < data["first_event_time"]:
                data["first_event_time"] = event_time
            if event_time >= data["last_event_time"]:
                data["last_event_time"] = event_time
                self._node_last_ts[node_key] = event_time
            if ocsf_event_id is not None:
                prev_id = data.get("last_ocsf_event_id")
                data["last_ocsf_event_id"] = max(prev_id, ocsf_event_id) if prev_id is not None else ocsf_event_id
            data["risk_score"] = min(100, max(int(data.get("risk_score", 0)), risk_score))
            existing_reasons: list[str] = data.setdefault("risk_reasons", [])
            for reason in risk_reasons:
                if reason not in existing_reasons:
                    existing_reasons.append(reason)
            ev_list: list[str] = data.setdefault("evidence_sha256s", [])
            if raw_sha256 not in ev_list and len(ev_list) < self.config.max_evidence_per_node:
                ev_list.append(raw_sha256)
            existing_attrs = data.setdefault("attributes", {})
            for key, val in safe_attrs.items():
                if key == "is_placeholder":
                    if val is False:
                        existing_attrs[key] = False
                elif key not in existing_attrs or existing_attrs[key] in ("", "unknown"):
                    existing_attrs[key] = val
        self._dirty_node_keys.add(node_key)

    def _add_causal_edge_dag_safe(
        self,
        *,
        hostname: str,
        source_key: str,
        target_key: str,
        relation: str,
        class_uid: int,
        activity_id: int,
        raw_sha256: str,
        event_time: datetime,
        ocsf_event_id: int | None,
    ) -> str:
        if source_key not in self.graph or target_key not in self.graph:
            raise ValueError("Source and target nodes must exist in DAG before adding edge")

        src_depth = self._node_depth.setdefault(source_key, 0)
        tgt_depth = self._node_depth.setdefault(target_key, 0)
        is_cycle = False
        if source_key == target_key:
            is_cycle = True
        elif self.graph.out_degree(target_key) > 0 and tgt_depth <= src_depth:
            if nx.has_path(self.graph, target_key, source_key):
                is_cycle = True

        actual_target = target_key
        if is_cycle:
            self._cycles_broken += 1
            self._cycle_counter += 1
            actual_target = f"{target_key}#cycle_{self._cycle_counter}"
            orig = self.graph.nodes[target_key]
            orig_attrs = dict(orig.get("attributes", {}))
            self.graph.add_node(
                actual_target,
                hostname=orig["hostname"],
                node_type=orig["node_type"],
                entity_uid=orig.get("entity_uid"),
                pid=orig.get("pid"),
                generation=int(orig.get("generation", 0)),
                cycle_version=self._cycle_counter,
                cycle_split_from=target_key,
                first_event_time=event_time,
                last_event_time=event_time,
                last_ocsf_event_id=ocsf_event_id,
                risk_score=0,
                risk_reasons=[],
                evidence_sha256s=[raw_sha256],
                mitre_tags=[],
                matched_rule_ids=[],
                attributes=orig_attrs,
            )
            self._node_depth[actual_target] = src_depth + 1
            self._node_last_ts[actual_target] = event_time
            self._dirty_node_keys.add(actual_target)
            if orig["node_type"] == "process" and orig.get("entity_uid"):
                self._uid_alias[(hostname, str(orig["entity_uid"]))] = actual_target
        elif tgt_depth <= src_depth:
            self._node_depth[actual_target] = src_depth + 1
            self._propagate_depths(actual_target)

        src_ts = self.graph.nodes[source_key]["first_event_time"]
        delta_s = max(0.0, (event_time - src_ts).total_seconds())
        base_w = _RELATION_BASE_WEIGHTS.get(relation, 0.70)
        weight = round(max(0.05, min(1.0, base_w * math.exp(-delta_s / self.config.decay_tau_seconds))), 4)

        edge_rec = PasteDagEdge(
            hostname=hostname,
            source_node_key=source_key,
            target_node_key=actual_target,
            relation=relation,
            ocsf_event_id=ocsf_event_id,
            class_uid=class_uid,
            activity_id=activity_id,
            raw_sha256=raw_sha256,
            event_time=event_time,
            weight=weight,
        )
        edge_key = (source_key, actual_target, relation, ocsf_event_id, raw_sha256)
        if edge_key not in self._edge_records:
            self._edge_records[edge_key] = edge_rec
            pair = (source_key, actual_target)
            self._pair_edge_counts[pair] = self._pair_edge_counts.get(pair, 0) + 1
            self._dirty_edge_keys.add(edge_key)

        if not self.graph.has_edge(source_key, actual_target):
            self.graph.add_edge(
                source_key,
                actual_target,
                relation=relation,
                weight=weight,
                event_time=event_time,
                raw_sha256=raw_sha256,
            )
        else:
            edge_data = self.graph.edges[source_key, actual_target]
            if event_time >= edge_data.get("event_time", event_time):
                edge_data["event_time"] = event_time
                edge_data["weight"] = weight
                edge_data["raw_sha256"] = raw_sha256
        return actual_target

    def _propagate_depths(self, root_key: str) -> None:
        queue: deque[str] = deque([root_key])
        while queue:
            current = queue.popleft()
            next_depth = self._node_depth[current] + 1
            for child in self.graph.successors(current):
                if self._node_depth.get(child, 0) < next_depth:
                    self._node_depth[child] = next_depth
                    queue.append(child)

    def _apply_multistage_bonus(self, proc_key: str) -> None:
        if proc_key not in self.graph:
            return
        data = self.graph.nodes[proc_key]
        if int(data.get("risk_score", 0)) <= 0:
            return
        has_net = False
        has_file = False
        for child in self.graph.successors(proc_key):
            ntype = self.graph.nodes[child].get("node_type")
            if ntype == "network":
                has_net = True
            elif ntype == "file":
                has_file = True
        if has_net and has_file:
            reasons: list[str] = data.setdefault("risk_reasons", [])
            if "multistage_egress_and_file_staging" not in reasons:
                reasons.append("multistage_egress_and_file_staging")
                data["risk_score"] = min(100, int(data.get("risk_score", 0)) + 15)
                self._dirty_node_keys.add(proc_key)

    @staticmethod
    def _is_linux_elevated(event: OcsfEvent) -> bool:
        if event.device.os.type != "Linux":
            return False
        if event.severity_id >= 4:
            return True
        user = event.actor.user
        return bool(user is not None and user.name == "root" and user.uid not in (None, "0"))

    def _score_process_event(
        self,
        event: OcsfProcessActivity,
        is_windows: bool,
        decoded_b64: str | None,
    ) -> tuple[int, list[str]]:
        score = 0
        reasons: list[str] = []
        proc_name = _safe_basename(event.process.file.name if event.process.file else event.process.name, is_windows)
        parent_name = ""
        if event.actor.process is not None:
            pfile = event.actor.process.file
            parent_name = _safe_basename(pfile.name if pfile else event.actor.process.name, is_windows)

        if is_windows and parent_name in _OFFICE_PARENTS and proc_name in _SCRIPT_INTERPRETERS:
            score += 50
            reasons.append("office_spawned_interpreter")

        cmd = (event.process.cmd_line or "")[:_MAX_CMD_SCAN_LEN]
        cmd_lower = cmd.lower()
        if decoded_b64 or "-encodedcommand" in cmd_lower or " -enc " in cmd_lower or "-windowstyle hidden" in cmd_lower or "-noprofile" in cmd_lower:
            score += 30
            reasons.append("encoded_or_hidden_powershell")

        if not is_windows and self._is_linux_elevated(event):
            score += 50
            reasons.append("linux_privilege_elevation")

        if not is_windows and proc_name in _LINUX_INLINE_INTERPRETERS and _INLINE_EXEC_RE.search(cmd):
            score += 20
            reasons.append("interpreter_inline_execution")

        return min(100, score), reasons

    def _score_network_event(self, event: OcsfNetworkActivity, is_windows: bool) -> tuple[int, list[str]]:
        score = 0
        reasons: list[str] = []
        actor = event.actor.process
        actor_name = _safe_basename(actor.file.name if (actor and actor.file) else (actor.name if actor else ""), is_windows)

        if event.connection_info.direction_id == 2 and actor_name in _SCRIPT_INTERPRETERS:
            score += 25
            reasons.append("interpreter_outbound_egress")
            dst_port = int(event.dst_endpoint.port or 0)
            if dst_port not in _STANDARD_EGRESS_PORTS and _is_non_private_ip(event.dst_endpoint.ip):
                score += 15
                reasons.append("nonstandard_external_port")

        if not is_windows and self._is_linux_elevated(event) and actor_name in _SCRIPT_INTERPRETERS:
            score += 50
            reasons.append("linux_privilege_elevation")

        return min(100, score), reasons

    def _score_file_event(self, event: OcsfFileSystemActivity, is_windows: bool) -> tuple[int, list[str]]:
        score = 0
        reasons: list[str] = []
        if event.activity_id != 1:
            return 0, reasons
        actor = event.actor.process
        actor_name = _safe_basename(actor.file.name if (actor and actor.file) else (actor.name if actor else ""), is_windows)
        path_lower = event.file.path.lower()
        elevated_linux = self._is_linux_elevated(event)
        markers = _STAGING_MARKERS_WIN if is_windows else _STAGING_MARKERS_LNX
        in_staging = any(marker in path_lower for marker in markers)

        if in_staging and (actor_name in _SCRIPT_INTERPRETERS or elevated_linux):
            score += 30
            reasons.append("suspicious_file_staging")
            if elevated_linux:
                score += 50
                reasons.append("linux_privilege_elevation")

        return min(100, score), reasons

    def _remove_edge_record(self, edge_key: tuple[str, str, str, int | None, str]) -> bool:
        rec = self._edge_records.pop(edge_key, None)
        if rec is None:
            return False
        self._dirty_edge_keys.discard(edge_key)
        pair = (rec.source_node_key, rec.target_node_key)
        remaining = self._pair_edge_counts.get(pair, 1) - 1
        if remaining <= 0:
            self._pair_edge_counts.pop(pair, None)
            if self.graph.has_edge(pair[0], pair[1]):
                self.graph.remove_edge(pair[0], pair[1])
        else:
            self._pair_edge_counts[pair] = remaining
        return True

    def _drop_node_only(self, node_key: str) -> None:
        if node_key in self.graph:
            self.graph.remove_node(node_key)
        self._node_depth.pop(node_key, None)
        self._node_last_ts.pop(node_key, None)
        self._dirty_node_keys.discard(node_key)

    def _evict_node_with_edges(self, node_key: str) -> int:
        incident = [
            ek for ek in self._edge_records
            if ek[0] == node_key or ek[1] == node_key
        ]
        removed_edges = 0
        for ek in incident:
            if self._remove_edge_record(ek):
                removed_edges += 1
        data = self.graph.nodes.get(node_key)
        if data is not None:
            hostname = data.get("hostname")
            pid = data.get("pid")
            uid = data.get("entity_uid")
            if hostname and uid and self._uid_alias.get((hostname, uid)) == node_key:
                self._uid_alias.pop((hostname, uid), None)
            if hostname and pid is not None:
                active = self._pid_active.get((hostname, pid))
                if active is not None and active.node_key == node_key:
                    self._pid_active.pop((hostname, pid), None)
                orphans = self._orphan_linux_by_pid.get((hostname, pid))
                if orphans:
                    kept = [o for o in orphans if o.node_key != node_key]
                    if kept:
                        self._orphan_linux_by_pid[(hostname, pid)] = kept
                    else:
                        self._orphan_linux_by_pid.pop((hostname, pid), None)
        self._drop_node_only(node_key)
        return removed_edges

    def evict_expired(self) -> EvictionMetrics:
        """Enforce per-host window_seconds eviction and hard max_nodes/max_edges caps."""
        window_delta = timedelta(seconds=self.config.window_seconds)
        evicted_nodes = 0
        evicted_edges = 0
        evicted_by_time = 0
        evicted_by_cap = 0

        # 1. Per-host time-watermark edge eviction.
        expired_edges = [
            ek
            for ek, rec in self._edge_records.items()
            if rec.hostname in self._host_watermarks
            and rec.event_time < self._host_watermarks[rec.hostname] - window_delta
        ]
        for ek in expired_edges:
            if self._remove_edge_record(ek):
                evicted_edges += 1
                evicted_by_time += 1

        # 2. Per-host time-watermark node eviction.
        expired_nodes = [
            nk
            for nk, data in self.graph.nodes(data=True)
            if data["hostname"] in self._host_watermarks
            and self._node_last_ts.get(nk, data["last_event_time"]) < self._host_watermarks[data["hostname"]] - window_delta
        ]
        for nk in expired_nodes:
            evicted_edges += self._evict_node_with_edges(nk)
            evicted_nodes += 1
            evicted_by_time += 1

        # 3. Hard edge cap with hysteresis.
        if len(self._edge_records) > self.config.max_edges:
            target_edges = max(1, int(self.config.max_edges * self.config.hysteresis_ratio))
            ordered_edges = sorted(
                self._edge_records.items(),
                key=lambda item: (item[1].event_time, item[0][4]),
            )
            excess_edges = len(ordered_edges) - target_edges
            for ek, _ in ordered_edges[:excess_edges]:
                if self._remove_edge_record(ek):
                    evicted_edges += 1
                    evicted_by_cap += 1

        # 4. Hard node cap with hysteresis.
        if self.graph.number_of_nodes() > self.config.max_nodes:
            target_nodes = max(1, int(self.config.max_nodes * self.config.hysteresis_ratio))
            ordered_nodes = sorted(
                self._node_last_ts.items(),
                key=lambda item: (item[1], item[0]),
            )
            excess_nodes = len(ordered_nodes) - target_nodes
            for nk, _ in ordered_nodes[:excess_nodes]:
                if nk in self.graph:
                    evicted_edges += self._evict_node_with_edges(nk)
                    evicted_nodes += 1
                    evicted_by_cap += 1

        # 5. Bound auxiliary lookup tables when inactive entries accumulate.
        if len(self._uid_alias) > self.config.max_nodes * 2:
            self._uid_alias = {k: v for k, v in self._uid_alias.items() if v in self.graph}
        if len(self._pid_generation) > self.config.max_nodes:
            self._pid_generation = {k: v for k, v in self._pid_generation.items() if k in self._pid_active}
        if len(self._host_watermarks) > self.config.max_nodes:
            live_hosts = {data["hostname"] for _, data in self.graph.nodes(data=True)}
            self._host_watermarks = {h: wm for h, wm in self._host_watermarks.items() if h in live_hosts}

        self._evicted_nodes_total += evicted_nodes
        self._evicted_edges_total += evicted_edges
        self._evicted_by_time_total += evicted_by_time
        self._evicted_by_cap_total += evicted_by_cap
        return self.metrics()

    def snapshot_node(self, node_key: str) -> PasteDagNode:
        """Build an immutable PasteDagNode snapshot for one live DAG node."""
        data = self.graph.nodes[node_key]
        return PasteDagNode(
            node_key=node_key,
            hostname=str(data["hostname"]),
            node_type=data["node_type"],
            entity_uid=data.get("entity_uid"),
            pid=data.get("pid"),
            generation=int(data.get("generation", 0)),
            cycle_version=int(data.get("cycle_version", 0)),
            cycle_split_from=data.get("cycle_split_from"),
            topo_depth=int(self._node_depth.get(node_key, 0)),
            risk_score=int(data.get("risk_score", 0)),
            risk_reasons=tuple(data.get("risk_reasons", ())),
            first_event_time=data["first_event_time"],
            last_event_time=data["last_event_time"],
            last_ocsf_event_id=data.get("last_ocsf_event_id"),
            evidence_sha256s=tuple(data.get("evidence_sha256s", ())),
            mitre_tags=tuple(data.get("mitre_tags", ())),
            attributes=sanitize_json_value(dict(data.get("attributes", {}))),
        )

    def consume_pending_writes(self) -> tuple[list[PasteDagNode], list[PasteDagEdge]]:
        """Return and clear nodes and edges created or updated since the previous flush."""
        nodes = [self.snapshot_node(nk) for nk in sorted(self._dirty_node_keys) if nk in self.graph]
        edges = [
            self._edge_records[ek]
            for ek in sorted(self._dirty_edge_keys, key=lambda key: (self._edge_records[key].event_time, key[0], key[1], key[4]))
            if ek in self._edge_records
        ]
        self._dirty_node_keys.clear()
        self._dirty_edge_keys.clear()
        return nodes, edges

    def _bounded_reachability(self, seed: str, *, reverse: bool) -> set[str]:
        visited: set[str] = {seed}
        frontier: deque[tuple[str, int]] = deque([(seed, 0)])
        while frontier and len(visited) < self.config.max_subgraph_nodes:
            current, depth = frontier.popleft()
            if depth >= self.config.max_subgraph_hops:
                continue
            neighbors = self.graph.predecessors(current) if reverse else self.graph.successors(current)
            for nxt in neighbors:
                if nxt not in visited:
                    visited.add(nxt)
                    frontier.append((nxt, depth + 1))
                    if len(visited) >= self.config.max_subgraph_nodes:
                        break
        return visited

    def prune_benign_noise(self, min_risk_score: int | None = None) -> tuple[nx.DiGraph, PruningMetrics]:
        """Return a non-destructive copy keeping only high-risk seeds plus ancestors/descendants."""
        threshold = self.config.prune_risk_threshold if min_risk_score is None else min_risk_score
        total_before = self.graph.number_of_nodes()
        seed_nodes = {
            nk for nk, data in self.graph.nodes(data=True)
            if int(data.get("risk_score", 0)) >= threshold
        }
        keep_nodes: set[str] = set()
        for seed in sorted(seed_nodes):
            keep_nodes.update(self._bounded_reachability(seed, reverse=True))
            keep_nodes.update(self._bounded_reachability(seed, reverse=False))

        pruned_graph = self.graph.subgraph(keep_nodes).copy()
        retained_after = pruned_graph.number_of_nodes()
        pruned_count = total_before - retained_after
        reduction_pct = round((pruned_count / total_before) * 100.0, 2) if total_before > 0 else 0.0
        metrics = PruningMetrics(
            total_nodes_before=total_before,
            retained_nodes_after=retained_after,
            pruned_nodes_count=pruned_count,
            reduction_percentage=reduction_pct,
            high_signal_seed_count=len(seed_nodes),
            cycles_broken=self._cycles_broken,
        )
        return pruned_graph, metrics

    def extract_correlated_chains(
        self,
        *,
        min_risk_score: int | None = None,
        alert_threshold: int | None = None,
    ) -> list[CorrelatedCausalChain]:
        """Extract host-isolated acyclic correlated chains without mutating the live DAG."""
        prune_thr = self.config.prune_risk_threshold if min_risk_score is None else min_risk_score
        alert_thr = self.config.alert_risk_threshold if alert_threshold is None else alert_threshold
        pruned_graph, prune_metrics = self.prune_benign_noise(min_risk_score=prune_thr)
        if pruned_graph.number_of_nodes() == 0:
            return []
        if not nx.is_directed_acyclic_graph(pruned_graph):
            raise RuntimeError("PASTE provenance graph violated DAG acyclicity invariant")

        chains: list[CorrelatedCausalChain] = []
        for component in nx.weakly_connected_components(pruned_graph):
            sub = pruned_graph.subgraph(component)
            ordered_ids = list(nx.topological_sort(sub))
            node_snapshots = tuple(self.snapshot_node(nk) for nk in ordered_ids)
            comp_set = set(ordered_ids)
            comp_edges = tuple(
                sorted(
                    (rec for rec in self._edge_records.values() if rec.source_node_key in comp_set and rec.target_node_key in comp_set),
                    key=lambda rec: (rec.event_time, rec.source_node_key, rec.target_node_key, rec.raw_sha256),
                )
            )
            roots = [nk for nk in ordered_ids if sub.in_degree(nk) == 0]
            root_key = roots[0] if roots else ordered_ids[0]
            hostname = node_snapshots[0].hostname
            highest_risk = max(n.risk_score for n in node_snapshots)
            verdict = "alert" if highest_risk >= alert_thr else ("suspicious" if highest_risk >= prune_thr else "benign")

            evidence: list[str] = []
            for n in node_snapshots:
                for digest in n.evidence_sha256s:
                    if digest not in evidence:
                        evidence.append(digest)
            for e in comp_edges:
                if e.raw_sha256 not in evidence:
                    evidence.append(e.raw_sha256)

            techniques: set[str] = set()
            tactics: set[str] = set()
            rule_ids: set[str] = set()
            for nk in ordered_ids:
                raw_node = self.graph.nodes[nk]
                for rid in raw_node.get("matched_rule_ids", ()):
                    rule_ids.add(str(rid))
                for tag in raw_node.get("mitre_tags", ()):
                    if tag.startswith("attack.t"):
                        techniques.add(tag[7:].upper())
                    elif tag.startswith("attack."):
                        tactics.add(tag[7:])

            chain_seed = f"{hostname}|{root_key}|{'|'.join(sorted(ordered_ids))}"
            chain_id = hashlib.sha256(chain_seed.encode("utf-8")).hexdigest()
            chains.append(
                CorrelatedCausalChain(
                    chain_id=chain_id,
                    hostname=hostname,
                    root_node_key=root_key,
                    highest_risk_score=highest_risk,
                    verdict_label=verdict,
                    nodes=node_snapshots,
                    edges=comp_edges,
                    evidence_sha256s=tuple(evidence),
                    mitre_techniques=tuple(sorted(techniques)),
                    mitre_tactics=tuple(sorted(tactics)),
                    matched_rule_ids=tuple(sorted(rule_ids)),
                    pruning_metrics=prune_metrics,
                )
            )

        chains.sort(key=lambda c: (-c.highest_risk_score, c.hostname, c.root_node_key))
        return chains

    def to_mermaid(self, graph: nx.DiGraph | None = None) -> str:
        """Render the DAG (or a pruned copy) as a sanitized Mermaid flowchart."""
        target = self.graph if graph is None else graph
        if not nx.is_directed_acyclic_graph(target):
            raise RuntimeError("Cannot export cyclic graph to Mermaid")
        lines = ["graph TD"]
        aliases: dict[str, str] = {}
        for idx, nk in enumerate(nx.topological_sort(target), start=1):
            alias = f"N{idx}"
            aliases[nk] = alias
            data = target.nodes[nk]
            ntype = data.get("node_type", "process")
            risk = int(data.get("risk_score", 0))
            attrs = data.get("attributes", {})
            if ntype == "process":
                label = _mermaid_label(f"{attrs.get('name', 'proc')} PID:{data.get('pid', '?')} Risk:{risk}")
                lines.append(f'    {alias}["{label}"]')
            elif ntype == "network":
                label = _mermaid_label(f"NET {attrs.get('dst_ip', '?')}:{attrs.get('dst_port', '?')}/{attrs.get('protocol', 'tcp')}")
                lines.append(f'    {alias}(("{label}"))')
            else:
                label = _mermaid_label(f"FILE {attrs.get('path', 'file')}")
                lines.append(f'    {alias}[/"{label}"/]')
        for src, dst, edata in target.edges(data=True):
            rel = _mermaid_label(str(edata.get("relation", "LINK")))
            lines.append(f"    {aliases[src]} -->|{rel}| {aliases[dst]}")
        return "\n".join(lines)


__all__ = [
    "SlidingWindowPasteEngine",
]
