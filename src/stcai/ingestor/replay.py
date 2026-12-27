"""Static defensive telemetry replay loader and deterministic benign noise mixer."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
from pathlib import Path
import random
import re
import socket
import struct
from typing import Literal

SourceType = Literal["sysmon", "auditd"]
FrameLabel = Literal["attack_sim", "benign_baseline", "poison_pill"]

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"
DEFAULT_SYSMON_FIXTURE = FIXTURES_DIR / "sysmon_attack_replay.xml"
DEFAULT_AUDITD_FIXTURE = FIXTURES_DIR / "auditd_attack_replay.log"

_XML_EVENT_RE = re.compile(rb"<Event\b[^>]*>.*?</Event>", flags=re.DOTALL)
_AUDIT_HEADER_BYTES_RE = re.compile(
    rb"^(?:node=(?P<node>\S+)\s+)?type=(?P<type>\S+)\s+msg=audit\((?P<epoch>\d+\.\d+):(?P<serial>\d+)\):"
)

_MAX_LINES_PER_AUDIT_GROUP = 64
_BENIGN_WIN_HOSTS = ("win-ws01.corp.local", "win-ws02.corp.local")
_BENIGN_LINUX_HOSTS = ("linux-ws01.corp.local", "linux-ws02.corp.local")
_BENIGN_TEST_NET_IPS = ("203.0.113.10", "203.0.113.25", "192.0.2.15", "192.0.2.40")
_BENIGN_WIN_PROCS = (
    (r"C:\Windows\System32\notepad.exe", "notepad.exe notes.txt"),
    (r"C:\Windows\System32\svchost.exe", "svchost.exe -k netsvcs"),
    (r"C:\Program Files\ExampleBrowser\browser.exe", "browser.exe --headless"),
)
_BENIGN_LINUX_CMDS = (
    ("/usr/bin/cat", ["/usr/bin/cat", "/etc/hostname"]),
    ("/usr/bin/ls", ["/usr/bin/ls", "-la", "/var/log"]),
    ("/usr/bin/date", ["/usr/bin/date", "-u"]),
)


@dataclass(frozen=True)
class RawTelemetryFrame:
    """Verbatim pre-parse telemetry payload paired with its deterministic SHA-256 digest."""

    source_type: SourceType
    raw_bytes: bytes
    raw_sha256: str
    label: FrameLabel
    stream_hint: str | None = None


def compute_raw_sha256(raw_bytes: bytes) -> str:
    """Compute lowercase hexadecimal SHA-256 strictly over unmodified raw bytes."""
    return hashlib.sha256(raw_bytes).hexdigest()


def make_raw_frame(
    source_type: SourceType,
    raw_bytes: bytes,
    label: FrameLabel,
    stream_hint: str | None = None,
) -> RawTelemetryFrame:
    """Construct a RawTelemetryFrame without mutating or decoding raw_bytes."""
    return RawTelemetryFrame(
        source_type=source_type,
        raw_bytes=raw_bytes,
        raw_sha256=compute_raw_sha256(raw_bytes),
        label=label,
        stream_hint=stream_hint,
    )


def load_sysmon_xml_frames(
    fixture_path: Path = DEFAULT_SYSMON_FIXTURE,
    label: FrameLabel = "attack_sim",
) -> list[RawTelemetryFrame]:
    """Extract each raw <Event>...</Event> XML block without altering its inner bytes."""
    content = fixture_path.read_bytes()
    frames = [
        make_raw_frame("sysmon", match.group(0), label=label, stream_hint=fixture_path.name)
        for match in _XML_EVENT_RE.finditer(content)
    ]
    if not frames:
        raise ValueError(f"No Sysmon <Event> blocks found in {fixture_path}")
    return frames


def load_auditd_group_frames(
    fixture_path: Path = DEFAULT_AUDITD_FIXTURE,
    label: FrameLabel = "attack_sim",
) -> list[RawTelemetryFrame]:
    """Group multi-line Linux auditd records by (node, epoch_str, serial_str) verbatim."""
    raw_lines = fixture_path.read_bytes().splitlines()
    groups: dict[tuple[str, str, str], list[bytes]] = {}
    order: list[tuple[str, str, str]] = []
    frames: list[RawTelemetryFrame] = []

    def _flush(key: tuple[str, str, str]) -> None:
        lines = groups.pop(key, None)
        if lines:
            frames.append(
                make_raw_frame("auditd", b"\n".join(lines), label=label, stream_hint=fixture_path.name)
            )

    for line in raw_lines:
        if not line.strip():
            continue
        match = _AUDIT_HEADER_BYTES_RE.match(line)
        if not match:
            frames.append(make_raw_frame("auditd", line, label="poison_pill", stream_hint=fixture_path.name))
            continue
        node = (match.group("node") or b"unknown-linux").decode("ascii", errors="replace").lower()
        epoch_str = match.group("epoch").decode("ascii")
        serial_str = match.group("serial").decode("ascii")
        rec_type = match.group("type")
        key = (node, epoch_str, serial_str)
        if key not in groups:
            groups[key] = []
            order.append(key)
        groups[key].append(line)
        if rec_type == b"EOE" or len(groups[key]) >= _MAX_LINES_PER_AUDIT_GROUP:
            _flush(key)

    for key in order:
        if key in groups:
            _flush(key)

    return frames


def _encode_ipv4_sockaddr(ip_addr: str, port: int) -> str:
    packed = struct.pack("<H", socket.AF_INET) + struct.pack(">H", port) + socket.inet_aton(ip_addr) + b"\x00" * 8
    return packed.hex().upper()


def _build_benign_sysmon_xml(rng: random.Random, idx: int, ts: datetime) -> bytes:
    host = rng.choice(_BENIGN_WIN_HOSTS)
    utc_str = ts.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
    proc_guid = f"{{B0000000-0000-4000-8000-{idx:012x}}}"
    parent_guid = "{B0000000-0000-4000-8000-000000000000}"
    pid = 1000 + idx
    ppid = 600
    eid = (1, 3, 11)[idx % 3]
    image, cmdline = rng.choice(_BENIGN_WIN_PROCS)
    dst_ip = rng.choice(_BENIGN_TEST_NET_IPS)
    src_port = 49152 + (idx % 1000)

    if eid == 1:
        sha256_placeholder = f"{idx:064x}"
        data_xml = (
            f'    <Data Name="UtcTime">{utc_str}</Data>\n'
            f'    <Data Name="ProcessGuid">{proc_guid}</Data>\n'
            f'    <Data Name="ProcessId">{pid}</Data>\n'
            f'    <Data Name="Image">{image}</Data>\n'
            f'    <Data Name="CommandLine">{cmdline}</Data>\n'
            f'    <Data Name="User">CORP\\svc_baseline</Data>\n'
            f'    <Data Name="Hashes">SHA256={sha256_placeholder}</Data>\n'
            f'    <Data Name="ParentProcessGuid">{parent_guid}</Data>\n'
            f'    <Data Name="ParentProcessId">{ppid}</Data>\n'
            f'    <Data Name="ParentImage">C:\\Windows\\explorer.exe</Data>\n'
        )
    elif eid == 3:
        data_xml = (
            f'    <Data Name="UtcTime">{utc_str}</Data>\n'
            f'    <Data Name="ProcessGuid">{proc_guid}</Data>\n'
            f'    <Data Name="ProcessId">{pid}</Data>\n'
            f'    <Data Name="Image">{image}</Data>\n'
            f'    <Data Name="User">CORP\\svc_baseline</Data>\n'
            f'    <Data Name="Protocol">tcp</Data>\n'
            f'    <Data Name="Initiated">true</Data>\n'
            f'    <Data Name="SourceIp">10.20.1.50</Data>\n'
            f'    <Data Name="SourcePort">{src_port}</Data>\n'
            f'    <Data Name="DestinationIp">{dst_ip}</Data>\n'
            f'    <Data Name="DestinationPort">443</Data>\n'
        )
    else:
        data_xml = (
            f'    <Data Name="UtcTime">{utc_str}</Data>\n'
            f'    <Data Name="ProcessGuid">{proc_guid}</Data>\n'
            f'    <Data Name="ProcessId">{pid}</Data>\n'
            f'    <Data Name="Image">{image}</Data>\n'
            f'    <Data Name="User">CORP\\svc_baseline</Data>\n'
            f'    <Data Name="TargetFilename">C:\\Windows\\Temp\\baseline_{idx}.log</Data>\n'
        )

    doc = (
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">\n'
        "  <System>\n"
        '    <Provider Name="Microsoft-Windows-Sysmon" Guid="{5770385F-C22A-43E0-BF4C-06F5698FFBD9}"/>\n'
        f"    <EventID>{eid}</EventID>\n"
        f"    <Computer>{host}</Computer>\n"
        f"    <EventRecordID>{20000 + idx}</EventRecordID>\n"
        "  </System>\n"
        "  <EventData>\n"
        f"{data_xml}"
        "  </EventData>\n"
        "</Event>"
    )
    return doc.encode("utf-8")


def _build_benign_auditd_group(rng: random.Random, idx: int, ts: datetime) -> bytes:
    host = rng.choice(_BENIGN_LINUX_HOSTS)
    epoch_str = f"{ts.timestamp():.3f}"
    serial = 5000 + idx
    pid = 3000 + idx
    kind = idx % 3

    if kind == 0:
        exe, argv = rng.choice(_BENIGN_LINUX_CMDS)
        proctitle = "\x00".join(argv).encode("ascii").hex().upper()
        argc = len(argv)
        args_str = " ".join(f'a{i}="{arg}"' for i, arg in enumerate(argv))
        lines = [
            f'node={host} type=SYSCALL msg=audit({epoch_str}:{serial}): arch=c000003e syscall=59 success=yes exit=0 ppid=1 pid={pid} auid=1000 uid=1000 euid=1000 ses=5 comm="{Path(exe).name}" exe="{exe}" key="baseline_exec"',
            f"node={host} type=EXECVE msg=audit({epoch_str}:{serial}): argc={argc} {args_str}",
            f'node={host} type=CWD msg=audit({epoch_str}:{serial}): cwd="/home/baseline"',
            f"node={host} type=PROCTITLE msg=audit({epoch_str}:{serial}): proctitle={proctitle}",
            f"node={host} type=EOE msg=audit({epoch_str}:{serial}):",
        ]
    elif kind == 1:
        dst_ip = rng.choice(_BENIGN_TEST_NET_IPS)
        saddr_hex = _encode_ipv4_sockaddr(dst_ip, 443)
        lines = [
            f'node={host} type=SYSCALL msg=audit({epoch_str}:{serial}): arch=c000003e syscall=42 success=yes exit=0 ppid=1 pid={pid} auid=1000 uid=1000 euid=1000 ses=5 comm="curl" exe="/usr/bin/curl" key="baseline_net"',
            f"node={host} type=SOCKADDR msg=audit({epoch_str}:{serial}): saddr={saddr_hex}",
            f"node={host} type=EOE msg=audit({epoch_str}:{serial}):",
        ]
    else:
        lines = [
            f'node={host} type=SYSCALL msg=audit({epoch_str}:{serial}): arch=c000003e syscall=257 success=yes exit=3 ppid=1 pid={pid} auid=1000 uid=1000 euid=1000 ses=5 comm="rsyslogd" exe="/usr/sbin/rsyslogd" key="baseline_file"',
            f'node={host} type=PATH msg=audit({epoch_str}:{serial}): item=0 name="/var/log/baseline_{idx}.log" inode={600000 + idx} mode=0100644 ouid=0 ogid=0 nametype=CREATE',
            f"node={host} type=EOE msg=audit({epoch_str}:{serial}):",
        ]

    return "\n".join(lines).encode("utf-8")


def generate_benign_frames(
    count: int = 12,
    seed: int = 42,
    base_time: datetime | None = None,
) -> list[RawTelemetryFrame]:
    """Generate deterministic benign Sysmon XML and Linux auditd frames using an isolated RNG."""
    if count < 0:
        raise ValueError("count must be non-negative")
    rng = random.Random(seed)  # nosec B311
    start = base_time or datetime(2026, 12, 27, 0, 5, 0, tzinfo=timezone.utc)
    frames: list[RawTelemetryFrame] = []

    for idx in range(count):
        ts = start + timedelta(seconds=idx * 5)
        if idx % 2 == 0:
            raw = _build_benign_sysmon_xml(rng, idx, ts)
            frames.append(make_raw_frame("sysmon", raw, label="benign_baseline", stream_hint="synthetic_benign"))
        else:
            raw = _build_benign_auditd_group(rng, idx, ts)
            frames.append(make_raw_frame("auditd", raw, label="benign_baseline", stream_hint="synthetic_benign"))
    return frames


def build_mixed_replay_batch(
    benign_count: int = 12,
    seed: int = 42,
) -> list[RawTelemetryFrame]:
    """Mix static attack-simulation fixtures with deterministic benign background telemetry."""
    attack_frames = load_sysmon_xml_frames() + load_auditd_group_frames()
    benign_frames = generate_benign_frames(count=benign_count, seed=seed)
    mixed = attack_frames + benign_frames
    rng = random.Random(seed)  # nosec B311
    rng.shuffle(mixed)
    return mixed


def build_poison_pill_frames() -> list[RawTelemetryFrame]:
    """Return defensive malformed/adversarial telemetry fixtures for DLQ resilience tests."""
    xxe_payload = (
        b'<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
        b'<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
        b"<System><EventID>1</EventID><Computer>bad.invalid</Computer></System>"
        b'<EventData><Data Name="Image">&xxe;</Data></EventData></Event>'
    )
    truncated_xml = b'<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>1'
    missing_event_data = (
        b'<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
        b"<System><EventID>1</EventID><Computer>win.invalid</Computer></System></Event>"
    )
    unsupported_eid = (
        b'<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
        b"<System><EventID>99</EventID><Computer>win.invalid</Computer></System>"
        b'<EventData><Data Name="UtcTime">2026-12-27 00:00:00.000</Data></EventData></Event>'
    )
    null_byte_xml = (
        b'<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
        b"<System><EventID>1</EventID><Computer>win.invalid</Computer></System>"
        b'<EventData><Data Name="CommandLine">cmd\x00test</Data></EventData></Event>'
    )
    invalid_utf8_auditd = b"node=bad.invalid type=SYSCALL msg=audit(1766794209.000:999): exe=\xff\xfe"
    corrupt_auditd = b"NOT_A_VALID_AUDITD_RECORD"
    missing_syscall_auditd = (
        b'node=bad.invalid type=CWD msg=audit(1766794210.000:998): cwd="/tmp"\n'
        b"node=bad.invalid type=EOE msg=audit(1766794210.000:998):"
    )
    return [
        make_raw_frame("sysmon", xxe_payload, label="poison_pill", stream_hint="xxe_dtd"),
        make_raw_frame("sysmon", truncated_xml, label="poison_pill", stream_hint="truncated_xml"),
        make_raw_frame("sysmon", missing_event_data, label="poison_pill", stream_hint="missing_eventdata"),
        make_raw_frame("sysmon", unsupported_eid, label="poison_pill", stream_hint="unsupported_eid"),
        make_raw_frame("sysmon", null_byte_xml, label="poison_pill", stream_hint="null_byte_xml"),
        make_raw_frame("auditd", invalid_utf8_auditd, label="poison_pill", stream_hint="invalid_utf8"),
        make_raw_frame("auditd", corrupt_auditd, label="poison_pill", stream_hint="corrupt_auditd"),
        make_raw_frame("auditd", missing_syscall_auditd, label="poison_pill", stream_hint="missing_syscall"),
    ]
