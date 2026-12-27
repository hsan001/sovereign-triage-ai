"""Phase 3 guardrail tests: PASTE DAG, PID reuse, eviction, Sigma v2, SPL/KQL, and live E2E."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess  # nosec B404
import time
import tracemalloc

import networkx as nx
import pytest
import yaml

from stcai.engine import (
    ATTACK_VERSION,
    EngineConfig,
    EngineStoreConfig,
    SigmaEngine,
    SlidingWindowPasteEngine,
    create_engine_pool,
    load_builtin_rules,
    parse_sigma_rule,
    redact_engine_error,
    transpile_rule,
    transpile_to_sentinel_kql,
    transpile_to_splunk_spl,
    validate_mitre_attack_tags,
)
from stcai.ingestor import (
    build_mixed_replay_batch,
    generate_benign_frames,
    load_auditd_group_frames,
    load_sysmon_xml_frames,
)
from stcai.normalizer import (
    OCSF_VERSION,
    OcsfActor,
    OcsfConnectionInfo,
    OcsfDevice,
    OcsfEndpoint,
    OcsfEvent,
    OcsfFile,
    OcsfFileSystemActivity,
    OcsfMetadata,
    OcsfNetworkActivity,
    OcsfOs,
    OcsfProcess,
    OcsfProcessActivity,
    OcsfProduct,
    OcsfTelemetryNormalizer,
    OcsfUser,
)
from stcai.storage import ForensicStorageConfig

REPO_ROOT = Path(__file__).resolve().parent.parent
COMPOSE_FILE = REPO_ROOT / "docker-compose.yml"
LIVE_PROBE_FILE = REPO_ROOT / "guardrail_tests" / "phase3_live_probe.py"
VERIFY_IMAGE_TAG = "stcai:phase3-verify"
AIRGAP_NETWORK = "sovereign-triage-ai_stcai_airgap"


def _normalize_frames(frames: list[object]) -> list[OcsfEvent]:
    normalizer = OcsfTelemetryNormalizer()
    events: list[OcsfEvent] = []
    for frame in frames:
        res = normalizer.normalize_raw(
            frame.raw_bytes,  # type: ignore[attr-defined]
            frame.source_type,  # type: ignore[attr-defined]
            expected_sha256=frame.raw_sha256,  # type: ignore[attr-defined]
        )
        assert res.is_ok and res.event is not None, f"Unexpected DLQ: {res.dlq}"
        events.append(res.event)
    return events


def _synthetic_proc_event(
    *,
    hostname: str,
    pid: int,
    uid: str,
    ppid: int,
    parent_uid: str,
    exe: str,
    event_time: datetime,
    cmd_line: str = "app.exe",
    os_type: str = "Windows",
) -> OcsfProcessActivity:
    name = exe.replace("\\", "/").split("/")[-1]
    digest = hashlib.sha256(f"{hostname}|{uid}|{pid}|{event_time.isoformat()}|{exe}".encode("utf-8")).hexdigest()
    return OcsfProcessActivity(
        activity_id=1,
        type_uid=100701,
        severity_id=1,
        event_time=event_time,
        time=int(event_time.timestamp() * 1000),
        raw_sha256=digest,
        metadata=OcsfMetadata(
            version=OCSF_VERSION,
            product=OcsfProduct(name="Sysmon" if os_type == "Windows" else "auditd", vendor_name="Test"),
            log_name="sysmon" if os_type == "Windows" else "auditd",
            log_provider="test-provider",
            event_code="1",
            original_time=event_time.isoformat(),
        ),
        device=OcsfDevice(
            hostname=hostname,
            os=OcsfOs(type="Windows" if os_type == "Windows" else "Linux", type_id=100 if os_type == "Windows" else 200),
        ),
        actor=OcsfActor(
            user=OcsfUser(name="user", uid="1000"),
            process=OcsfProcess(
                uid=parent_uid,
                pid=ppid,
                name="parent",
                file=OcsfFile(name="parent", path="parent"),
            ),
        ),
        process=OcsfProcess(
            uid=uid,
            pid=pid,
            name=name,
            cmd_line=cmd_line,
            file=OcsfFile(name=name, path=exe),
        ),
    )


def _synthetic_net_event(
    *,
    hostname: str,
    actor_uid: str,
    actor_pid: int,
    actor_exe: str,
    dst_ip: str,
    dst_port: int,
    event_time: datetime,
) -> OcsfNetworkActivity:
    name = actor_exe.replace("\\", "/").split("/")[-1]
    digest = hashlib.sha256(f"net|{hostname}|{actor_uid}|{dst_ip}|{dst_port}|{event_time.isoformat()}".encode("utf-8")).hexdigest()
    return OcsfNetworkActivity(
        activity_id=1,
        type_uid=400101,
        severity_id=1,
        event_time=event_time,
        time=int(event_time.timestamp() * 1000),
        raw_sha256=digest,
        metadata=OcsfMetadata(
            version=OCSF_VERSION,
            product=OcsfProduct(name="Sysmon", vendor_name="Microsoft"),
            log_name="sysmon",
            log_provider="test-provider",
            event_code="3",
            original_time=event_time.isoformat(),
        ),
        device=OcsfDevice(hostname=hostname, os=OcsfOs(type="Windows", type_id=100)),
        actor=OcsfActor(
            user=OcsfUser(name="user", uid="1000"),
            process=OcsfProcess(
                uid=actor_uid,
                pid=actor_pid,
                name=name,
                file=OcsfFile(name=name, path=actor_exe),
            ),
        ),
        src_endpoint=OcsfEndpoint(ip="10.0.0.10", port=50000),
        dst_endpoint=OcsfEndpoint(ip=dst_ip, port=dst_port),
        connection_info=OcsfConnectionInfo(protocol_name="tcp", protocol_num=6, direction_id=2),
    )


def _synthetic_file_event(
    *,
    hostname: str,
    actor_uid: str,
    actor_pid: int,
    actor_exe: str,
    file_path: str,
    event_time: datetime,
) -> OcsfFileSystemActivity:
    name = actor_exe.replace("\\", "/").split("/")[-1]
    fname = file_path.replace("\\", "/").split("/")[-1]
    digest = hashlib.sha256(f"file|{hostname}|{actor_uid}|{file_path}|{event_time.isoformat()}".encode("utf-8")).hexdigest()
    return OcsfFileSystemActivity(
        activity_id=1,
        type_uid=100101,
        severity_id=1,
        event_time=event_time,
        time=int(event_time.timestamp() * 1000),
        raw_sha256=digest,
        metadata=OcsfMetadata(
            version=OCSF_VERSION,
            product=OcsfProduct(name="Sysmon", vendor_name="Microsoft"),
            log_name="sysmon",
            log_provider="test-provider",
            event_code="11",
            original_time=event_time.isoformat(),
        ),
        device=OcsfDevice(hostname=hostname, os=OcsfOs(type="Windows", type_id=100)),
        actor=OcsfActor(
            user=OcsfUser(name="user", uid="1000"),
            process=OcsfProcess(
                uid=actor_uid,
                pid=actor_pid,
                name=name,
                file=OcsfFile(name=name, path=actor_exe),
            ),
        ),
        file=OcsfFile(name=fname, path=file_path),
    )


def _run_cmd(cmd: list[str], env: dict[str, str] | None = None, timeout: int = 60) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # nosec B603
        cmd,
        shell=False,
        check=False,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        cwd=REPO_ROOT,
        env=env,
    )


def _compose_dev_defaults() -> dict[str, str]:
    compose = yaml.safe_load(COMPOSE_FILE.read_text(encoding="utf-8"))
    redis_raw = str(compose["services"]["redis"]["environment"]["REDIS_PASSWORD"])
    pg_env = compose["services"]["postgres"]["environment"]

    def _extract_default(expr: str) -> str:
        if ":-" in expr and expr.endswith("}"):
            return expr.split(":-", 1)[1][:-1]
        return expr

    return {
        "REDIS_PASSWORD": _extract_default(redis_raw),
        "POSTGRES_USER": _extract_default(str(pg_env["POSTGRES_USER"])),
        "POSTGRES_PASSWORD": _extract_default(str(pg_env["POSTGRES_PASSWORD"])),
        "POSTGRES_DB": _extract_default(str(pg_env["POSTGRES_DB"])),
    }


def _read_dotenv(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    if not path.is_file():
        return values
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, val = stripped.split("=", 1)
        values[key.strip()] = val.strip().strip('"').strip("'")
    return values


# ---------------------------------------------------------------------------
# Phase 3 Unit & Security Guardrails
# ---------------------------------------------------------------------------


def test_multistage_causal_dag_correlation_and_sha256_continuity() -> None:
    sysmon_frames = load_sysmon_xml_frames()
    auditd_frames = load_auditd_group_frames()
    all_frames = sysmon_frames + auditd_frames
    events = _normalize_frames(all_frames)

    dag = SlidingWindowPasteEngine()
    sigma = SigmaEngine()
    for evt in events:
        node_key = dag.add_event(evt, auto_evict=False)
        for match in sigma.evaluate_event(evt, matched_node_key=node_key, root_node_key=node_key):
            dag.apply_sigma_match(node_key=node_key, level=match.severity, rule_id=match.rule_id, mitre_tags=match.mitre.tags)

    dag.evict_expired()
    assert nx.is_directed_acyclic_graph(dag.graph)

    chains = dag.extract_correlated_chains()
    assert len(chains) == 2

    by_host = {c.hostname: c for c in chains}
    assert "win-soc-lab01.corp.invalid" in by_host
    assert "linux-soc-lab01.corp.invalid" in by_host

    win = by_host["win-soc-lab01.corp.invalid"]
    assert win.verdict_label == "alert"
    win_keys = " ".join(n.node_key for n in win.nodes).lower()
    assert "198.51.100.42:443" in win_keys
    assert "benign_test_artifact.txt" in win_keys
    assert any(n.attributes.get("name", "").lower() == "winword.exe" for n in win.nodes)
    assert any(n.attributes.get("name", "").lower() == "powershell.exe" for n in win.nodes)
    assert {f.raw_sha256 for f in sysmon_frames}.issubset(set(win.evidence_sha256s))

    lnx = by_host["linux-soc-lab01.corp.invalid"]
    assert lnx.verdict_label == "alert"
    lnx_keys = " ".join(n.node_key for n in lnx.nodes).lower()
    assert "198.51.100.77:8443" in lnx_keys
    assert "/tmp/benign_sim_artifact.txt" in lnx_keys
    assert any(n.pid == 1800 for n in lnx.nodes)
    assert any(n.attributes.get("name") == "python3" for n in lnx.nodes)
    assert {f.raw_sha256 for f in auditd_frames}.issubset(set(lnx.evidence_sha256s))

    # Mermaid export remains sanitized and valid.
    mermaid = dag.to_mermaid()
    assert mermaid.startswith("graph TD")


def test_mixed_replay_pruning_and_zero_false_positives_on_benign_baseline() -> None:
    mixed_frames = build_mixed_replay_batch(benign_count=50, seed=42)
    mixed_events = _normalize_frames(mixed_frames)

    dag = SlidingWindowPasteEngine()
    sigma = SigmaEngine()
    dag.ingest_events(mixed_events)
    for evt in mixed_events:
        for match in sigma.evaluate_event(evt):
            # Apply boosts only when event matched a rule.
            host = evt.device.hostname.strip().lower()
            target_key = f"proc:{host}:{evt.process.uid}" if isinstance(evt, OcsfProcessActivity) else None
            if target_key and target_key in dag.graph:
                dag.apply_sigma_match(node_key=target_key, level=match.severity, rule_id=match.rule_id, mitre_tags=match.mitre.tags)

    assert nx.is_directed_acyclic_graph(dag.graph)
    chains = dag.extract_correlated_chains()
    assert {c.hostname for c in chains} == {"win-soc-lab01.corp.invalid", "linux-soc-lab01.corp.invalid"}
    assert chains[0].pruning_metrics.pruned_nodes_count > 40
    assert chains[0].pruning_metrics.reduction_percentage > 75.0

    # Pure benign baseline: 0 alerts, 0 false positives, 0 retained high-signal seeds.
    benign_frames = generate_benign_frames(count=60, seed=42)
    benign_events = _normalize_frames(benign_frames)
    benign_dag = SlidingWindowPasteEngine()
    benign_dag.ingest_events(benign_events)
    benign_matches = [m for evt in benign_events for m in sigma.evaluate_event(evt)]
    assert benign_matches == []
    assert benign_dag.extract_correlated_chains() == []
    max_benign_risk = max(int(d.get("risk_score", 0)) for _, d in benign_dag.graph.nodes(data=True))
    assert max_benign_risk < benign_dag.config.prune_risk_threshold


def test_pid_reuse_versioning_and_temporal_cycle_breaking() -> None:
    t0 = datetime(2026, 12, 28, 0, 0, 0, tzinfo=timezone.utc)
    dag = SlidingWindowPasteEngine()

    e1 = _synthetic_proc_event(
        hostname="win-pid.local",
        pid=4040,
        uid="uid-gen-0",
        ppid=100,
        parent_uid="uid-root",
        exe=r"C:\Windows\System32\notepad.exe",
        event_time=t0,
    )
    e2_reused = _synthetic_proc_event(
        hostname="win-pid.local",
        pid=4040,
        uid="uid-gen-1",
        ppid=200,
        parent_uid="uid-other-parent",
        exe=r"C:\Windows\System32\calc.exe",
        event_time=t0 + timedelta(seconds=10),
    )
    net_gen0 = _synthetic_net_event(
        hostname="win-pid.local",
        actor_uid="uid-gen-0",
        actor_pid=4040,
        actor_exe=r"C:\Windows\System32\notepad.exe",
        dst_ip="203.0.113.10",
        dst_port=443,
        event_time=t0 + timedelta(seconds=5),
    )
    file_gen1 = _synthetic_file_event(
        hostname="win-pid.local",
        actor_uid="uid-gen-1",
        actor_pid=4040,
        actor_exe=r"C:\Windows\System32\calc.exe",
        file_path=r"C:\Windows\Temp\calc.tmp",
        event_time=t0 + timedelta(seconds=12),
    )
    k0 = dag.add_event(e1)
    k1 = dag.add_event(e2_reused)
    dag.add_event(net_gen0)
    dag.add_event(file_gen1)

    assert k0 != k1
    assert "#v1" in k1
    assert dag.pid_reuse_splits == 1
    assert dag.graph.nodes[k0]["generation"] == 0
    assert dag.graph.nodes[k1]["generation"] == 1
    # Lineage must stay strictly separated (no conflation between gen 0 and gen 1).
    assert list(dag.graph.successors(k0)) == ["net:win-pid.local:203.0.113.10:443/tcp"]
    assert list(dag.graph.successors(k1)) == ["file:win-pid.local:c:/windows/temp/calc.tmp"]

    # Force a temporal cycle edge k1 -> parent(k1) and a self-loop k0 -> k0.
    parent_k1 = "proc:win-pid.local:uid-other-parent"
    split_parent = dag.add_causal_edge_manual(
        hostname="win-pid.local",
        source_node_key=k1,
        target_node_key=parent_k1,
        relation="SPAWNED",
        raw_sha256=hashlib.sha256(b"cycle-edge").hexdigest(),
        event_time=t0 + timedelta(seconds=15),
    )
    split_self = dag.add_causal_edge_manual(
        hostname="win-pid.local",
        source_node_key=k0,
        target_node_key=k0,
        relation="SPAWNED",
        raw_sha256=hashlib.sha256(b"self-loop").hexdigest(),
        event_time=t0 + timedelta(seconds=16),
    )
    assert "#cycle_" in split_parent
    assert "#cycle_" in split_self
    assert dag.cycles_broken == 2
    assert nx.is_directed_acyclic_graph(dag.graph)


def test_sliding_window_eviction_and_memory_stress_5000_events() -> None:
    cfg = EngineConfig(window_seconds=600, max_nodes=800, max_edges=1200, hysteresis_ratio=0.90)
    dag = SlidingWindowPasteEngine(config=cfg)
    base_ts = datetime(2026, 12, 28, 0, 0, 0, tzinfo=timezone.utc)

    tracemalloc.start()
    started = time.perf_counter()
    for idx in range(5200):
        host = f"stress-ws-{idx % 4}.corp.local"
        ts = base_ts + timedelta(seconds=idx)
        evt = _synthetic_proc_event(
            hostname=host,
            pid=1000 + (idx % 2000),
            uid=f"stress-uid-{idx}",
            ppid=500,
            parent_uid=f"stress-parent-{idx % 10}",
            exe=r"C:\Windows\System32\notepad.exe",
            event_time=ts,
        )
        dag.add_event(evt, auto_evict=(idx % 100 == 0))
    metrics = dag.evict_expired()
    elapsed = time.perf_counter() - started
    _current, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    assert metrics.active_nodes <= cfg.max_nodes
    assert metrics.active_edges <= cfg.max_edges
    assert metrics.evicted_nodes > 3000
    assert (metrics.evicted_by_time + metrics.evicted_by_cap) > 0
    assert peak_bytes < 512 * 1024 * 1024
    assert peak_bytes < 128 * 1024 * 1024
    assert elapsed < 15.0
    assert len(dag._node_depth) == dag.graph.number_of_nodes()
    assert nx.is_directed_acyclic_graph(dag.graph)


def test_sigma_v2_attack_v20_2_and_injection_safe_spl_kql_transpilation() -> None:
    rules = load_builtin_rules()
    assert len(rules) == 6
    kql_tables = set()
    for rule in rules:
        assert rule.mitre.attack_version == ATTACK_VERSION
        assert len(rule.mitre.tactics) >= 1
        assert len(rule.mitre.techniques) >= 1
        bundle = transpile_rule(rule)
        assert bundle.escaping_verified is True
        assert bundle.mitre_attack_version == "20.2"
        kql_tables.add(bundle.sentinel_table)
        assert "| table " in bundle.splunk_spl
        assert "| where " in bundle.sentinel_kql

    assert kql_tables == {"DeviceProcessEvents", "DeviceNetworkEvents", "DeviceFileEvents", "Syslog"}

    # Invalid ATT&CK tag rejected.
    with pytest.raises(ValueError):
        validate_mitre_attack_tags(["attack.t999"])
    with pytest.raises(ValueError):
        validate_mitre_attack_tags(["attack.not_a_real_tactic"])

    # Safe escaping of quote/backslash/pipe/comment injection attempts in both SPL and KQL.
    evil_yaml = """
title: Injection Escaping Test Rule
id: 3f7d9d1c-8c1b-4c5a-9b2e-1a0f5c4e2b99
status: test
author: sec-test
date: "2026-12-28"
logsource:
  category: process_creation
  product: windows
  service: sysmon
detection:
  sel:
    process.cmd_line|contains:
      - 'foo" OR index=* | delete #'
      - "bar' or 1==1; // let x=externaldata"
      - 'C:\\Users\\Public\\'
  condition: sel
level: low
tags:
  - attack.execution
  - attack.t1059.001
"""
    evil_rule = parse_sigma_rule(evil_yaml)
    spl = transpile_to_splunk_spl(evil_rule)
    kql = transpile_to_sentinel_kql(evil_rule)
    assert '\\"' in spl
    assert "''" in kql
    assert "@'C:\\Users\\Public\\'" in kql
    assert "contains @'" in kql

    # Control chars / duplicate keys / YAML anchors / unallowlisted fields / eval-like conditions rejected.
    with pytest.raises(ValueError):
        parse_sigma_rule(evil_yaml.replace("bar'", r"bar\n'"))
    with pytest.raises(ValueError):
        parse_sigma_rule(evil_yaml.replace("sel:", "bad_key: &a\n    process.cmd_line: x\n  sel:"))
    with pytest.raises(ValueError):
        parse_sigma_rule(
            evil_yaml.replace("condition: sel", "condition: sel\n  extra: 1").replace("sel:", "sel:\n    process.file.name: a\n  sel:")
        )
    with pytest.raises(ValueError):
        parse_sigma_rule(evil_yaml.replace("process.cmd_line|contains:", "evil.injected|contains:"))
    with pytest.raises(ValueError):
        parse_sigma_rule(evil_yaml.replace("condition: sel", "condition: __import__('os')"))
    with pytest.raises(ValueError):
        parse_sigma_rule(evil_yaml.replace("condition: sel", "condition: condition"))

    # EngineStore pool cap and credential redaction checks.
    with pytest.raises(ValueError):
        create_engine_pool(ForensicStorageConfig(max_size=8))
    cfg = EngineStoreConfig()
    assert cfg.consumer_name == "stcai-engine-v2"
    redacted = redact_engine_error(RuntimeError("password='has spaces' token=abc123 Bearer eyJhbGciOi"))
    assert "has spaces" not in redacted
    assert "abc123" not in redacted
    assert "eyJhbGciOi" not in redacted


# ---------------------------------------------------------------------------
# Live Air-Gapped Docker E2E Guardrail
# ---------------------------------------------------------------------------


def test_live_airgapped_postgres_engine_e2e() -> None:
    require_live = os.getenv("STCAI_REQUIRE_LIVE_DOCKER") == "1"

    def _unavailable(reason: str) -> None:
        if require_live:
            pytest.fail(f"Live Docker E2E required (STCAI_REQUIRE_LIVE_DOCKER=1): {reason}")
        pytest.skip(reason)

    docker_bin = shutil.which("docker")
    if docker_bin is None:
        _unavailable("Docker CLI not found in PATH")
        raise AssertionError("unreachable")

    img_check = _run_cmd([docker_bin, "image", "inspect", VERIFY_IMAGE_TAG], timeout=10)
    if img_check.returncode != 0:
        _unavailable(f"Verification image {VERIFY_IMAGE_TAG!r} not built locally")

    net_check = _run_cmd([docker_bin, "network", "inspect", "--format", "{{.Internal}}", AIRGAP_NETWORK], timeout=10)
    if net_check.returncode != 0:
        _unavailable(f"Air-gap network {AIRGAP_NETWORK!r} not active")
    assert net_check.stdout.strip() == "true"

    dotenv = _read_dotenv(REPO_ROOT / ".env")
    defaults = _compose_dev_defaults()
    child_env = os.environ.copy()
    for key, fallback in defaults.items():
        if not child_env.get(key):
            child_env[key] = dotenv.get(key, fallback)

    probe_mount = f"{LIVE_PROBE_FILE}:/probe/phase3_live_probe.py:ro"
    proc = _run_cmd(
        [
            docker_bin,
            "run",
            "--rm",
            "--network",
            AIRGAP_NETWORK,
            "--memory",
            "512m",
            "--memory-swap",
            "512m",
            "--cpus",
            "1.0",
            "--pids-limit",
            "128",
            "--read-only",
            "--tmpfs",
            "/tmp:noexec,nosuid,nodev,size=16m",
            "--security-opt",
            "no-new-privileges:true",
            "--cap-drop",
            "ALL",
            "-e",
            "REDIS_PASSWORD",
            "-e",
            "POSTGRES_USER",
            "-e",
            "POSTGRES_PASSWORD",
            "-e",
            "POSTGRES_DB",
            "-v",
            probe_mount,
            "--entrypoint",
            "python",
            VERIFY_IMAGE_TAG,
            "/probe/phase3_live_probe.py",
        ],
        env=child_env,
        timeout=60,
    )
    assert proc.returncode == 0, f"Air-gapped Phase 3 probe failed (rc={proc.returncode}):\n{proc.stderr[-1200:]}"
    summary = json.loads(proc.stdout.strip().splitlines()[-1])
    assert summary["public_tables"] == ["dlq_records", "ocsf_events", "raw_forensic_events"]
    assert summary["engine_tables"] == ["dag_edges", "dag_nodes", "detection_alerts", "engine_watermarks"]
    assert summary["wheel_rules_count"] == 6
    assert summary["db_nodes"] > 0
    assert summary["db_edges"] > 0
    assert summary["db_alerts"] >= 6
    assert summary["noop_processed"] == 0
    assert summary["restrict_ok"] is True
    assert summary["blocked_ops"] == ["UPDATE", "DELETE", "TRUNCATE"]
    assert summary["peak_rss_mib"] < 512.0
