"""Phase 2 guardrail tests: replay, Redis Streams, OCSF v1.10.0, DLQ, and live air-gapped E2E."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess  # nosec B404
from typing import Any

import pytest
import yaml

from stcai.ingestor import (
    DLQ_STREAM_KEY,
    RAW_STREAM_KEY,
    RedisStreamConsumer,
    RedisStreamProducer,
    build_mixed_replay_batch,
    build_poison_pill_frames,
    compute_raw_sha256,
    generate_benign_frames,
    load_auditd_group_frames,
    load_sysmon_xml_frames,
    validate_stream_identifier,
)
from stcai.normalizer import (
    OCSF_VERSION,
    OcsfFileSystemActivity,
    OcsfNetworkActivity,
    OcsfProcessActivity,
    OcsfTelemetryNormalizer,
    sanitize_json_value,
    sanitize_text_for_pg,
)
from stcai.storage import (
    ForensicStorageConfig,
    process_stream_batch,
    redact_connection_error,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
COMPOSE_FILE = REPO_ROOT / "docker-compose.yml"
LIVE_PROBE_FILE = REPO_ROOT / "guardrail_tests" / "phase2_live_probe.py"
VERIFY_IMAGE_TAG = "stcai:phase2-verify"
AIRGAP_NETWORK = "sovereign-triage-ai_stcai_airgap"


class _FakeRedis:
    """In-memory minimal Redis Streams stub matching redis-py binary API."""

    def __init__(self) -> None:
        self.streams: dict[str, list[tuple[bytes, dict[bytes, bytes]]]] = {}
        self.groups: dict[tuple[str, str], int] = {}
        self.acked: list[tuple[str, str, bytes]] = []
        self._seq = 0

    def xadd(self, name: str, fields: dict[bytes, bytes], maxlen: int | None = None, approximate: bool = True) -> bytes:
        self._seq += 1
        msg_id = f"1766794200000-{self._seq}".encode("ascii")
        self.streams.setdefault(name, []).append((msg_id, dict(fields)))
        return msg_id

    def xgroup_create(self, name: str, groupname: str, id: str = "0", mkstream: bool = False) -> bool:
        from redis.exceptions import ResponseError

        if (name, groupname) in self.groups:
            raise ResponseError("BUSYGROUP Consumer Group name already exists")
        if mkstream:
            self.streams.setdefault(name, [])
        self.groups[(name, groupname)] = 0
        return True

    def xreadgroup(
        self,
        groupname: str,
        consumername: str,
        streams: dict[str, str],
        count: int = 1,
        block: int | None = None,
    ) -> list[tuple[bytes, list[tuple[bytes, dict[bytes, bytes]]]]]:
        out = []
        for stream_name in streams:
            entries = self.streams.get(stream_name, [])
            offset = self.groups.get((stream_name, groupname), 0)
            batch = entries[offset : offset + count]
            self.groups[(stream_name, groupname)] = offset + len(batch)
            if batch:
                out.append((stream_name.encode("utf-8"), batch))
        return out

    def xack(self, name: str, groupname: str, *ids: str) -> int:
        for msg_id in ids:
            self.acked.append((name, groupname, msg_id.encode("utf-8")))
        return len(ids)


class _FakeRepo:
    def __init__(self) -> None:
        self.valid_hashes: set[str] = set()
        self.dlq_codes: list[str] = []
        self.events: list[tuple[str, str]] = []

    def persist_normalization_result(self, result: Any, stream_id: str) -> Any:
        from stcai.storage import PersistenceReceipt

        if result.is_ok:
            if result.raw_sha256 in self.valid_hashes:
                return PersistenceReceipt(status="duplicate", raw_sha256=result.raw_sha256)
            self.valid_hashes.add(result.raw_sha256)
            self.events.append((stream_id, result.raw_sha256))
            return PersistenceReceipt(status="persisted", raw_event_id=len(self.valid_hashes), raw_sha256=result.raw_sha256)
        assert result.dlq is not None
        self.dlq_codes.append(result.dlq.error_code)
        return PersistenceReceipt(status="dlq", dlq_record_id=len(self.dlq_codes), raw_sha256=result.raw_sha256)


def _run_cmd(cmd: list[str], env: dict[str, str] | None = None, timeout: int = 45) -> subprocess.CompletedProcess[str]:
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
# Static / Unit Guardrails (always run, no Docker required)
# ---------------------------------------------------------------------------


def test_replay_mixer_is_deterministic_and_hashes_verbatim_bytes() -> None:
    batch_a = build_mixed_replay_batch(benign_count=8, seed=1337)
    batch_b = build_mixed_replay_batch(benign_count=8, seed=1337)

    assert len(batch_a) == 14  # 3 Sysmon + 3 auditd + 8 benign
    assert [f.raw_sha256 for f in batch_a] == [f.raw_sha256 for f in batch_b]
    assert [f.raw_bytes for f in batch_a] == [f.raw_bytes for f in batch_b]

    for frame in batch_a:
        assert frame.raw_sha256 == hashlib.sha256(frame.raw_bytes).hexdigest()
        assert len(frame.raw_sha256) == 64

    benign_other = generate_benign_frames(count=4, seed=99)
    assert [f.raw_sha256 for f in benign_other] != [f.raw_sha256 for f in generate_benign_frames(count=4, seed=42)]


def test_ocsf_v1_10_normalization_covers_all_three_classes_and_lineage() -> None:
    normalizer = OcsfTelemetryNormalizer()

    sysmon_frames = load_sysmon_xml_frames()
    sysmon_results = [normalizer.normalize_raw(f.raw_bytes, f.source_type, expected_sha256=f.raw_sha256) for f in sysmon_frames]
    assert all(r.is_ok for r in sysmon_results)

    s_proc, s_net, s_file = [r.event for r in sysmon_results]
    assert isinstance(s_proc, OcsfProcessActivity) and s_proc.type_uid == 100701 and s_proc.ocsf_version == OCSF_VERSION
    assert isinstance(s_net, OcsfNetworkActivity) and s_net.type_uid == 400101 and s_net.dst_endpoint.ip == "198.51.100.42"
    assert isinstance(s_file, OcsfFileSystemActivity) and s_file.type_uid == 100101
    assert s_proc.process.uid == s_net.actor.process.uid == s_file.actor.process.uid  # type: ignore[union-attr]
    assert s_proc.raw_sha256 == sysmon_frames[0].raw_sha256

    auditd_frames = load_auditd_group_frames()
    auditd_results = [normalizer.normalize_raw(f.raw_bytes, f.source_type, expected_sha256=f.raw_sha256) for f in auditd_frames]
    assert all(r.is_ok for r in auditd_results)

    a_proc, a_net, a_file = [r.event for r in auditd_results]
    assert isinstance(a_proc, OcsfProcessActivity) and a_proc.category_uid == 1 and a_proc.class_uid == 1007
    assert a_proc.severity_id == 4  # uid=33 -> euid=0 marker
    assert isinstance(a_net, OcsfNetworkActivity) and a_net.dst_endpoint.ip == "198.51.100.77" and a_net.dst_endpoint.port == 8443
    assert isinstance(a_file, OcsfFileSystemActivity) and a_file.file.path == "/tmp/benign_sim_artifact.txt"
    assert a_proc.process.uid == a_net.actor.process.uid == a_file.actor.process.uid  # type: ignore[union-attr]


def test_poison_pills_xxe_and_null_bytes_route_to_dlq_without_crashing() -> None:
    normalizer = OcsfTelemetryNormalizer()
    poison_frames = build_poison_pill_frames()

    results = [
        normalizer.normalize_raw(f.raw_bytes, f.source_type, stream_id=f"test-{idx}", expected_sha256=f.raw_sha256)
        for idx, f in enumerate(poison_frames)
    ]
    assert all(r.is_dlq and r.dlq is not None for r in results)

    error_codes = {r.dlq.error_code for r in results if r.dlq is not None}
    assert "DTD_FORBIDDEN" in error_codes or "ENTITY_FORBIDDEN" in error_codes
    assert "XML_PARSE_ERROR" in error_codes
    assert "SYSMON_INVALID_STRUCTURE" in error_codes
    assert "SYSMON_UNSUPPORTED_EVENT_ID" in error_codes
    assert "EMBEDDED_NULL_BYTE" in error_codes
    assert "INVALID_UTF8" in error_codes
    assert "AUDITD_UNPARSEABLE_LINE" in error_codes
    assert "AUDITD_MISSING_SYSCALL" in error_codes

    for frame, result in zip(poison_frames, results):
        assert result.dlq is not None
        assert result.dlq.sha256_hash == compute_raw_sha256(frame.raw_bytes)
        assert result.dlq.raw_bytes == frame.raw_bytes
        assert "\x00" not in result.dlq.raw_payload

    # Valid event immediately after poison pills still parses normally.
    good_frame = load_sysmon_xml_frames()[0]
    good_result = normalizer.normalize_raw(good_frame.raw_bytes, "sysmon", expected_sha256=good_frame.raw_sha256)
    assert good_result.is_ok


def test_sanitization_escapes_null_bytes_surrogates_and_redacts_secrets() -> None:
    sanitized_text = sanitize_text_for_pg(b"abc\x00def\xff\xfe")
    assert "\x00" not in sanitized_text
    assert r"\x00" in sanitized_text

    sanitized_json = sanitize_json_value({"\x00": "x\x00y", "s": "\ud800", "nested": [{"k\x00": "v\udfff"}]})
    assert sanitized_json["s"] == r"\ud800"
    assert "\ud800" not in sanitized_json["s"]
    assert sanitized_json["nested"][0][r"k\x00"] == r"v\udfff"
    dumped = json.dumps(sanitized_json, ensure_ascii=True)
    # No unescaped JSON \u0000 or lone surrogate escape sequences remain (Postgres 22P05 safe).
    assert re.search(r"(?<!\\)\\u0000", dumped) is None
    assert re.search(r"(?<!\\)\\ud800", dumped.lower()) is None
    assert re.search(r"(?<!\\)\\udfff", dumped.lower()) is None

    redacted = redact_connection_error(RuntimeError("postgresql://stcai:supersecret@postgres/db password=othersecret"))
    assert "supersecret" not in redacted
    assert "othersecret" not in redacted
    assert "[REDACTED]" in redacted


def test_stream_identifier_validation_and_worker_flow() -> None:
    with pytest.raises(ValueError):
        validate_stream_identifier("bad\r\nstream")

    fake_redis = _FakeRedis()
    producer = RedisStreamProducer(fake_redis, stream_key=RAW_STREAM_KEY, dlq_stream_key=DLQ_STREAM_KEY)
    consumer = RedisStreamConsumer(fake_redis, stream_key=RAW_STREAM_KEY)
    consumer.ensure_group()
    consumer.ensure_group()  # idempotent BUSYGROUP handling

    valid_frame = load_sysmon_xml_frames()[0]
    poison_frame = build_poison_pill_frames()[0]
    producer.publish_raw(valid_frame)
    producer.publish_raw(poison_frame)

    fake_repo = _FakeRepo()
    normalizer = OcsfTelemetryNormalizer()
    stats = process_stream_batch(
        consumer=consumer,
        normalizer=normalizer,
        repository=fake_repo,  # type: ignore[arg-type]
        dlq_producer=producer,
        count=10,
        block_ms=10,
    )
    assert stats.read == 2
    assert stats.persisted == 1
    assert stats.dlq == 1
    assert stats.acked == 2
    assert len(fake_redis.streams[DLQ_STREAM_KEY]) == 1

    # Duplicate replay yields duplicate count without crashing.
    producer.publish_raw(valid_frame)
    dup_stats = process_stream_batch(
        consumer=consumer,
        normalizer=normalizer,
        repository=fake_repo,  # type: ignore[arg-type]
        dlq_producer=producer,
        count=10,
        block_ms=10,
    )
    assert dup_stats.duplicates == 1 and dup_stats.persisted == 0


def test_storage_config_has_no_hardcoded_default_password() -> None:
    cfg = ForensicStorageConfig()
    assert cfg.password == ""
    assert cfg.max_size <= 5


# ---------------------------------------------------------------------------
# Live Air-Gapped Docker E2E Guardrail (inside sovereign-triage-ai_stcai_airgap)
# ---------------------------------------------------------------------------


def test_live_airgapped_redis_to_postgres_e2e() -> None:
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

    probe_mount = f"{LIVE_PROBE_FILE}:/probe/phase2_live_probe.py:ro"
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
            "/probe/phase2_live_probe.py",
        ],
        env=child_env,
        timeout=60,
    )
    assert proc.returncode == 0, f"Air-gapped E2E probe failed (rc={proc.returncode}):\n{proc.stderr[-800:]}"
    summary = json.loads(proc.stdout.strip().splitlines()[-1])
    assert summary["blocked_ops"] == ["UPDATE", "DELETE", "TRUNCATE"]
    assert summary["dlq"] == summary["dlq_stream_len"] == 8
    assert summary["read"] == summary["acked"] == 20
