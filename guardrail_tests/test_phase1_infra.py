"""Phase 1, Step 4 guardrail tests for air-gapped infrastructure and live containers."""

from __future__ import annotations

from decimal import Decimal
import json
import os
from pathlib import Path
import re
import shutil
import subprocess  # nosec B404
from typing import Any

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
COMPOSE_FILE = REPO_ROOT / "docker-compose.yml"
INIT_SQL_FILE = REPO_ROOT / "infra" / "postgres" / "init.sql"
GITIGNORE_FILE = REPO_ROOT / ".gitignore"

AIRGAP_NETWORK = "stcai_airgap"
MIB = 1024 * 1024
REDIS_MEM_LIMIT_BYTES = 256 * MIB
POSTGRES_MEM_LIMIT_BYTES = 512 * MIB
EXPECTED_PUBLIC_TABLES = ["dlq_records", "ocsf_events", "raw_forensic_events"]
EXPECTED_SHA256_COLUMNS = {
    "raw_forensic_events": "sha256_hash",
    "ocsf_events": "raw_sha256",
    "dlq_records": "sha256_hash",
}

_MEM_RE = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*(b|k|kb|kib|m|mb|mib|g|gb|gib)?\s*$", re.IGNORECASE)
_UNIT_MULTIPLIERS = {
    None: 1,
    "b": 1,
    "k": 1024,
    "kb": 1024,
    "kib": 1024,
    "m": 1024**2,
    "mb": 1024**2,
    "mib": 1024**2,
    "g": 1024**3,
    "gb": 1024**3,
    "gib": 1024**3,
}


def _parse_mem_bytes(value: Any) -> int:
    """Parse a Docker Compose memory limit into integer bytes (base-1024)."""
    if isinstance(value, bool):
        raise ValueError(f"Boolean is not a valid memory limit: {value!r}")
    if isinstance(value, (int, float)):
        byte_count = int(value)
        if byte_count <= 0:
            raise ValueError(f"Memory limit must be positive: {value!r}")
        return byte_count
    if isinstance(value, str):
        match = _MEM_RE.match(value)
        if not match:
            raise ValueError(f"Unrecognized memory limit format: {value!r}")
        number = Decimal(match.group(1))
        unit = match.group(2).lower() if match.group(2) else None
        byte_count = int(number * _UNIT_MULTIPLIERS[unit])
        if byte_count <= 0:
            raise ValueError(f"Memory limit must be positive: {value!r}")
        return byte_count
    raise ValueError(f"Unsupported memory limit type: {type(value).__name__}")


def _load_compose() -> dict[str, Any]:
    raw = COMPOSE_FILE.read_text(encoding="utf-8")
    data = yaml.safe_load(raw)
    assert isinstance(data, dict), "docker-compose.yml must parse to a YAML mapping"
    return data


def _strip_sql_comments(sql_text: str) -> str:
    """Strip -- line comments and /* ... */ block comments before static SQL checks."""
    without_block = re.sub(r"/\*.*?\*/", " ", sql_text, flags=re.DOTALL)
    return re.sub(r"--[^\n]*", "", without_block)


def _extract_table_body(clean_sql: str, table_name: str) -> str:
    pattern = re.compile(
        rf"CREATE\s+TABLE\s+IF\s+NOT\s+EXISTS\s+{re.escape(table_name)}\s*\((.*?)\)\s*;",
        flags=re.IGNORECASE | re.DOTALL,
    )
    match = pattern.search(clean_sql)
    assert match is not None, f"Missing idempotent CREATE TABLE IF NOT EXISTS {table_name}"
    return match.group(1)


def _run_docker(docker_bin: str, args: list[str], timeout: int = 15) -> subprocess.CompletedProcess[str]:
    """Run an allowlisted Docker CLI command without shell invocation or env leakage."""
    cmd = [docker_bin, *args]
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
    )


def _docker_inspect_fmt(docker_bin: str, target: str, fmt: str) -> str:
    proc = _run_docker(docker_bin, ["inspect", "--format", fmt, target])
    assert proc.returncode == 0, f"docker inspect failed (rc={proc.returncode}) for format {fmt!r}"
    return proc.stdout.strip()


def _compose_container_id(docker_bin: str, service: str) -> str:
    proc = _run_docker(docker_bin, ["compose", "-f", str(COMPOSE_FILE), "ps", "-q", service])
    assert proc.returncode == 0, f"docker compose ps -q {service} failed (rc={proc.returncode})"
    cid = proc.stdout.strip()
    assert cid, f"Service {service!r} has no running container"
    return cid.splitlines()[0].strip()


@pytest.fixture(scope="module")
def live_docker() -> str:
    """Return resolved Docker binary when live Compose containers are up, else skip/fail."""
    require_live = os.getenv("STCAI_REQUIRE_LIVE_DOCKER") == "1"

    def _unavailable(reason: str) -> None:
        if require_live:
            pytest.fail(f"Live Docker required (STCAI_REQUIRE_LIVE_DOCKER=1): {reason}")
        pytest.skip(reason)

    docker_bin = shutil.which("docker")
    if docker_bin is None:
        _unavailable("Docker CLI not found in PATH")
        raise AssertionError("unreachable")

    try:
        info_proc = _run_docker(docker_bin, ["info", "--format", "{{.ServerVersion}}"], timeout=10)
    except (subprocess.TimeoutExpired, OSError) as exc:
        _unavailable(f"Docker daemon unreachable: {type(exc).__name__}")
        raise AssertionError("unreachable")

    if info_proc.returncode != 0 or not info_proc.stdout.strip():
        _unavailable(f"Docker daemon unavailable (rc={info_proc.returncode})")

    try:
        ps_proc = _run_docker(docker_bin, ["compose", "-f", str(COMPOSE_FILE), "ps", "-q"], timeout=10)
    except (subprocess.TimeoutExpired, OSError) as exc:
        _unavailable(f"docker compose ps failed: {type(exc).__name__}")
        raise AssertionError("unreachable")

    if ps_proc.returncode != 0 or not ps_proc.stdout.strip():
        _unavailable("Compose stack is not running")

    return docker_bin


# ---------------------------------------------------------------------------
# Group A: Static Infrastructure Guardrails (always run)
# ---------------------------------------------------------------------------


def test_compose_airgap_network_is_internal_bridge() -> None:
    compose = _load_compose()
    networks = compose.get("networks")
    assert isinstance(networks, dict) and AIRGAP_NETWORK in networks

    airgap = networks[AIRGAP_NETWORK]
    assert isinstance(airgap, dict)
    assert airgap.get("driver") == "bridge"
    assert airgap.get("internal") is True
    assert not airgap.get("external")

    for name, cfg in networks.items():
        assert isinstance(cfg, dict), f"Network {name!r} must be a mapping"
        assert cfg.get("internal") is True, f"Network {name!r} must enforce internal: true"


@pytest.mark.parametrize(
    ("service_name", "max_mem_bytes"),
    [
        ("redis", REDIS_MEM_LIMIT_BYTES),
        ("postgres", POSTGRES_MEM_LIMIT_BYTES),
    ],
)
def test_compose_service_isolation_and_resource_caps(service_name: str, max_mem_bytes: int) -> None:
    compose = _load_compose()
    services = compose.get("services")
    assert isinstance(services, dict) and service_name in services
    svc = services[service_name]
    assert isinstance(svc, dict)

    assert "ports" not in svc, f"{service_name} must not publish host ports"
    assert "expose" not in svc, f"{service_name} must not declare redundant expose entries"
    assert not svc.get("privileged", False), f"{service_name} must not run privileged"

    for ns_key in ("network_mode", "pid", "ipc", "uts"):
        ns_val = svc.get(ns_key)
        assert ns_val != "host", f"{service_name} must not use host {ns_key}"
        if ns_key == "network_mode" and isinstance(ns_val, str):
            assert not ns_val.startswith("container:"), f"{service_name} must not share another container network"

    svc_networks = svc.get("networks")
    if isinstance(svc_networks, list):
        assert svc_networks == [AIRGAP_NETWORK]
    elif isinstance(svc_networks, dict):
        assert list(svc_networks.keys()) == [AIRGAP_NETWORK]
    else:
        raise AssertionError(f"{service_name}.networks must be a list or mapping")

    mem_bytes = _parse_mem_bytes(svc.get("mem_limit"))
    memswap_bytes = _parse_mem_bytes(svc.get("memswap_limit"))
    assert mem_bytes <= max_mem_bytes, f"{service_name} mem_limit {mem_bytes} exceeds {max_mem_bytes}"
    assert memswap_bytes <= max_mem_bytes, f"{service_name} memswap_limit {memswap_bytes} exceeds {max_mem_bytes}"

    security_opt = svc.get("security_opt", [])
    assert isinstance(security_opt, list) and "no-new-privileges:true" in security_opt

    cap_drop = svc.get("cap_drop", [])
    assert isinstance(cap_drop, list) and "ALL" in cap_drop

    healthcheck = svc.get("healthcheck")
    assert isinstance(healthcheck, dict) and healthcheck.get("test")

    for vol in svc.get("volumes", []):
        if isinstance(vol, str):
            assert "docker.sock" not in vol
            host_part = vol.split(":", 1)[0]
            assert ".." not in Path(host_part).parts


def test_compose_redis_credential_and_readonly_hardening() -> None:
    compose = _load_compose()
    redis_svc = compose["services"]["redis"]

    assert redis_svc.get("read_only") is True
    assert redis_svc.get("user") == "999:1000"

    command_str = " ".join(str(part) for part in redis_svc.get("command", []))
    assert "--appendonly yes" in command_str
    assert "--maxmemory-policy noeviction" in command_str
    assert "${REDIS_PASSWORD" not in command_str, "Redis command must reference $$REDIS_PASSWORD, not host interpolation"
    assert "$$REDIS_PASSWORD" in command_str

    hc_test = redis_svc["healthcheck"]["test"]
    hc_str = " ".join(str(part) for part in hc_test) if isinstance(hc_test, list) else str(hc_test)
    assert " -a " not in hc_str and "--password" not in hc_str
    assert "REDISCLI_AUTH" in hc_str


def test_init_sql_idempotent_forensic_schema() -> None:
    raw_bytes = INIT_SQL_FILE.read_bytes()
    assert not raw_bytes.startswith(b"\xef\xbb\xbf"), "init.sql must not contain a UTF-8 BOM"
    sql_text = raw_bytes.decode("utf-8")

    assert re.search(r"(?m)^\s*\\", sql_text) is None, "init.sql must be pure SQL (no psql meta-commands)"

    clean_sql = _strip_sql_comments(sql_text)

    # Every CREATE TABLE / CREATE INDEX must be idempotent.
    all_create_tables = re.findall(r"\bCREATE\s+TABLE\b", clean_sql, flags=re.IGNORECASE)
    idempotent_tables = re.findall(r"\bCREATE\s+TABLE\s+IF\s+NOT\s+EXISTS\b", clean_sql, flags=re.IGNORECASE)
    assert len(all_create_tables) == len(idempotent_tables) == len(EXPECTED_SHA256_COLUMNS)

    all_create_indexes = re.findall(r"\bCREATE\s+INDEX\b", clean_sql, flags=re.IGNORECASE)
    idempotent_indexes = re.findall(r"\bCREATE\s+INDEX\s+IF\s+NOT\s+EXISTS\b", clean_sql, flags=re.IGNORECASE)
    assert len(all_create_indexes) == len(idempotent_indexes) > 0

    for table_name, sha_col in EXPECTED_SHA256_COLUMNS.items():
        body = _extract_table_body(clean_sql, table_name)
        assert re.search(rf"\b{re.escape(sha_col)}\s+CHAR\(64\)\s+NOT\s+NULL", body, flags=re.IGNORECASE), (
            f"{table_name} missing required SHA-256 column {sha_col}"
        )
        assert "^[0-9a-f]{64}$" in body, f"{table_name} missing lowercase 64-hex SHA-256 CHECK constraint"

    assert re.search(r"\bON\s+DELETE\s+RESTRICT\b", clean_sql, flags=re.IGNORECASE)
    assert re.search(r"\bON\s+DELETE\s+(CASCADE|SET\s+NULL)\b", clean_sql, flags=re.IGNORECASE) is None
    assert re.search(r"\bREVOKE\s+CREATE\s+ON\s+SCHEMA\s+public\s+FROM\s+PUBLIC\b", clean_sql, flags=re.IGNORECASE)

    for forbidden in (
        r"\bDROP\b",
        r"\bTRUNCATE\b",
        r"\bDELETE\s+FROM\b",
        r"\bALTER\s+SYSTEM\b",
        r"\bCOPY\b.*\bPROGRAM\b",
        r"\bGRANT\b.*\bTO\s+PUBLIC\b",
        r"\bSUPERUSER\b",
        r"\bEXECUTE\b",
    ):
        assert re.search(forbidden, clean_sql, flags=re.IGNORECASE) is None, f"Forbidden SQL pattern: {forbidden}"


def test_gitignore_excludes_local_env_secrets() -> None:
    lines = {line.strip() for line in GITIGNORE_FILE.read_text(encoding="utf-8").splitlines()}
    assert ".env" in lines
    assert ".env.*" in lines
    assert "!.env.example" in lines


# ---------------------------------------------------------------------------
# Group B: Live Container Guardrails (skip only if Docker/stack unavailable)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("service_name", "max_mem_bytes"),
    [
        ("redis", REDIS_MEM_LIMIT_BYTES),
        ("postgres", POSTGRES_MEM_LIMIT_BYTES),
    ],
)
def test_live_container_healthy_hardened_and_no_published_ports(
    live_docker: str,
    service_name: str,
    max_mem_bytes: int,
) -> None:
    cid = _compose_container_id(live_docker, service_name)

    assert _docker_inspect_fmt(live_docker, cid, "{{.State.Running}}") == "true"
    assert _docker_inspect_fmt(live_docker, cid, "{{.State.Health.Status}}") == "healthy"
    assert _docker_inspect_fmt(live_docker, cid, "{{.HostConfig.Privileged}}") == "false"

    sec_opt = json.loads(_docker_inspect_fmt(live_docker, cid, "{{json .HostConfig.SecurityOpt}}") or "[]")
    assert "no-new-privileges:true" in sec_opt

    mem_bytes = int(_docker_inspect_fmt(live_docker, cid, "{{.HostConfig.Memory}}"))
    assert 0 < mem_bytes <= max_mem_bytes

    port_bindings = json.loads(_docker_inspect_fmt(live_docker, cid, "{{json .HostConfig.PortBindings}}") or "{}")
    assert not port_bindings, f"{service_name} must not have host PortBindings"

    net_ports = json.loads(_docker_inspect_fmt(live_docker, cid, "{{json .NetworkSettings.Ports}}") or "{}")
    assert all(binding is None for binding in net_ports.values()), f"{service_name} must not publish runtime ports"

    net_mode = _docker_inspect_fmt(live_docker, cid, "{{.HostConfig.NetworkMode}}")
    assert net_mode.endswith(AIRGAP_NETWORK), f"{service_name} NetworkMode must attach to {AIRGAP_NETWORK}"

    if service_name == "redis":
        assert _docker_inspect_fmt(live_docker, cid, "{{.HostConfig.ReadonlyRootfs}}") == "true"
        assert _docker_inspect_fmt(live_docker, cid, "{{.Config.User}}") == "999:1000"


def test_live_airgap_network_is_internal(live_docker: str) -> None:
    redis_cid = _compose_container_id(live_docker, "redis")
    networks_raw = _docker_inspect_fmt(live_docker, redis_cid, "{{json .NetworkSettings.Networks}}")
    networks = json.loads(networks_raw)

    assert len(networks) == 1, f"Expected exactly 1 attached network, got {len(networks)}"
    net_name, net_meta = next(iter(networks.items()))
    assert net_name.endswith(AIRGAP_NETWORK), f"Unexpected network name: {net_name}"

    net_id = net_meta["NetworkID"]
    net_proc = _run_docker(live_docker, ["network", "inspect", "--format", "{{.Driver}}|{{.Internal}}", net_id])
    assert net_proc.returncode == 0, f"docker network inspect failed (rc={net_proc.returncode})"
    assert net_proc.stdout.strip() == "bridge|true"


def test_live_redis_authenticated_ping_and_fail_closed_noauth(live_docker: str) -> None:
    auth_proc = _run_docker(
        live_docker,
        [
            "compose",
            "-f",
            str(COMPOSE_FILE),
            "exec",
            "-T",
            "redis",
            "sh",
            "-c",
            'REDISCLI_AUTH="$REDIS_PASSWORD" redis-cli --no-auth-warning PING',
        ],
    )
    assert auth_proc.returncode == 0, f"Redis authenticated PING failed (rc={auth_proc.returncode})"
    assert auth_proc.stdout.strip() == "PONG"

    unauth_proc = _run_docker(
        live_docker,
        [
            "compose",
            "-f",
            str(COMPOSE_FILE),
            "exec",
            "-T",
            "redis",
            "redis-cli",
            "--no-auth-warning",
            "PING",
        ],
    )
    combined = f"{unauth_proc.stdout}\n{unauth_proc.stderr}"
    assert unauth_proc.stdout.strip() != "PONG"
    assert "NOAUTH" in combined


def test_live_postgres_public_tables_exist(live_docker: str) -> None:
    query = (
        "SELECT table_name FROM information_schema.tables "
        "WHERE table_schema = 'public' AND table_type = 'BASE TABLE' "
        "ORDER BY table_name;"
    )
    pg_proc = _run_docker(
        live_docker,
        [
            "compose",
            "-f",
            str(COMPOSE_FILE),
            "exec",
            "-T",
            "postgres",
            "sh",
            "-c",
            'PGPASSWORD="$POSTGRES_PASSWORD" psql -X -w -h 127.0.0.1 -v ON_ERROR_STOP=1 '
            '-U "$POSTGRES_USER" -d "$POSTGRES_DB" -Atc "$1"',
            "sh",
            query,
        ],
    )
    assert pg_proc.returncode == 0, f"PostgreSQL table check failed (rc={pg_proc.returncode})"
    actual_tables = [line.strip() for line in pg_proc.stdout.splitlines() if line.strip()]
    assert actual_tables == EXPECTED_PUBLIC_TABLES
