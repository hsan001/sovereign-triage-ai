# Build State — `sovereign-triage-ai` v2.0

Concise verified handoff state from Phase 1 (Chat 1) to Phase 2 (Chat 2). Strictly defensive blue-team software engineering.

## 1. Metadata & Branch
- **Repository:** `sovereign-triage-ai` v2.0
- **Active Branch:** `v2-enterprise-architecture` (`main` untouched)
- **Completed Phase:** Phase 1 — Infrastructure & Multi-Package Scaffold (`2026-12-27`)
- **Next Chat:** Chat 2 — **Phase 2 ONLY** (Real Attack Replay & OCSF v1.10.0 Normalizer)
- **Git State at Handoff:** Uncommitted working tree ready for user review/commit (no `git commit` executed by agent).

## 2. Completed Deliverables
- **Multi-package v2.0 scaffold under `src/stcai/`** (v1 modules `compliance/`, `detection/`, `graph/`, `ingest/`, `schemas/`, `triage/`, `cli.py`, `pipeline.py` untouched; existing exports `SovereignPipelineResult` and `SovereignTriagePipeline` preserved):
  - `src/stcai/__init__.py` (`__version__ = "2.0.0-alpha.1"`; `__version__` kept out of `__all__`)
  - `src/stcai/py.typed` (empty 0-byte PEP 561 marker)
  - Empty stub subpackages (`__all__: list[str] = []`): `ingestor/`, `normalizer/`, `storage/`, `engine/`, `ai/`, `api/`, `connectors/`
- **Air-gapped infrastructure & forensic DDL:**
  - `docker-compose.yml`: single internal bridge network `stcai_airgap` (`driver: bridge`, `internal: true`), zero published host `ports:`, named volumes `redis_data` and `postgres_data`, `no-new-privileges:true`, `cap_drop: [ALL]`, log rotation (`10m` × `3`).
    - `redis` (`redis:7-alpine`): `user: "999:1000"`, `read_only: true`, `tmpfs: ["/tmp:noexec,nosuid,nodev,size=16m"]`, `mem_limit: 256m`, `memswap_limit: 256m`, `cpus: "1.0"`, `pids_limit: 128`, Streams-safe `--appendonly yes --appendfsync everysec --maxmemory 192mb --maxmemory-policy noeviction --protected-mode yes`, `REDISCLI_AUTH` `PONG` healthcheck.
    - `postgres` (`postgres:16-alpine`): minimal entrypoint `cap_add`, `mem_limit: 512m`, `memswap_limit: 512m`, `cpus: "1.5"`, `pids_limit: 256`, `shm_size: 128m`, `scram-sha-256` + `--data-checksums`, `TZ: UTC`, read-only mount `./infra/postgres/init.sql:/docker-entrypoint-initdb.d/01_init.sql:ro`, TCP `pg_isready -h 127.0.0.1` healthcheck.
  - `.env.example` (non-production placeholders) + `.gitignore` rules (`.env`, `.env.*`, `!.env.example`).
  - `infra/postgres/init.sql`: idempotent pure PostgreSQL DDL (`CREATE TABLE IF NOT EXISTS` / `CREATE INDEX IF NOT EXISTS`, `REVOKE CREATE ON SCHEMA public FROM PUBLIC`) defining `raw_forensic_events`, `ocsf_events` (`ON DELETE RESTRICT` FK), and `dlq_records` with `BIGSERIAL` PKs, lowercase 64-hex SHA-256 `CHECK` constraints, OCSF v1.10.0 UID/severity `CHECK`s, and 7 non-redundant B-tree/GIN (`jsonb_path_ops` on `ocsf_events.normalized_payload`) indexes.
- **Test configuration & Phase 1 guardrails:**
  - `pyproject.toml`: `testpaths = ["tests", "guardrail_tests"]` (entrypoints, dependencies, `version`, `pythonpath`, and `addopts` unchanged).
  - `guardrail_tests/__init__.py`
  - `guardrail_tests/test_phase1_scaffold.py`: 18 tests verifying `stcai.__version__`, preserved v1 exports, `py.typed`, all 7 v2 stubs, intact v1 modules, and distinct neighbor namespaces.
  - `guardrail_tests/test_phase1_infra.py`: 11 tests (6 static Compose/SQL/`.gitignore` checks + 5 live Docker container/network/Redis auth/fail-closed `NOAUTH`/Postgres `public` table checks).

## 3. Verified Exit Gate Evidence
- **Pytest (live Docker required):** `STCAI_REQUIRE_LIVE_DOCKER=1 python -m pytest -q` (run with isolated `--basetemp` due to pre-existing locked `.pytest_tmp` directory ACL on host): **81 passed** (52 v1 baseline + 18 scaffold + 11 infra), **0 skipped**.
  - Plain `python -m pytest -q` hits pre-existing `PermissionError: [WinError 5]` on `sovereign-triage-ai\.pytest_tmp` for 3 `tmp_path` CLI tests (`78 passed, 3 errors` otherwise).
- **Ruff:** `python -m ruff check src guardrail_tests` — `All checks passed!` (exit `0`).
  - Note: untouched v1 `tests/` has 12 pre-existing `ruff` lint findings (`F541`, `F401`, `W293`).
- **Flake8:** `python -m flake8 src guardrail_tests --config=.flake8` — exit `0`.
- **Bandit:** `python -m bandit -r src/stcai -q` — **0 High, 0 Medium, 1 pre-existing v1 Low**:
  - `B405` (`import xml.etree.ElementTree as ET`) at `src/stcai/ingest/normalizer.py:7`.
  - `python -m bandit -r src -ll -ii -q` and `python -m bandit guardrail_tests/test_phase1_infra.py -ll -ii -q` — exit `0`.
- **Live Containers (healthy on `sovereign-triage-ai_stcai_airgap`, `driver: bridge`, `Internal: true`, zero host `PortBindings`):**
  - `postgres:16-alpine`: `~33.4 MiB` at initial boot / `34.83 MiB` live snapshot (`6.80%`, `6 PIDs`) vs `512 MiB` cap; exact `public` base tables verified: `dlq_records`, `ocsf_events`, `raw_forensic_events`.
  - `redis:7-alpine`: `~4.1 MiB` at initial boot / `3.953 MiB` live snapshot (`1.54%`, `6 PIDs`) vs `256 MiB` cap; authenticated `PING` returns `PONG`, unauthenticated `PING` fails closed with `NOAUTH`.

## 4. Tracked Hardening & Packaging Backlog (Phases 2–5)
- **Forensic raw-byte integrity (Phase 2):** PostgreSQL `JSONB` canonicalizes whitespace, key order, duplicate keys, and numbers. Hash strictly over pre-parse verbatim bytes; consider adding an additive `BYTEA` column for byte-exact re-hashing / non-JSON Linux `auditd` envelopes, and escape `\x00` null bytes before storing malformed payloads in `TEXT`/`JSONB` (especially `dlq_records`).
- **XML parser hardening (Phase 2):** Replace/defuse v1 `xml.etree.ElementTree` (`B405`, `src/stcai/ingest/normalizer.py:7`) when building the Phase 2 normalizer.
- **Database & secrets hardening (Phases 2–5):**
  - Add a dedicated non-superuser runtime DB role (`SELECT`/`INSERT` only on `raw_forensic_events`) plus append-only `BEFORE UPDATE/DELETE/TRUNCATE` triggers; keep `ocsf_events.raw_sha256` transactionally bound to `raw_forensic_events.sha256_hash`.
  - Replace dev fallback passwords (`:-stcai_dev_*_change_me`) with fail-closed `:?` or Docker secret files before non-dev use; note Redis `--requirepass` exposes expanded secret in container argv once running.
  - Tune Redis `--maxmemory` from `192mb` to `160mb` if sustained replay bursts trigger `BGREWRITEAOF` CoW OOM pressure under the `256m` cap (zero swap).
- **Packaging metadata:** Sync `pyproject.toml` `[project].version` (`0.1.0` → `2.0.0-alpha.1`) and add `[tool.setuptools.package-data]` (`stcai = ["py.typed"]`) so non-VCS wheel builds (e.g., `Dockerfile`) ship `py.typed`.
- **Namespace discipline (Phases 2–5):** Keep v1/v2 neighbor names cleanly isolated until Phase 6 consolidation (`stcai.ingest.normalizer` vs `stcai.normalizer`, `stcai.triage.engine` vs `stcai.engine`, `stcai.triage` vs `stcai.ai`).
- **Host dev tooling:** Fix ACLs on the pre-existing locked `sovereign-triage-ai\.pytest_tmp` directory outside agent scope so plain `python -m pytest -q` works without `--basetemp`.

## 5. Phase 2 Entry Checklist (Chat 2 ONLY)
- **Do NOT** pull Phase 3–6 code (`engine/`, `ai/`, `api/`, `connectors/`) into Chat 2.
- Build **`src/stcai/ingestor/`**: static `splunk/attack_data` + synthetic benign baseline noise mixer publishing to Redis Streams (within air-gapped network).
- Build **`src/stcai/normalizer/`**: OCSF v1.10.0 Pydantic v2 models, verbatim pre-parse SHA-256 preservation (`raw_sha256`), safe XML handling (no `B405`), and resilient DLQ routing (`stcai:dlq` + PostgreSQL metadata) for malformed/truncated/null-byte events without crashing consumers.
- Build **`src/stcai/storage/`**: PostgreSQL connection pooling (least-privilege role planning), transactional `raw_forensic_events` + `ocsf_events` + `dlq_records` persistence, and idempotent replay handling.
- Add Phase 2 `guardrail_tests/` covering OCSF schema conformance, raw SHA-256 immutability, DLQ isolation, and end-to-end Redis Streams → PostgreSQL round-trip verification while keeping all 81 existing tests green.
