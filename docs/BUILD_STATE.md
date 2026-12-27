# Build State — `sovereign-triage-ai` v2.0

Concise verified handoff state from Phase 2 (Chat 2) to Phase 3 (Chat 3). Strictly defensive blue-team software engineering.

## 1. Metadata & Branch
- **Repository:** `sovereign-triage-ai` v2.0
- **Active Branch:** `v2-enterprise-architecture` (`main` untouched)
- **Last Committed Baseline:** `b29223e` (Phase 1 complete)
- **Completed Phase:** Phase 2 — Real Attack Replay, OCSF v1.10.0 Normalizer & Forensic Storage (`2026-12-27`)
- **Next Chat:** Chat 3 — **Phase 3 ONLY** (Stateful Sliding-Window PASTE Causal DAG & Sigma v2)
- **Git State at Handoff:** Uncommitted Phase 2 working tree ready for user review/commit (no `git commit` executed by agent).

## 2. Completed Phase 2 Deliverables
- **Packaging & v1 XML hardening:**
  - `pyproject.toml`: synced `[project].version = "2.0.0-alpha.1"`, added `[tool.setuptools.package-data]` (`stcai = ["py.typed", "ingestor/fixtures/*"]`), and added Phase 2 deps (`redis>=5.0`, `defusedxml>=0.7.1`, `psycopg[binary]>=3.2`, `psycopg-pool>=3.2`).
  - `src/stcai/ingest/normalizer.py`: replaced `xml.etree.ElementTree` with `defusedxml.ElementTree` (`forbid_dtd=True`, `forbid_entities=True`, `forbid_external=True`), removed `# nosec B314`, and replaced `except ...: pass` with `return val` — clearing Bandit `B405` (0 High, 0 Medium, 0 Low).
- **`src/stcai/ingestor/` (fixtures + replay mixer + Redis Streams):**
  - Static defensive fixtures (`src/stcai/ingestor/fixtures/sysmon_attack_replay.xml` for EIDs 1/3/11, `auditd_attack_replay.log` for `SYSCALL`/`EXECVE`/`PROCTITLE`/`CWD`/`PATH`/`SOCKADDR`/`EOE`) using RFC 5737 TEST-NET IPs (`198.51.100.x`, `203.0.113.x`, `192.0.2.x`) and `.invalid`/`.local` hostnames.
  - `replay.py`: verbatim pre-parse `raw_sha256` over unmodified `bytes`, deterministic seeded benign noise mixer (`random.Random(seed)`), and defensive poison-pill fixture generator (XXE DTD/entity, truncated XML, missing `<EventData>`, unsupported EID, embedded `\x00`, invalid UTF-8, corrupt `auditd`, missing `SYSCALL`).
  - `streams.py`: binary-safe (`decode_responses=False`, `socket_timeout=10.0`, `legacy_responses=True`, Redis 7 compatible) `RedisStreamProducer` (`stcai:telemetry:raw` & `stcai:dlq`, `maxlen` approximate, `OutOfMemoryError` handling) and `RedisStreamConsumer` (`XGROUP CREATE ... MKSTREAM` catching `BUSYGROUP`, `XREADGROUP`, `XACK`) with strict stream/group/consumer identifier validation.
- **`src/stcai/normalizer/` (OCSF v1.10.0 + `defusedxml` + DLQ sanitization):**
  - `ocsf.py`: strict Pydantic v2 (`extra="forbid"`, `frozen=True`) OCSF v1.10.0 models — Process Activity (`1007`), File System Activity (`1001`), Network Activity (`4001`), `type_uid = class_uid * 100 + activity_id`, `severity_id` literal (`0..6, 99`), `actor.process` linkage, and `DlqRecord`.
  - `sanitization.py`: constant-time `verify_sha256_hex`, PostgreSQL-safe `TEXT`/`JSONB` sanitization escaping `\x00` (`\x00` → literal `\\x00`) and lone UTF-16 surrogates (`\ud800`–`\udfff`) in both dict keys and string values (preventing `22P05`), and JSONB raw envelope builder.
  - `parser.py`: `defusedxml.ElementTree.iterparse` with `forbid_dtd=True`, `forbid_entities=True`, `forbid_external=True` plus streaming size/depth/element limits (`256 KiB`, depth `32`, `512` elements), Linux `auditd` `(host, pid) -> active_uid` lineage cache, and zero-crash poison-pill → `DlqRecord` routing.
- **`src/stcai/storage/` & additive DDL:**
  - `infra/postgres/init.sql`: idempotently added `raw_bytes BYTEA` and `encode(sha256(raw_bytes), 'hex') = sha256_hash` `CHECK` constraints to `raw_forensic_events` and `dlq_records` (Phase 1 static SQL guardrails remain green).
  - `migrations.py`: advisory-locked idempotent `ensure_schema()` applying `raw_bytes BYTEA`, SHA-256 `CHECK` constraints, `public.stcai_enforce_append_only()` trigger function (`SET search_path = pg_catalog, public`), and append-only triggers blocking `UPDATE`/`DELETE` (`FOR EACH ROW`) and `TRUNCATE` (`FOR EACH STATEMENT`) on `raw_forensic_events`. No extra `public` tables created.
  - `repository.py`: `psycopg_pool.ConnectionPool` (`open=False`, `min_size=1`, `max_size=4`, `connect_timeout=5`, statement/lock/idle timeouts), credential-redacting error helper, zero hardcoded passwords, idempotent `INSERT ... ON CONFLICT (sha256_hash) DO NOTHING`, transactional binding `ocsf_events.raw_sha256` from `raw_forensic_events`, `verify_raw_byte_integrity()`, and sanitized `dlq_records` persistence with verbatim `raw_bytes`.
  - `pipeline.py`: `process_stream_batch()` enforcing at-least-once semantics (`XACK` only after durable PostgreSQL commit and `stcai:dlq` publish).
- **Phase 2 guardrails & live air-gapped probe:**
  - `guardrail_tests/test_phase1_scaffold.py`: updated so `ingestor/`, `normalizer/`, `storage/` assert non-empty exports while `engine/`, `ai/`, `api/`, `connectors/` remain enforced empty stubs (`__all__ == []`).
  - `guardrail_tests/test_phase2_pipeline.py` (7 tests: 6 static/unit + 1 live air-gapped Docker E2E) and `guardrail_tests/phase2_live_probe.py` (executed inside ephemeral non-root `stcai:phase2-verify` on `sovereign-triage-ai_stcai_airgap`, `--read-only`, `--cap-drop ALL`, `--memory 512m`, zero published host ports).
- **Unchanged boundaries:** `engine/`, `ai/`, `api/`, `connectors/` remain empty stubs; `docker-compose.yml` untouched (`stcai_airgap` `internal: true`, zero host `ports:`); all 52 v1 tests and 11 Phase 1 infra tests pass unmodified.

## 3. Verified Exit Gate Evidence
- **Pytest (live Docker + air-gapped E2E required):**
  - `STCAI_REQUIRE_LIVE_DOCKER=1 python -m pytest -q --basetemp="$env:TEMP\stcai_pytest_tmp"` → **88 passed in 11.15s** (52 v1 baseline + 18 scaffold + 11 Phase 1 infra + 7 Phase 2 pipeline incl. live E2E; **0 skipped, 0 failed**).
  - Live E2E probe verified: 20 mixed frames (`12` valid + `8` poison pills) read & acked over `redis:6379`; `12` valid frames byte-exact `sha256(raw_bytes)` verified in `postgres:5432`; duplicate replay returned `duplicate` without failing `BEFORE UPDATE`; `8` poison pills persisted to `dlq_records` (with verbatim `raw_bytes`) and published to `stcai:dlq`; `UPDATE`, `DELETE`, and `TRUNCATE` all blocked by `IntegrityConstraintViolation`; zero cross-table `raw_sha256` mismatches; `sanitized` `\x00` key/value + lone surrogate round-tripped in `JSONB`.
- **Wheel verification (`stcai:phase2-verify`):** `py.typed` exists (`__version__ == "2.0.0-alpha.1"`) and fixtures `['auditd_attack_replay.log', 'sysmon_attack_replay.xml']` shipped cleanly inside the built wheel.
- **Ruff:** `python -m ruff check src guardrail_tests` — `All checks passed!` (exit `0`).
- **Flake8:** `python -m flake8 src guardrail_tests --config=.flake8` — exit `0`.
- **Bandit:** `python -m bandit -r src/stcai -q` — **exit `0` (0 High, 0 Medium, 0 Low)**.
- **Live Containers (`sovereign-triage-ai_stcai_airgap`, `internal: true`, zero host `PortBindings`):**
  - `sovereign-triage-ai-postgres-1`: `35.64MiB / 512MiB` (`6.96%`, `6 PIDs`).
  - `sovereign-triage-ai-redis-1`: `4.129MiB / 256MiB` (`1.61%`, `6 PIDs`).

## 4. Tracked Backlog (Phases 3–6)
- **Database role & secrets hardening:** Provision a dedicated non-superuser runtime DB role (`SELECT`/`INSERT` only on `raw_forensic_events`, `INSERT`/`SELECT` on `ocsf_events`/`dlq_records`) and replace dev fallback passwords / Redis `--requirepass` argv exposure before non-dev deployment.
- **Redis memory tuning:** Consider lowering `--maxmemory` from `192mb` to `160mb` if sustained replay bursts trigger `BGREWRITEAOF` CoW pressure under the `256m` zero-swap cap.
- **Build modernization:** `setuptools` warned `project.license` TOML table format in `pyproject.toml` is deprecated (migrate to SPDX string `"MIT"` when touching packaging next); consider dropping `build-essential` from `Dockerfile` if all wheels install prebuilt.
- **Host dev tooling:** Fix ACLs on the pre-existing locked `sovereign-triage-ai\.pytest_tmp` directory outside agent scope so plain `python -m pytest -q` works without `--basetemp`.
- **Pre-existing v1 lint:** Untouched v1 `tests/` still carries 12 pre-existing `ruff` findings (`F541`, `F401`, `W293`).
- **Namespace isolation:** Keep v1/v2 neighbor names cleanly separated until Phase 6 consolidation (`ingest.normalizer` vs `normalizer`, `triage.engine` vs `engine`, `triage` vs `ai`).
- **Phase 2 live DB note:** Running the live E2E probe leaves the deterministic `12` valid replay rows in `raw_forensic_events`/`ocsf_events` (append-only, idempotent across re-runs) and poison rows in `dlq_records`. Note the ephemeral `stcai:phase2-verify` image is cached locally for fast `STCAI_REQUIRE_LIVE_DOCKER=1` re-runs.

## 5. Phase 3 Entry Checklist (Chat 3 ONLY)
- **Do NOT** pull Phase 4–6 code (`ai/`, `api/`, `connectors/`) into Chat 3.
- Build **`src/stcai/engine/`**:
  - Stateful sliding-window PASTE causal DAG persisted in PostgreSQL consuming `ocsf_events` (`process.uid` ↔ `actor.process.uid` across `1007`, `4001`, `1001`, scoped by `device.hostname`, preserving PID-reuse versioning and temporal cycle breaking).
  - Sigma v2 detection rule engine + SPL/KQL transpilation mapped to MITRE ATT&CK v20.2.
- Add idempotent Phase 3 additive schema/tables (check `test_live_postgres_public_tables_exist` if adding new `public` base tables — update `EXPECTED_PUBLIC_TABLES` cleanly or use a dedicated schema such as `stcai_engine` with justification).
- Add Phase 3 `guardrail_tests/` verifying multi-stage causal DAG correlation across the Phase 2 Sysmon and `auditd` replay chains, benign-baseline noise pruning (zero false-positive alerts on baseline), sliding-window eviction bounds under 512 MiB RAM, and Sigma v2 / ATT&CK v20.2 mapping validity while keeping all 88 existing tests green.
