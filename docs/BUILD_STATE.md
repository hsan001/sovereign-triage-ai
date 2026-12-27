# Build State — `sovereign-triage-ai` v2.0

Concise verified handoff state from Phase 3 (Chat 3) to Phase 4 (Chat 4). Strictly defensive blue-team software engineering.

## 1. Metadata & Branch
- **Repository:** `sovereign-triage-ai` v2.0
- **Active Branch:** `v2-enterprise-architecture` (`main` untouched)
- **Last Committed Baseline:** `28254bf` (Phase 2 complete)
- **Completed Phase:** Phase 3 — Stateful Sliding-Window PASTE Causal DAG & Sigma v2 Engine (`2026-12-28`)
- **Next Chat:** Chat 4 — **Phase 4 ONLY** (Air-gapped local Ollama triage + deterministic zero-LLM fallback + defensive red-team harness for `T1698`, `T1685.007`)
- **Git State at Handoff:** Uncommitted Phase 3 working tree ready for user review/commit (no `git commit` or `git push` executed by agent).

## 2. Completed Phase 3 Deliverables
- **`src/stcai/engine/` (PASTE DAG, Sigma v2, ATT&CK v20.2, PostgreSQL `stcai_engine` store):**
  - `models.py`: strict Pydantic v2 (`extra="forbid"`, `frozen=True`) models — `EngineConfig`, `PasteDagNode`, `PasteDagEdge` (self-loop forbidden), `EvictionMetrics`, `PruningMetrics`, `CorrelatedCausalChain`, `MitreAttackMetadata` (`attack_version="20.2"`, `T\d{4}(?:\.\d{3})?`, 14 Enterprise tactic slugs), `SigmaLogSourceV2`, `SigmaRuleV2`, `TranspiledQueryBundle`, and `DetectionMatch`.
  - `dag.py`: `SlidingWindowPasteEngine` consuming OCSF v1.10.0 events (`1007`, `4001`, `1001`) with host-scoped IDs (`proc:`, `net:`, `file:`), per-host sliding-window watermarks (handling the 1-year fixture skew between 2025 `auditd` and 2026 `sysmon`/benign frames), `(hostname, pid)` PID-reuse generation splitting (`#vN`), Linux out-of-order orphan adoption (`4001`/`1001` before `1007`), depth-propagated temporal cycle breaking (`#cycle_N`) enforcing strict DAG acyclicity, bounded `max_nodes`/`max_edges` hysteresis eviction, non-destructive bi-directional ancestral reachability pruning, defensive risk scoring (0 FP on `generate_benign_frames(count=60, seed=42)`), full `raw_sha256` evidence continuity, and sanitized Mermaid export.
  - `sigma.py` + `src/stcai/engine/rules/*.yml` (6 defensive behavioral rules: `win_office_powershell_encoded.yml`, `win_powershell_external_egress.yml`, `win_script_drop_users_public.yml`, `lnx_auditd_priv_esc_interpreter.yml`, `lnx_auditd_interpreter_nonstd_egress.yml`, `lnx_auditd_elevated_tmp_drop.yml`): strict `_StrictSigmaLoader` (`SafeLoader`, `get_single_data()`, rejects anchors/aliases/`<<`/duplicate keys/control chars/size/depth bombs), ATT&CK v20.2 tag validator, explicit per-OCSF-class field and modifier allowlists (`exact`, `contains`, `startswith`, `endswith`, `all`, `cidr`), bounded zero-`eval` recursive-descent boolean condition parser (`and`, `or`, `not`, `()`, `1 of ...`, `all of ...`), deterministic OCSF evaluator (0 FP on benign baseline), and injection-safe Splunk SPL (`"..."` escaping + quote-aware verifier) / Microsoft Sentinel KQL (`@'...'` verbatim escaping + lexer verifier) transpiler mapped to `DeviceProcessEvents`, `DeviceNetworkEvents`, `DeviceFileEvents`, and `Syslog`.
  - `migrations.py`: advisory-locked (`ENGINE_MIGRATION_LOCK_ID = 7301928471029385`) idempotent `ensure_engine_schema(conn)` creating dedicated schema `stcai_engine` (`REVOKE CREATE ON SCHEMA stcai_engine FROM PUBLIC;`) and tables `dag_nodes`, `dag_edges` (`REFERENCES public.ocsf_events(id) ON DELETE RESTRICT`, `source_node_id <> target_node_id`, unique identity), `detection_alerts` (`REFERENCES public.ocsf_events(id) ON DELETE RESTRICT`, no FK to `dag_nodes` so eviction works cleanly), and `engine_watermarks` with B-tree indexes (no GIN indexes to conserve 512 MiB Postgres RAM). `public` base tables remain untouched (`["dlq_records", "ocsf_events", "raw_forensic_events"]`).
  - `store.py`: `EngineStore` + `create_engine_pool()` (`max_size <= 4`), `redact_engine_error()` (covers quoted passwords, tokens, API keys, Bearer headers), strict finite/depth-bounded JSONB sanitization, advisory-locked incremental `public.ocsf_events` watermark polling, transactional `raw_sha256` binding via `INSERT ... SELECT`, and bounded chunked SQL eviction.
  - `__init__.py`: single-line docstring and clean `__all__` exports.
- **Packaging, Scaffold & Phase 2 Probe Compatibility:**
  - `pyproject.toml`: added `"engine/rules/*.yml"` to `[tool.setuptools.package-data]` `stcai = [...]`.
  - `guardrail_tests/test_phase1_scaffold.py`: promoted `"engine"` to `V2_ACTIVE_PACKAGES`, kept `"ai"`, `"api"`, `"connectors"` as enforced empty stubs (`__all__ == []`), and verified `stcai.engine` stays distinct from v1 `stcai.triage.engine`.
  - `guardrail_tests/phase2_live_probe.py`: updated `TRUNCATE` probe to `TRUNCATE TABLE public.ocsf_events, public.raw_forensic_events CASCADE` with `"append-only"` error message assertion so Phase 2's append-only trigger check still hits `trg_raw_forensic_events_append_only_truncate` now that `stcai_engine` holds `ON DELETE RESTRICT` FKs to `public.ocsf_events` (zero weakening; `test_phase2_pipeline.py` untouched).
- **Phase 3 Guardrails & Live Air-Gapped Probe:**
  - `guardrail_tests/test_phase3_engine.py` (6 tests: multi-stage DAG correlation & SHA-256 continuity, mixed-replay pruning + 0 FP on 60 benign frames, PID-reuse versioning & cycle breaking, 5,200-event sliding-window eviction & `< 128 MiB` peak `tracemalloc` stress test, Sigma v2 / ATT&CK v20.2 / SPL & KQL injection-escaping + YAML DoS rejection, and live air-gapped Docker E2E test).
  - `guardrail_tests/phase3_live_probe.py`: runs inside ephemeral non-root `stcai:phase3-verify` on `sovereign-triage-ai_stcai_airgap` (`--memory 512m`, `--read-only`, `--cap-drop ALL`), confirms wheel import from `site-packages`, verifies all 6 packaged `.yml` rules, idempotent DDL twice, watermark consumption + no-op re-poll, `raw_sha256` bindings, SQL eviction CTE execution, `ON DELETE RESTRICT`, rollback-safe append-only trigger probes, zero `public` drift, and peak RSS.
- **Unchanged Boundaries:** `src/stcai/ai/`, `src/stcai/api/`, `src/stcai/connectors/` remain empty stubs (`__all__ == []`, only `__init__.py`); `docker-compose.yml` untouched (`internal: true`, zero host `ports:`); `raw_forensic_events` remains append-only; all 52 v1 tests + 18 scaffold tests + 11 Phase 1 infra tests + 7 Phase 2 pipeline tests pass.

## 3. Verified Exit Gate Evidence
- **Docker Build:** `docker build -t stcai:phase3-verify .` — exit `0` (`site-packages/stcai/__init__.py`, all 6 `engine/rules/*.yml` packaged in wheel).
- **Pytest (live Docker + air-gapped E2E required):**
  - `STCAI_REQUIRE_LIVE_DOCKER=1 python -m pytest -q --basetemp="$env:TEMP\stcai_pytest_tmp"` → **94 passed in 14.40s** (52 v1 baseline + 18 scaffold + 11 Phase 1 infra + 7 Phase 2 pipeline incl. live E2E + 6 Phase 3 engine incl. live E2E; **0 skipped, 0 failed**).
- **Live Phase 3 Probe (`stcai:phase3-verify`, `--read-only`, `--memory 512m`, `--cap-drop ALL`):**
  - `{"wheel_rules_count": 6, "public_tables": ["dlq_records", "ocsf_events", "raw_forensic_events"], "engine_tables": ["dag_edges", "dag_nodes", "detection_alerts", "engine_watermarks"], "db_nodes": 20, "db_edges": 12, "db_alerts": 6, "evicted_edges_sql": 0, "evicted_nodes_sql": 0, "noop_processed": 0, "restrict_ok": true, "blocked_ops": ["UPDATE", "DELETE", "TRUNCATE"], "peak_rss_mib": 75.15, "ocsf_max_id": 12, "watermark_id": 12}`.
- **Ruff:** `python -m ruff check src guardrail_tests` — `All checks passed!` (exit `0`).
- **Flake8:** `python -m flake8 src guardrail_tests --config=.flake8` — exit `0`.
- **Bandit:** `python -m bandit -r src/stcai -q` — **exit `0` (0 High, 0 Medium, 0 Low)**.
- **Live Containers (`sovereign-triage-ai_stcai_airgap`, `internal: true`, zero host `PortBindings`):**
  - `sovereign-triage-ai-postgres-1`: `42.74MiB / 512MiB` (`8.35%`, `6 PIDs`).
  - `sovereign-triage-ai-redis-1`: `8.875MiB / 256MiB` (`3.47%`, `6 PIDs`).

## 4. Tracked Backlog (Phases 4–6)
- **Database role & secrets hardening:** Provision a dedicated non-superuser runtime DB role (`SELECT`/`INSERT` on `public.raw_forensic_events`, `INSERT`/`SELECT` on `public.ocsf_events`/`dlq_records`, scoped privileges on `stcai_engine.*`) and remove dev fallback passwords / Redis `--requirepass` argv exposure before non-dev deployment.
- **Build modernization:** Migrate `project.license` TOML table format in `pyproject.toml` to SPDX string `"MIT"` (warning from `setuptools>=77`).
- **Host dev tooling:** Fix ACLs on the pre-existing locked `sovereign-triage-ai\.pytest_tmp` directory outside agent scope so plain `python -m pytest -q` works without `--basetemp`.
- **Pre-existing v1 lint:** Untouched v1 `tests/` still carries 12 pre-existing `ruff` findings.
- **Parser/DAG note:** Phase 2 `src/stcai/normalizer/parser.py` still computes Linux `auditd` `proc_uid` from event epoch when `4001`/`1001` arrive before `1007` (handled defensively in `dag.py` via orphan adoption/aliasing); consider stabilizing cross-frame `auditd` UID minting in a future consolidation pass.
- **ATT&CK catalog sync:** Keep built-in Sigma v2 rule tags aligned with MITRE Enterprise ATT&CK v20.2 once an offline STIX bundle is pinned in Phase 4/6 evaluation.

## 5. Phase 4 Entry Checklist (Chat 4 ONLY)
- **Do NOT** pull Phase 5–6 code (`api/`, `connectors/`) into Chat 4.
- Build **`src/stcai/ai/`**:
  - Air-gapped local Ollama triage consuming `CorrelatedCausalChain` / `DetectionMatch` from `stcai.engine` (plus `stcai_engine.detection_alerts`), enforcing strict structured Pydantic v2 outputs and prompt-injection defenses.
  - Deterministic zero-LLM fallback triage engine when Ollama is unavailable/unreachable in the air-gapped stack.
  - Defensive red-team / prompt-injection harness aligned with `T1698` and `T1685.007` (defensive detection/resilience tests only — zero offensive payloads).
- Keep all 94 existing tests green (`STCAI_REQUIRE_LIVE_DOCKER=1 python -m pytest -q`), `src/stcai/api/` and `src/stcai/connectors/` as empty stubs, `docker-compose.yml` air-gapped (`internal: true`, zero host `ports:`), and `bandit -r src/stcai -q` at 0 findings.
