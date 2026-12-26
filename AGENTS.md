# sovereign-triage-ai v2.0 — Workspace Guardrails (AGENTS.md)

## 1. Branch & Scope
- Active branch: `v2-enterprise-architecture` (`main` must remain untouched).
- Strictly defensive blue-team engineering only: static log parsing, schema validation, causal triage, and defensive guardrails. Never generate exploits, malware, or offensive payloads.
- Keep all 52 existing v1 baseline tests in `tests/` green at every commit.

## 2. Architecture Layout
- v2.0 packages under `src/stcai/`:
  - `ingestor/` — static blue-team log replay & Redis Streams producer
  - `normalizer/` — OCSF v1.10.0 normalizer, SHA-256 raw payload preservation, DLQ routing
  - `storage/` — PostgreSQL schema, connection pooling, forensic raw/normalized persistence
  - `engine/` — stateful sliding-window PASTE causal DAG & Sigma v2 rules (Chat 3)
  - `ai/` — air-gapped local Ollama triage & deterministic zero-LLM fallback (Chat 4)
  - `api/` — FastAPI control plane & DESC ISR v2.0 audit export (Chat 5)
  - `connectors/` — outbound Splunk HEC / Sentinel / Slack connectors (Chat 5)
- `guardrail_tests/` — defensive schema, DLQ, air-gap, and security invariant tests.
- Keep existing v1 modules (`ingest/`, `graph/`, `triage/`, `detection/`, `compliance/`, `schemas/`) intact for backward compatibility until v2 consolidation.

## 3. Infrastructure & Hardware Constraints (Hard Limits)
- Host: 16 GB Windows 11 laptop; WSL2 capped at **4 GB RAM / 4 CPUs / 2 GB swap**.
- Docker Compose MUST enforce air-gapped networking (`internal: true`, zero outbound internet).
- Pin lightweight official images (Alpine/slim), strict `mem_limit` caps (Redis <= 256m, Postgres <= 512m, worker/app <= 512m), non-root users where supported, and explicit `healthcheck` blocks.

## 4. Data & Forensic Invariants
- Normalize telemetry to **OCSF v1.10.0** Pydantic v2 models.
- Never drop or mutate raw forensic telemetry: preserve raw payload verbatim alongside its deterministic **SHA-256** digest (`raw_sha256`).
- Route any malformed, truncated, or schema-invalid event to a dedicated **Dead-Letter Queue (DLQ)** (`stcai:dlq` in Redis Streams + persisted DLQ metadata) without crashing consumers.

## 5. Verification Rules
- Run `python -m pytest -q` after every functional change (both `tests/` and `guardrail_tests/`).
- Lint & security checks: `ruff check src tests guardrail_tests` and `bandit -r src`.
- Never claim a step is complete without verified terminal output.

## 6. Locked 6-Chat Plan (1 Phase Per Fresh Chat)
- **Chat 1 (Phase 1 — Current, Hard Stop):** Multi-package enterprise scaffold under `src/stcai/` + `guardrail_tests/`, air-gapped `docker-compose.yml` (Redis Streams + PostgreSQL + healthchecks + RAM limits), container/network guardrail tests, and `docs/BUILD_STATE.md`.
- **Chat 2 (Phase 2 — Parked):** Static `splunk/attack_data` + synthetic benign baseline replay into Redis Streams, OCSF v1.10.0 normalizer with SHA-256 raw preservation & DLQ, end-to-end PostgreSQL verification.
- **Chat 3 (Phase 3 — Parked):** Stateful sliding-window PASTE causal DAG persisted in PostgreSQL + Sigma v2 (SPL/KQL) mapped to MITRE ATT&CK v20.2.
- **Chat 4 (Phase 4 — Parked):** Air-gapped local Ollama triage + deterministic zero-LLM fallback + defensive red-team harness (`T1698`, `T1685.007`).
- **Chat 5 (Phase 5 — Parked):** FastAPI control plane, lightweight tactical SOC UI, DESC ISR v2.0 audit export, Splunk HEC / Sentinel / Slack connectors.
- **Chat 6 (Phase 6 — Parked):** Colab Pro GPU evaluation benchmarks, ADRs, GitDiagram verification, repo & portfolio consolidation.
- Active Phase 1 agents: `devsecops-benchmark`, `detection-architect`, `appsec-redteam-auditor`.
