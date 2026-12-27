-- sovereign-triage-ai v2.0 — Phase 1 Forensic Telemetry & DLQ Schema
-- Idempotent pure PostgreSQL DDL (executed on empty postgres_data init and safe to re-run).
--
-- Forensic & Phase 2 hardening notes:
--   1. JSONB canonicalizes whitespace, key order, duplicate keys, and numbers.
--      Compute `sha256_hash` / `raw_sha256` strictly over pre-parse verbatim raw bytes.
--      If DB-side byte-exact re-hashing or raw non-JSON auditd storage is required,
--      add an additive BYTEA column (and escape \x00 NUL bytes for TEXT/JSONB) in Phase 2.
--   2. `ON DELETE RESTRICT` prevents deleting referenced raw rows, but is not full
--      append-only immutability. Phase 2 runtime services must use a dedicated
--      non-superuser role (SELECT/INSERT only on `raw_forensic_events`) plus optional
--      BEFORE UPDATE/DELETE/TRUNCATE triggers.
--   3. Keep `ocsf_events.raw_sha256` equal to its parent `raw_forensic_events.sha256_hash`
--      via transactional `INSERT ... SELECT id, sha256_hash ...` in Phase 2.
--   4. GIN index uses `jsonb_path_ops` (smaller/faster for `@>`, `@?`, `@@` within 512m RAM;
--      does not accelerate `?` or `?|`). No GIN index is placed on `raw_payload`.

REVOKE CREATE ON SCHEMA public FROM PUBLIC;

CREATE TABLE IF NOT EXISTS raw_forensic_events (
    id          BIGSERIAL   PRIMARY KEY,
    source_type TEXT        NOT NULL,
    stream_id   TEXT        NOT NULL,
    sha256_hash CHAR(64)    NOT NULL UNIQUE,
    raw_payload JSONB       NOT NULL,
    raw_bytes   BYTEA,
    ingested_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_raw_forensic_events_source_type_nonempty CHECK (btrim(source_type) <> ''),
    CONSTRAINT chk_raw_forensic_events_stream_id_nonempty CHECK (btrim(stream_id) <> ''),
    CONSTRAINT chk_raw_forensic_events_sha256_hex CHECK (sha256_hash ~ '^[0-9a-f]{64}$'),
    CONSTRAINT chk_raw_forensic_events_raw_bytes_sha256 CHECK (raw_bytes IS NULL OR encode(sha256(raw_bytes), 'hex') = sha256_hash)
);

CREATE TABLE IF NOT EXISTS ocsf_events (
    id                 BIGSERIAL   PRIMARY KEY,
    raw_event_id       BIGINT      NOT NULL REFERENCES raw_forensic_events(id) ON DELETE RESTRICT,
    raw_sha256         CHAR(64)    NOT NULL,
    ocsf_version       TEXT        NOT NULL DEFAULT '1.10.0',
    category_uid       INTEGER     NOT NULL,
    class_uid          INTEGER     NOT NULL,
    activity_id        INTEGER     NOT NULL,
    severity_id        INTEGER     NOT NULL,
    event_time         TIMESTAMPTZ NOT NULL,
    normalized_payload JSONB       NOT NULL,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_ocsf_events_raw_sha256_hex CHECK (raw_sha256 ~ '^[0-9a-f]{64}$'),
    CONSTRAINT chk_ocsf_events_version_semver CHECK (ocsf_version ~ '^[0-9]+\.[0-9]+\.[0-9]+$'),
    CONSTRAINT chk_ocsf_events_category_uid_nonneg CHECK (category_uid >= 0),
    CONSTRAINT chk_ocsf_events_class_uid_nonneg CHECK (class_uid >= 0),
    CONSTRAINT chk_ocsf_events_activity_id_nonneg CHECK (activity_id >= 0),
    CONSTRAINT chk_ocsf_events_severity_id_valid CHECK (severity_id IN (0, 1, 2, 3, 4, 5, 6, 99)),
    CONSTRAINT chk_ocsf_events_normalized_object CHECK (jsonb_typeof(normalized_payload) = 'object')
);

CREATE TABLE IF NOT EXISTS dlq_records (
    id           BIGSERIAL   PRIMARY KEY,
    source_type  TEXT        NOT NULL,
    stream_id    TEXT,
    sha256_hash  CHAR(64)    NOT NULL,
    raw_payload  TEXT        NOT NULL,
    raw_bytes    BYTEA,
    error_code   TEXT        NOT NULL,
    error_detail TEXT        NOT NULL,
    retry_count  INTEGER     NOT NULL DEFAULT 0,
    failed_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_dlq_records_source_type_nonempty CHECK (btrim(source_type) <> ''),
    CONSTRAINT chk_dlq_records_stream_id_nonempty CHECK (stream_id IS NULL OR btrim(stream_id) <> ''),
    CONSTRAINT chk_dlq_records_sha256_hex CHECK (sha256_hash ~ '^[0-9a-f]{64}$'),
    CONSTRAINT chk_dlq_records_raw_bytes_sha256 CHECK (raw_bytes IS NULL OR encode(sha256(raw_bytes), 'hex') = sha256_hash),
    CONSTRAINT chk_dlq_records_error_code_nonempty CHECK (btrim(error_code) <> ''),
    CONSTRAINT chk_dlq_records_error_detail_nonempty CHECK (btrim(error_detail) <> ''),
    CONSTRAINT chk_dlq_records_retry_count_nonneg CHECK (retry_count >= 0)
);

-- Indexes (raw_forensic_events.sha256_hash is already indexed by UNIQUE constraint)
CREATE INDEX IF NOT EXISTS idx_raw_forensic_events_source_ingested
    ON raw_forensic_events (source_type, ingested_at DESC);

CREATE INDEX IF NOT EXISTS idx_ocsf_events_raw_event_id
    ON ocsf_events (raw_event_id);

CREATE INDEX IF NOT EXISTS idx_ocsf_events_raw_sha256
    ON ocsf_events (raw_sha256);

CREATE INDEX IF NOT EXISTS idx_ocsf_events_class_time
    ON ocsf_events (class_uid, event_time DESC);

CREATE INDEX IF NOT EXISTS idx_ocsf_events_normalized_payload_gin
    ON ocsf_events USING GIN (normalized_payload jsonb_path_ops);

CREATE INDEX IF NOT EXISTS idx_dlq_records_failed_at
    ON dlq_records (failed_at DESC);

CREATE INDEX IF NOT EXISTS idx_dlq_records_sha256
    ON dlq_records (sha256_hash);
