"""Idempotent Phase 2 PostgreSQL schema migration and append-only trigger setup."""

from __future__ import annotations

from typing import Any

MIGRATION_LOCK_ID = 7301928471029384

_SCHEMA_STATEMENTS: tuple[str, ...] = (
    "REVOKE CREATE ON SCHEMA public FROM PUBLIC;",
    """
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
        CONSTRAINT chk_raw_forensic_events_raw_bytes_sha256 CHECK (
            raw_bytes IS NULL OR encode(sha256(raw_bytes), 'hex') = sha256_hash
        )
    );
    """,
    """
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
        CONSTRAINT chk_ocsf_events_version_semver CHECK (ocsf_version ~ '^[0-9]+\\.[0-9]+\\.[0-9]+$'),
        CONSTRAINT chk_ocsf_events_category_uid_nonneg CHECK (category_uid >= 0),
        CONSTRAINT chk_ocsf_events_class_uid_nonneg CHECK (class_uid >= 0),
        CONSTRAINT chk_ocsf_events_activity_id_nonneg CHECK (activity_id >= 0),
        CONSTRAINT chk_ocsf_events_severity_id_valid CHECK (severity_id IN (0, 1, 2, 3, 4, 5, 6, 99)),
        CONSTRAINT chk_ocsf_events_normalized_object CHECK (jsonb_typeof(normalized_payload) = 'object')
    );
    """,
    """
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
        CONSTRAINT chk_dlq_records_raw_bytes_sha256 CHECK (
            raw_bytes IS NULL OR encode(sha256(raw_bytes), 'hex') = sha256_hash
        ),
        CONSTRAINT chk_dlq_records_error_code_nonempty CHECK (btrim(error_code) <> ''),
        CONSTRAINT chk_dlq_records_error_detail_nonempty CHECK (btrim(error_detail) <> ''),
        CONSTRAINT chk_dlq_records_retry_count_nonneg CHECK (retry_count >= 0)
    );
    """,
    "ALTER TABLE public.raw_forensic_events ADD COLUMN IF NOT EXISTS raw_bytes BYTEA;",
    "ALTER TABLE public.dlq_records ADD COLUMN IF NOT EXISTS raw_bytes BYTEA;",
    """
    DO $$
    BEGIN
        IF NOT EXISTS (
            SELECT 1 FROM pg_constraint
            WHERE conname = 'chk_raw_forensic_events_raw_bytes_sha256'
              AND conrelid = 'public.raw_forensic_events'::regclass
        ) THEN
            ALTER TABLE public.raw_forensic_events
                ADD CONSTRAINT chk_raw_forensic_events_raw_bytes_sha256
                CHECK (raw_bytes IS NULL OR encode(sha256(raw_bytes), 'hex') = sha256_hash);
        END IF;

        IF NOT EXISTS (
            SELECT 1 FROM pg_constraint
            WHERE conname = 'chk_dlq_records_raw_bytes_sha256'
              AND conrelid = 'public.dlq_records'::regclass
        ) THEN
            ALTER TABLE public.dlq_records
                ADD CONSTRAINT chk_dlq_records_raw_bytes_sha256
                CHECK (raw_bytes IS NULL OR encode(sha256(raw_bytes), 'hex') = sha256_hash);
        END IF;
    END $$;
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_raw_forensic_events_source_ingested
        ON raw_forensic_events (source_type, ingested_at DESC);
    """,
    "CREATE INDEX IF NOT EXISTS idx_ocsf_events_raw_event_id ON ocsf_events (raw_event_id);",
    "CREATE INDEX IF NOT EXISTS idx_ocsf_events_raw_sha256 ON ocsf_events (raw_sha256);",
    "CREATE INDEX IF NOT EXISTS idx_ocsf_events_class_time ON ocsf_events (class_uid, event_time DESC);",
    """
    CREATE INDEX IF NOT EXISTS idx_ocsf_events_normalized_payload_gin
        ON ocsf_events USING GIN (normalized_payload jsonb_path_ops);
    """,
    "CREATE INDEX IF NOT EXISTS idx_dlq_records_failed_at ON dlq_records (failed_at DESC);",
    "CREATE INDEX IF NOT EXISTS idx_dlq_records_sha256 ON dlq_records (sha256_hash);",
    """
    CREATE OR REPLACE FUNCTION public.stcai_enforce_append_only()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, public
    AS $$
    BEGIN
        RAISE EXCEPTION 'Table %.% is append-only; % is prohibited',
            TG_TABLE_SCHEMA, TG_TABLE_NAME, TG_OP
            USING ERRCODE = 'integrity_constraint_violation';
    END;
    $$;
    """,
    """
    DO $$
    BEGIN
        IF NOT EXISTS (
            SELECT 1 FROM pg_trigger
            WHERE tgname = 'trg_raw_forensic_events_append_only_row'
              AND tgrelid = 'public.raw_forensic_events'::regclass
        ) THEN
            CREATE TRIGGER trg_raw_forensic_events_append_only_row
                BEFORE UPDATE OR DELETE ON public.raw_forensic_events
                FOR EACH ROW
                EXECUTE FUNCTION public.stcai_enforce_append_only();
        END IF;

        IF NOT EXISTS (
            SELECT 1 FROM pg_trigger
            WHERE tgname = 'trg_raw_forensic_events_append_only_truncate'
              AND tgrelid = 'public.raw_forensic_events'::regclass
        ) THEN
            CREATE TRIGGER trg_raw_forensic_events_append_only_truncate
                BEFORE TRUNCATE ON public.raw_forensic_events
                FOR EACH STATEMENT
                EXECUTE FUNCTION public.stcai_enforce_append_only();
        END IF;
    END $$;
    """,
)


def ensure_schema(conn: Any) -> None:
    """Apply Phase 2 additive DDL and append-only triggers idempotently in one transaction."""
    with conn.transaction():
        with conn.cursor() as cur:
            cur.execute("SELECT pg_advisory_xact_lock(%s)", (MIGRATION_LOCK_ID,))
            for statement in _SCHEMA_STATEMENTS:
                cur.execute(statement)
