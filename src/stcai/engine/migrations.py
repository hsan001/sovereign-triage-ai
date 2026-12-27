"""Idempotent Phase 3 PostgreSQL DDL for dedicated schema stcai_engine."""

from __future__ import annotations

from typing import Any

# Distinct signed 64-bit advisory lock ID (Phase 2 uses 7301928471029384).
ENGINE_MIGRATION_LOCK_ID = 7301928471029385

_ENGINE_SCHEMA_STATEMENTS: tuple[str, ...] = (
    "CREATE SCHEMA IF NOT EXISTS stcai_engine;",
    "REVOKE CREATE ON SCHEMA stcai_engine FROM PUBLIC;",
    """
    CREATE TABLE IF NOT EXISTS stcai_engine.dag_nodes (
        id                 BIGSERIAL   PRIMARY KEY,
        node_key           TEXT        NOT NULL UNIQUE,
        hostname           TEXT        NOT NULL,
        node_type          TEXT        NOT NULL,
        entity_uid         TEXT,
        pid                INTEGER,
        generation         INTEGER     NOT NULL DEFAULT 0,
        cycle_version      INTEGER     NOT NULL DEFAULT 0,
        topo_depth         INTEGER     NOT NULL DEFAULT 0,
        risk_score         SMALLINT    NOT NULL DEFAULT 0,
        attributes         JSONB       NOT NULL DEFAULT '{}'::jsonb,
        first_event_time   TIMESTAMPTZ NOT NULL,
        last_event_time    TIMESTAMPTZ NOT NULL,
        last_ocsf_event_id BIGINT      REFERENCES public.ocsf_events(id) ON DELETE RESTRICT,
        updated_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        CONSTRAINT chk_engine_dag_nodes_key_nonempty CHECK (btrim(node_key) <> ''),
        CONSTRAINT chk_engine_dag_nodes_host_nonempty CHECK (btrim(hostname) <> ''),
        CONSTRAINT chk_engine_dag_nodes_type_valid CHECK (node_type IN ('process', 'file', 'network')),
        CONSTRAINT chk_engine_dag_nodes_pid_nonneg CHECK (pid IS NULL OR pid >= 0),
        CONSTRAINT chk_engine_dag_nodes_generation_nonneg CHECK (generation >= 0),
        CONSTRAINT chk_engine_dag_nodes_cycle_version_nonneg CHECK (cycle_version >= 0),
        CONSTRAINT chk_engine_dag_nodes_topo_depth_nonneg CHECK (topo_depth >= 0),
        CONSTRAINT chk_engine_dag_nodes_risk_range CHECK (risk_score BETWEEN 0 AND 100),
        CONSTRAINT chk_engine_dag_nodes_attrs_object CHECK (jsonb_typeof(attributes) = 'object'),
        CONSTRAINT chk_engine_dag_nodes_time_order CHECK (last_event_time >= first_event_time)
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS stcai_engine.dag_edges (
        id             BIGSERIAL   PRIMARY KEY,
        hostname       TEXT        NOT NULL,
        source_node_id BIGINT      NOT NULL REFERENCES stcai_engine.dag_nodes(id) ON DELETE RESTRICT,
        target_node_id BIGINT      NOT NULL REFERENCES stcai_engine.dag_nodes(id) ON DELETE RESTRICT,
        relation       TEXT        NOT NULL,
        ocsf_event_id  BIGINT      NOT NULL REFERENCES public.ocsf_events(id) ON DELETE RESTRICT,
        class_uid      INTEGER     NOT NULL,
        activity_id    INTEGER     NOT NULL,
        raw_sha256     CHAR(64)    NOT NULL,
        event_time     TIMESTAMPTZ NOT NULL,
        weight         DOUBLE PRECISION NOT NULL DEFAULT 1.0,
        created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        CONSTRAINT chk_engine_dag_edges_host_nonempty CHECK (btrim(hostname) <> ''),
        CONSTRAINT chk_engine_dag_edges_no_self_loop CHECK (source_node_id <> target_node_id),
        CONSTRAINT chk_engine_dag_edges_relation_fmt CHECK (relation ~ '^[A-Z][A-Z0-9_]{1,31}$'),
        CONSTRAINT chk_engine_dag_edges_class_nonneg CHECK (class_uid >= 0),
        CONSTRAINT chk_engine_dag_edges_activity_nonneg CHECK (activity_id >= 0),
        CONSTRAINT chk_engine_dag_edges_sha256_hex CHECK (raw_sha256 ~ '^[0-9a-f]{64}$'),
        CONSTRAINT chk_engine_dag_edges_weight_range CHECK (weight > 0.0 AND weight <= 1.0),
        CONSTRAINT uq_engine_dag_edges_identity UNIQUE (source_node_id, target_node_id, relation, ocsf_event_id)
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS stcai_engine.detection_alerts (
        id                   BIGSERIAL   PRIMARY KEY,
        alert_fingerprint    CHAR(64)    NOT NULL UNIQUE,
        rule_id              TEXT        NOT NULL,
        rule_version         TEXT        NOT NULL DEFAULT '1.0.0',
        rule_title           TEXT        NOT NULL,
        severity             TEXT        NOT NULL,
        hostname             TEXT        NOT NULL,
        ocsf_event_id        BIGINT      NOT NULL REFERENCES public.ocsf_events(id) ON DELETE RESTRICT,
        raw_sha256           CHAR(64)    NOT NULL,
        root_node_key        TEXT,
        matched_node_key     TEXT,
        mitre_attack_version TEXT        NOT NULL DEFAULT '20.2',
        mitre_tactics        JSONB       NOT NULL DEFAULT '[]'::jsonb,
        mitre_techniques     JSONB       NOT NULL DEFAULT '[]'::jsonb,
        evidence_sha256s     JSONB       NOT NULL DEFAULT '[]'::jsonb,
        dag_subgraph         JSONB       NOT NULL DEFAULT '{}'::jsonb,
        transpiled_queries   JSONB       NOT NULL DEFAULT '{}'::jsonb,
        event_time           TIMESTAMPTZ NOT NULL,
        detected_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        CONSTRAINT chk_engine_alerts_fp_hex CHECK (alert_fingerprint ~ '^[0-9a-f]{64}$'),
        CONSTRAINT chk_engine_alerts_rule_id_nonempty CHECK (btrim(rule_id) <> ''),
        CONSTRAINT chk_engine_alerts_rule_ver_nonempty CHECK (btrim(rule_version) <> ''),
        CONSTRAINT chk_engine_alerts_title_nonempty CHECK (btrim(rule_title) <> ''),
        CONSTRAINT chk_engine_alerts_severity_valid CHECK (
            severity IN ('informational', 'low', 'medium', 'high', 'critical')
        ),
        CONSTRAINT chk_engine_alerts_host_nonempty CHECK (btrim(hostname) <> ''),
        CONSTRAINT chk_engine_alerts_sha256_hex CHECK (raw_sha256 ~ '^[0-9a-f]{64}$'),
        CONSTRAINT chk_engine_alerts_attack_ver CHECK (mitre_attack_version ~ '^[0-9]+\\.[0-9]+(\\.[0-9]+)?$'),
        CONSTRAINT chk_engine_alerts_tactics_array CHECK (jsonb_typeof(mitre_tactics) = 'array'),
        CONSTRAINT chk_engine_alerts_techniques_array CHECK (jsonb_typeof(mitre_techniques) = 'array'),
        CONSTRAINT chk_engine_alerts_evidence_array CHECK (jsonb_typeof(evidence_sha256s) = 'array'),
        CONSTRAINT chk_engine_alerts_subgraph_object CHECK (jsonb_typeof(dag_subgraph) = 'object'),
        CONSTRAINT chk_engine_alerts_queries_object CHECK (jsonb_typeof(transpiled_queries) = 'object')
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS stcai_engine.engine_watermarks (
        consumer_name      TEXT        PRIMARY KEY,
        last_ocsf_event_id BIGINT      NOT NULL DEFAULT 0,
        last_event_time    TIMESTAMPTZ,
        events_processed   BIGINT      NOT NULL DEFAULT 0,
        nodes_evicted      BIGINT      NOT NULL DEFAULT 0,
        edges_evicted      BIGINT      NOT NULL DEFAULT 0,
        updated_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        CONSTRAINT chk_engine_wm_consumer_fmt CHECK (consumer_name ~ '^[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,63}$'),
        CONSTRAINT chk_engine_wm_last_event_nonneg CHECK (last_ocsf_event_id >= 0),
        CONSTRAINT chk_engine_wm_processed_nonneg CHECK (events_processed >= 0),
        CONSTRAINT chk_engine_wm_nodes_evicted_nonneg CHECK (nodes_evicted >= 0),
        CONSTRAINT chk_engine_wm_edges_evicted_nonneg CHECK (edges_evicted >= 0)
    );
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_engine_dag_nodes_last_event_time
        ON stcai_engine.dag_nodes (last_event_time ASC, id ASC);
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_engine_dag_nodes_host_last_seen
        ON stcai_engine.dag_nodes (hostname, last_event_time DESC);
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_engine_dag_nodes_host_entity
        ON stcai_engine.dag_nodes (hostname, entity_uid)
        WHERE entity_uid IS NOT NULL;
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_engine_dag_edges_target_node_id
        ON stcai_engine.dag_edges (target_node_id);
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_engine_dag_edges_event_time_id
        ON stcai_engine.dag_edges (event_time ASC, id ASC);
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_engine_dag_edges_ocsf_event_id
        ON stcai_engine.dag_edges (ocsf_event_id);
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_engine_detection_alerts_detected_at
        ON stcai_engine.detection_alerts (detected_at DESC);
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_engine_detection_alerts_host_time
        ON stcai_engine.detection_alerts (hostname, event_time DESC);
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_engine_detection_alerts_rule_id
        ON stcai_engine.detection_alerts (rule_id, event_time DESC);
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_engine_detection_alerts_ocsf_event_id
        ON stcai_engine.detection_alerts (ocsf_event_id);
    """,
)


def ensure_engine_schema(conn: Any) -> None:
    """Create schema stcai_engine and Phase 3 tables idempotently under an advisory lock."""
    with conn.transaction():
        with conn.cursor() as cur:
            cur.execute("SELECT pg_advisory_xact_lock(%s)", (ENGINE_MIGRATION_LOCK_ID,))
            for statement in _ENGINE_SCHEMA_STATEMENTS:
                cur.execute(statement)


__all__ = [
    "ENGINE_MIGRATION_LOCK_ID",
    "ensure_engine_schema",
]
