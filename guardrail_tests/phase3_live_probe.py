"""Air-gapped Phase 3 live E2E probe executed inside sovereign-triage-ai_stcai_airgap."""

from __future__ import annotations

import json
import os
from pathlib import Path
import sys
import uuid

from psycopg import errors as pg_errors

import stcai
from stcai.engine import (
    EngineConfig,
    EngineStore,
    EngineStoreConfig,
    SigmaEngine,
    SlidingWindowPasteEngine,
    create_engine_pool,
    load_builtin_rules,
)
from stcai.ingestor import load_auditd_group_frames, load_sysmon_xml_frames
from stcai.normalizer import OcsfTelemetryNormalizer
from stcai.storage import ForensicRepository, ForensicStorageConfig

EXPECTED_PUBLIC_TABLES = ["dlq_records", "ocsf_events", "raw_forensic_events"]
EXPECTED_ENGINE_TABLES = ["dag_edges", "dag_nodes", "detection_alerts", "engine_watermarks"]


def _read_vm_hwm_mib() -> float:
    status_path = Path("/proc/self/status")
    if not status_path.is_file():
        return 0.0
    for line in status_path.read_text(encoding="utf-8").splitlines():
        if line.startswith("VmHWM:"):
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                return round(int(parts[1]) / 1024.0, 2)
    return 0.0


def _public_snapshot(conn: object) -> dict[str, object]:
    with conn.cursor() as cur:  # type: ignore[attr-defined]
        cur.execute(
            """
            SELECT table_name FROM information_schema.tables
            WHERE table_schema = 'public' AND table_type = 'BASE TABLE'
            ORDER BY table_name
            """
        )
        public_tables = [str(r[0]) for r in cur.fetchall()]
        cur.execute("SELECT COUNT(*), COALESCE(MAX(id), 0) FROM public.raw_forensic_events")
        raw_count, raw_max_id = cur.fetchone()
        cur.execute("SELECT COUNT(*), COALESCE(MAX(id), 0) FROM public.ocsf_events")
        ocsf_count, ocsf_max_id = cur.fetchone()
        cur.execute("SELECT COUNT(*), COALESCE(MAX(id), 0) FROM public.dlq_records")
        dlq_count, dlq_max_id = cur.fetchone()
        cur.execute(
            """
            SELECT COUNT(*) FROM public.ocsf_events o
            JOIN public.raw_forensic_events r ON r.id = o.raw_event_id
            WHERE o.raw_sha256 <> r.sha256_hash
            """
        )
        mismatches = int(cur.fetchone()[0])
    return {
        "public_tables": public_tables,
        "raw_count": int(raw_count),
        "raw_max_id": int(raw_max_id),
        "ocsf_count": int(ocsf_count),
        "ocsf_max_id": int(ocsf_max_id),
        "dlq_count": int(dlq_count),
        "dlq_max_id": int(dlq_max_id),
        "mismatches": mismatches,
    }


def _verify_append_only_rollback_safe(pool: object) -> list[str]:
    """Verify raw_forensic_events triggers using an explicit rollback-only transaction."""
    blocked_ops: list[str] = []
    with pool.connection() as conn:  # type: ignore[attr-defined]
        if conn.autocommit:
            conn.autocommit = False
        try:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT tgname FROM pg_trigger
                    WHERE tgrelid = 'public.raw_forensic_events'::regclass
                      AND NOT tgisinternal
                      AND tgenabled IN ('O', 'A')
                    ORDER BY tgname
                    """
                )
                triggers = [str(r[0]) for r in cur.fetchall()]
                if "trg_raw_forensic_events_append_only_row" not in triggers:
                    raise RuntimeError(f"Missing row append-only trigger: {triggers}")
                if "trg_raw_forensic_events_append_only_truncate" not in triggers:
                    raise RuntimeError(f"Missing truncate append-only trigger: {triggers}")

                cur.execute("SELECT id FROM public.raw_forensic_events ORDER BY id ASC LIMIT 1")
                row = cur.fetchone()
                probes: list[tuple[str, str, tuple[object, ...]]] = []
                if row is not None:
                    target_id = int(row[0])
                    probes.extend(
                        [
                            (
                                "UPDATE",
                                "UPDATE public.raw_forensic_events SET source_type = 'probe' WHERE id = %s",
                                (target_id,),
                            ),
                            (
                                "DELETE",
                                "DELETE FROM public.raw_forensic_events WHERE id = %s",
                                (target_id,),
                            ),
                        ]
                    )
                probes.append(
                    (
                        "TRUNCATE",
                        "TRUNCATE TABLE public.ocsf_events, public.raw_forensic_events CASCADE",
                        (),
                    )
                )
                for op_name, stmt, params in probes:
                    cur.execute("SAVEPOINT sp_p3_append_only")
                    try:
                        cur.execute(stmt, params)
                    except pg_errors.IntegrityConstraintViolation as exc:
                        if "append-only" not in str(exc).lower():
                            raise RuntimeError(f"Unexpected integrity error on {op_name}: {exc}") from exc
                        cur.execute("ROLLBACK TO SAVEPOINT sp_p3_append_only")
                        blocked_ops.append(op_name)
                    else:
                        raise RuntimeError(f"Append-only trigger failed to block {op_name}")
                cur.execute("RELEASE SAVEPOINT sp_p3_append_only")
        finally:
            conn.rollback()
    return blocked_ops


def main() -> int:
    # Confirm imports resolve from installed wheel (not shadowed by /app/src).
    stcai_file = str(Path(stcai.__file__).resolve())
    if "site-packages" not in stcai_file:
        raise RuntimeError(f"Expected wheel import from site-packages, got {stcai_file}")

    rules = load_builtin_rules()
    if len(rules) < 6:
        raise RuntimeError(f"Expected >= 6 packaged Sigma v2 rules, got {len(rules)}")

    run_id = uuid.uuid4().hex[:10]
    consumer_name = f"p3-probe-{run_id}"
    pg_config = ForensicStorageConfig(
        host="postgres",
        port=5432,
        dbname=os.environ.get("POSTGRES_DB", "stcai_forensics"),
        user=os.environ.get("POSTGRES_USER", "stcai"),
        password=os.environ.get("POSTGRES_PASSWORD", ""),
        min_size=1,
        max_size=4,
    )
    pool = create_engine_pool(pg_config)

    with pool:
        pool.wait(timeout=10.0)
        # Ensure base Phase 2 schema and seed deterministic replay rows ONLY if public.ocsf_events is empty.
        forensic_repo = ForensicRepository(pool)
        forensic_repo.ensure_schema()

        with pool.connection() as conn:
            before_snap = _public_snapshot(conn)

        if before_snap["ocsf_count"] == 0:
            normalizer = OcsfTelemetryNormalizer()
            for idx, frame in enumerate(load_sysmon_xml_frames() + load_auditd_group_frames()):
                res = normalizer.normalize_raw(frame.raw_bytes, frame.source_type, expected_sha256=frame.raw_sha256)
                forensic_repo.persist_normalization_result(res, stream_id=f"p3-seed-{run_id}-{idx}")
            with pool.connection() as conn:
                before_snap = _public_snapshot(conn)

        if before_snap["public_tables"] != EXPECTED_PUBLIC_TABLES:
            raise RuntimeError(f"Unexpected public tables: {before_snap['public_tables']}")
        if before_snap["mismatches"] != 0:
            raise RuntimeError(f"Found cross-table raw_sha256 mismatches: {before_snap['mismatches']}")

        engine_cfg = EngineConfig(window_seconds=3600, max_nodes=256, max_edges=512)
        store_cfg = EngineStoreConfig(consumer_name=consumer_name, batch_size=200, engine_config=engine_cfg)
        dag_engine = SlidingWindowPasteEngine(config=engine_cfg)
        sigma_engine = SigmaEngine(rules=rules)
        store = EngineStore(pool=pool, dag_engine=dag_engine, sigma_engine=sigma_engine, config=store_cfg)

        # Idempotent schema creation twice.
        store.ensure_schema()
        store.ensure_schema()

        with pool.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT table_name FROM information_schema.tables
                    WHERE table_schema = 'stcai_engine' AND table_type = 'BASE TABLE'
                    ORDER BY table_name
                    """
                )
                engine_tables = [str(r[0]) for r in cur.fetchall()]
                if engine_tables != EXPECTED_ENGINE_TABLES:
                    raise RuntimeError(f"Unexpected stcai_engine tables: {engine_tables}")
                cur.execute("SELECT has_schema_privilege('public', 'stcai_engine', 'CREATE')")
                if bool(cur.fetchone()[0]):
                    raise RuntimeError("PUBLIC must not hold CREATE on schema stcai_engine")

        # Consume all unread public.ocsf_events incrementally by watermark.
        first_stats = store.process_next_batch()
        while first_stats.events_polled == store_cfg.batch_size:
            nxt = store.process_next_batch()
            if nxt.events_polled == 0:
                break
            first_stats = nxt

        # Second poll must be an idempotent no-op.
        noop_stats = store.process_next_batch()
        if noop_stats.events_processed != 0 or noop_stats.alerts_inserted != 0:
            raise RuntimeError(f"Expected idempotent no-op second poll, got {noop_stats}")

        with pool.connection() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT COUNT(*) FROM stcai_engine.dag_nodes")
                db_nodes = int(cur.fetchone()[0])
                cur.execute("SELECT COUNT(*) FROM stcai_engine.dag_edges")
                db_edges = int(cur.fetchone()[0])
                cur.execute("SELECT COUNT(*) FROM stcai_engine.detection_alerts")
                db_alerts = int(cur.fetchone()[0])
                cur.execute(
                    """
                    SELECT COUNT(*) FROM stcai_engine.detection_alerts a
                    JOIN public.ocsf_events o ON o.id = a.ocsf_event_id
                    WHERE a.raw_sha256 <> o.raw_sha256
                    """
                )
                alert_sha_mismatches = int(cur.fetchone()[0])
                if alert_sha_mismatches != 0:
                    raise RuntimeError(f"Alert SHA-256 binding mismatches: {alert_sha_mismatches}")

                cur.execute(
                    """
                    SELECT COUNT(*) FROM stcai_engine.dag_edges e
                    JOIN public.ocsf_events o ON o.id = e.ocsf_event_id
                    WHERE e.raw_sha256 <> o.raw_sha256
                    """
                )
                edge_sha_mismatches = int(cur.fetchone()[0])
                if edge_sha_mismatches != 0:
                    raise RuntimeError(f"Edge SHA-256 binding mismatches: {edge_sha_mismatches}")

                cur.execute(
                    "SELECT last_ocsf_event_id, events_processed FROM stcai_engine.engine_watermarks WHERE consumer_name = %s",
                    (consumer_name,),
                )
                wm_row = cur.fetchone()
                if wm_row is None or int(wm_row[0]) != int(before_snap["ocsf_max_id"]):
                    raise RuntimeError(f"Watermark did not reach ocsf_max_id={before_snap['ocsf_max_id']}: {wm_row}")

        # Verify ON DELETE RESTRICT in a dedicated rollback-only transaction.
        restrict_ok = False
        with pool.connection() as restrict_conn:
            if restrict_conn.autocommit:
                restrict_conn.autocommit = False
            try:
                with restrict_conn.cursor() as cur:
                    cur.execute("SELECT source_node_id FROM stcai_engine.dag_edges LIMIT 1")
                    edge_src = cur.fetchone()
                    if edge_src is not None:
                        cur.execute("SAVEPOINT sp_restrict")
                        try:
                            cur.execute("DELETE FROM stcai_engine.dag_nodes WHERE id = %s", (int(edge_src[0]),))
                        except pg_errors.ForeignKeyViolation:
                            cur.execute("ROLLBACK TO SAVEPOINT sp_restrict")
                            restrict_ok = True
                        else:
                            raise RuntimeError("ON DELETE RESTRICT failed on stcai_engine.dag_nodes")
                        cur.execute("RELEASE SAVEPOINT sp_restrict")
            finally:
                restrict_conn.rollback()

        # Exercise real SQL eviction CTE safely without wiping active replay data.
        evicted_edges_sql, evicted_nodes_sql = store.evict_db_state(
            window_seconds=3600,
            max_nodes=256,
            max_edges=512,
        )

        # Verify append-only protection on raw_forensic_events without mutating history.
        blocked_ops = _verify_append_only_rollback_safe(pool)

        with pool.connection() as conn:
            after_snap = _public_snapshot(conn)
        if after_snap != before_snap:
            raise RuntimeError(f"public schema drifted during Phase 3 probe: {before_snap} -> {after_snap}")

        # Clean up this probe's watermark record only (leave idempotent DAG/alerts intact).
        with pool.connection() as conn:
            with conn.transaction():
                with conn.cursor() as cur:
                    cur.execute(
                        "DELETE FROM stcai_engine.engine_watermarks WHERE consumer_name = %s",
                        (consumer_name,),
                    )

        vm_hwm_mib = _read_vm_hwm_mib()
        if vm_hwm_mib >= 512.0:
            raise RuntimeError(f"Probe peak RSS {vm_hwm_mib} MiB exceeded 512 MiB cap")

        summary = {
            "wheel_rules_count": len(rules),
            "public_tables": after_snap["public_tables"],
            "engine_tables": engine_tables,
            "db_nodes": db_nodes,
            "db_edges": db_edges,
            "db_alerts": db_alerts,
            "evicted_edges_sql": evicted_edges_sql,
            "evicted_nodes_sql": evicted_nodes_sql,
            "noop_processed": noop_stats.events_processed,
            "restrict_ok": restrict_ok,
            "blocked_ops": blocked_ops,
            "peak_rss_mib": vm_hwm_mib,
            "ocsf_max_id": after_snap["ocsf_max_id"],
            "watermark_id": int(wm_row[0]),
        }

    print(json.dumps(summary))
    return 0


if __name__ == "__main__":
    sys.exit(main())
