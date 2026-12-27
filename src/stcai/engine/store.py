"""Bounded PostgreSQL persistence and incremental watermark store for stcai_engine."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import hashlib
import math
import re
from typing import Any

from psycopg.types.json import Jsonb
from psycopg_pool import ConnectionPool
from pydantic import TypeAdapter

from stcai.engine.dag import SlidingWindowPasteEngine
from stcai.engine.migrations import ensure_engine_schema
from stcai.engine.models import DetectionMatch, EngineConfig, PasteDagEdge, PasteDagNode
from stcai.engine.sigma import SigmaEngine
from stcai.normalizer.ocsf import OcsfEvent
from stcai.normalizer.sanitization import sanitize_json_value, sanitize_str_for_pg
from stcai.storage.repository import ForensicStorageConfig, redact_connection_error

_CONSUMER_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,63}$")
_QUOTED_SECRET_RE = re.compile(
    r"((?:password|passwd|pwd|secret|token|api_key)\s*=\s*)(?:'[^']*'|\"[^\"]*\"|\S+)",
    flags=re.IGNORECASE,
)
_BEARER_RE = re.compile(r"(Bearer\s+)\S+", flags=re.IGNORECASE)
_OCSF_EVENT_ADAPTER: TypeAdapter[OcsfEvent] = TypeAdapter(OcsfEvent)
_MAX_JSONB_DEPTH = 12


def redact_engine_error(exc: Exception) -> str:
    """Redact credentials, quoted passwords, tokens, and API keys from error messages."""
    msg = redact_connection_error(exc)
    msg = _QUOTED_SECRET_RE.sub(r"\1[REDACTED]", msg)
    msg = _BEARER_RE.sub(r"\1[REDACTED]", msg)
    return msg


def _sanitize_jsonb_strict(value: Any, depth: int = 0) -> Any:
    if depth > _MAX_JSONB_DEPTH:
        raise ValueError(f"JSONB payload nesting exceeded {_MAX_JSONB_DEPTH}")
    if isinstance(value, float):
        if math.isnan(value) or math.isinf(value):
            raise ValueError("Non-finite float rejected for PostgreSQL JSONB")
        return value
    if isinstance(value, dict):
        return {
            sanitize_str_for_pg(str(k), max_chars=255): _sanitize_jsonb_strict(v, depth + 1)
            for k, v in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [_sanitize_jsonb_strict(item, depth + 1) for item in value]
    if isinstance(value, str):
        return sanitize_str_for_pg(value)
    if isinstance(value, (int, bool)) or value is None:
        return value
    if isinstance(value, datetime):
        ts = value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)
        return ts.isoformat()
    return sanitize_json_value(str(value))


def _consumer_lock_id(consumer_name: str) -> int:
    digest = hashlib.sha256(f"stcai_engine_consumer:{consumer_name}".encode("utf-8")).digest()
    return int.from_bytes(digest[:8], byteorder="big", signed=False) & 0x7FFFFFFFFFFFFFFF


@dataclass(frozen=True)
class EngineStoreConfig:
    """Bounded store settings sized safely for a 512 MiB PostgreSQL container."""

    consumer_name: str = "stcai-engine-v2"
    batch_size: int = 200
    evict_db_chunk_size: int = 1000
    engine_config: EngineConfig = field(default_factory=EngineConfig)

    def __post_init__(self) -> None:
        if not _CONSUMER_NAME_RE.match(self.consumer_name):
            raise ValueError(f"Invalid consumer_name: {self.consumer_name!r}")
        if not (1 <= self.batch_size <= 2000):
            raise ValueError("batch_size must be between 1 and 2000")
        if not (1 <= self.evict_db_chunk_size <= 5000):
            raise ValueError("evict_db_chunk_size must be between 1 and 5000")


@dataclass(frozen=True)
class EngineBatchStats:
    """Accounting summary for one incremental EngineStore poll-and-persist cycle."""

    events_polled: int = 0
    events_processed: int = 0
    nodes_upserted: int = 0
    edges_inserted: int = 0
    alerts_inserted: int = 0
    nodes_evicted: int = 0
    edges_evicted: int = 0
    new_watermark_id: int = 0
    skipped_locked: bool = False


def create_engine_pool(config: ForensicStorageConfig) -> ConnectionPool[Any]:
    """Create a closed psycopg_pool.ConnectionPool enforcing max_size <= 4."""
    if config.max_size < 1 or config.max_size > 4:
        raise ValueError(f"Engine connection pool max_size must be between 1 and 4, got {config.max_size}")
    if config.min_size < 0 or config.min_size > config.max_size:
        raise ValueError("Invalid min_size for engine connection pool")
    return ConnectionPool(
        kwargs=config.to_conninfo_kwargs(),
        min_size=config.min_size,
        max_size=config.max_size,
        timeout=10.0,
        max_lifetime=1800.0,
        max_idle=300.0,
        num_workers=2,
        check=ConnectionPool.check_connection,
        open=False,
    )


class EngineStore:
    """Incremental watermark consumer persisting PASTE DAG state and Sigma v2 alerts."""

    def __init__(
        self,
        pool: Any,
        dag_engine: SlidingWindowPasteEngine | None = None,
        sigma_engine: SigmaEngine | None = None,
        config: EngineStoreConfig | None = None,
    ) -> None:
        pool_max = getattr(pool, "max_size", None)
        if isinstance(pool_max, int) and pool_max > 4:
            raise ValueError(f"EngineStore requires pool max_size <= 4, got {pool_max}")
        self.pool = pool
        self.config = config or EngineStoreConfig()
        self.dag_engine = dag_engine or SlidingWindowPasteEngine(config=self.config.engine_config)
        self.sigma_engine = sigma_engine or SigmaEngine()

    def ensure_schema(self) -> None:
        """Apply idempotent stcai_engine DDL without modifying public tables."""
        with self.pool.connection() as conn:
            ensure_engine_schema(conn)

    def read_watermark(self) -> int:
        """Read the current last_ocsf_event_id watermark for this consumer."""
        with self.pool.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT last_ocsf_event_id FROM stcai_engine.engine_watermarks WHERE consumer_name = %s",
                    (self.config.consumer_name,),
                )
                row = cur.fetchone()
                return int(row[0]) if row is not None else 0

    def process_next_batch(self) -> EngineBatchStats:
        """Poll unread public.ocsf_events, update DAG/Sigma in memory, and commit atomically."""
        watermark_id = self.read_watermark()
        rows = self._poll_unread_events(watermark_id, self.config.batch_size)
        if not rows:
            return EngineBatchStats(new_watermark_id=watermark_id)

        parsed_items: list[tuple[int, str, OcsfEvent]] = []
        max_polled_id = watermark_id
        max_event_time: datetime | None = None
        for ocsf_id, raw_sha, payload in rows:
            max_polled_id = max(max_polled_id, ocsf_id)
            if not isinstance(payload, dict):
                continue
            event = _OCSF_EVENT_ADAPTER.validate_python(payload)
            if event.raw_sha256 != raw_sha:
                raise ValueError(f"OCSF event {ocsf_id} payload raw_sha256 does not match column digest")
            parsed_items.append((ocsf_id, raw_sha, event))
            if max_event_time is None or event.event_time > max_event_time:
                max_event_time = event.event_time

        # Evaluate chronologically in memory (no DB lock held across graph/Sigma work).
        priority = {1007: 0, 4001: 1, 1001: 2}
        ordered_items = sorted(
            parsed_items,
            key=lambda item: (item[2].event_time, priority.get(item[2].class_uid, 9), item[0]),
        )
        matches_to_persist: list[tuple[DetectionMatch, dict[str, Any]]] = []
        node_key_by_event_id: dict[int, str] = {}

        for ocsf_id, _raw_sha, event in ordered_items:
            node_key = self.dag_engine.add_event(event, ocsf_event_id=ocsf_id, auto_evict=False)
            node_key_by_event_id[ocsf_id] = node_key
            event_matches = self.sigma_engine.evaluate_event(
                event,
                ocsf_event_id=ocsf_id,
                matched_node_key=node_key,
                root_node_key=node_key,
                evidence_sha256s=(event.raw_sha256,),
            )
            for match in event_matches:
                self.dag_engine.apply_sigma_match(
                    node_key=node_key,
                    level=match.severity,
                    rule_id=match.rule_id,
                    mitre_tags=match.mitre.tags,
                )
                matches_to_persist.append((match, {}))

        self.dag_engine.evict_expired()
        chains = self.dag_engine.extract_correlated_chains()
        chain_by_node: dict[str, dict[str, Any]] = {}
        root_by_node: dict[str, str] = {}
        evidence_by_node: dict[str, tuple[str, ...]] = {}
        for chain in chains:
            subgraph_summary = _sanitize_jsonb_strict(
                {
                    "chain_id": chain.chain_id,
                    "root_node_key": chain.root_node_key,
                    "highest_risk_score": chain.highest_risk_score,
                    "node_count": len(chain.nodes),
                    "edge_count": len(chain.edges),
                    "node_keys": [n.node_key for n in chain.nodes],
                    "edges": [
                        {
                            "source": e.source_node_key,
                            "target": e.target_node_key,
                            "relation": e.relation,
                            "raw_sha256": e.raw_sha256,
                        }
                        for e in chain.edges
                    ],
                }
            )
            for node in chain.nodes:
                chain_by_node[node.node_key] = subgraph_summary
                root_by_node[node.node_key] = chain.root_node_key
                evidence_by_node[node.node_key] = chain.evidence_sha256s

        enriched_matches: list[tuple[DetectionMatch, dict[str, Any]]] = []
        for match, _ in matches_to_persist:
            node_key = match.matched_node_key
            root_key = root_by_node.get(node_key, match.root_node_key)
            evidence = evidence_by_node.get(node_key, match.evidence_sha256s)
            fp_src = f"{match.rule_id}|{match.rule_version}|{match.hostname}|{match.ocsf_event_id}|{root_key}"
            updated_match = match.model_copy(
                update={
                    "root_node_key": root_key,
                    "evidence_sha256s": evidence,
                    "alert_fingerprint": hashlib.sha256(fp_src.encode("utf-8")).hexdigest(),
                }
            )
            enriched_matches.append((updated_match, chain_by_node.get(node_key, {})))

        pending_nodes, pending_edges = self.dag_engine.consume_pending_writes()
        lock_id = _consumer_lock_id(self.config.consumer_name)

        with self.pool.connection() as conn:
            with conn.transaction():
                with conn.cursor() as cur:
                    cur.execute("SELECT pg_try_advisory_xact_lock(%s)", (lock_id,))
                    acquired = cur.fetchone()
                    if not acquired or not acquired[0]:
                        return EngineBatchStats(events_polled=len(rows), new_watermark_id=watermark_id, skipped_locked=True)

                    cur.execute(
                        "SELECT last_ocsf_event_id FROM stcai_engine.engine_watermarks WHERE consumer_name = %s",
                        (self.config.consumer_name,),
                    )
                    wm_row = cur.fetchone()
                    current_wm = int(wm_row[0]) if wm_row is not None else 0
                    if current_wm >= max_polled_id:
                        return EngineBatchStats(events_polled=len(rows), new_watermark_id=current_wm)

                    node_id_map = self._upsert_nodes(cur, pending_nodes)
                    edges_inserted = self._insert_edges(cur, pending_edges, node_id_map)
                    alerts_inserted = self._insert_alerts(cur, enriched_matches)
                    edges_evicted, nodes_evicted = self._evict_db_state(
                        cur,
                        window_seconds=self.config.engine_config.window_seconds,
                        max_nodes=self.config.engine_config.max_nodes,
                        max_edges=self.config.engine_config.max_edges,
                    )

                    cur.execute(
                        """
                        INSERT INTO stcai_engine.engine_watermarks (
                            consumer_name,
                            last_ocsf_event_id,
                            last_event_time,
                            events_processed,
                            nodes_evicted,
                            edges_evicted,
                            updated_at
                        )
                        VALUES (%s, %s, %s, %s, %s, %s, NOW())
                        ON CONFLICT (consumer_name) DO UPDATE SET
                            last_ocsf_event_id = GREATEST(
                                stcai_engine.engine_watermarks.last_ocsf_event_id,
                                EXCLUDED.last_ocsf_event_id
                            ),
                            last_event_time = CASE
                                WHEN stcai_engine.engine_watermarks.last_event_time IS NULL
                                    THEN EXCLUDED.last_event_time
                                WHEN EXCLUDED.last_event_time IS NULL
                                    THEN stcai_engine.engine_watermarks.last_event_time
                                ELSE GREATEST(
                                    stcai_engine.engine_watermarks.last_event_time,
                                    EXCLUDED.last_event_time
                                )
                            END,
                            events_processed = stcai_engine.engine_watermarks.events_processed + EXCLUDED.events_processed,
                            nodes_evicted = stcai_engine.engine_watermarks.nodes_evicted + EXCLUDED.nodes_evicted,
                            edges_evicted = stcai_engine.engine_watermarks.edges_evicted + EXCLUDED.edges_evicted,
                            updated_at = NOW()
                        RETURNING last_ocsf_event_id
                        """,
                        (
                            self.config.consumer_name,
                            max_polled_id,
                            max_event_time,
                            len(parsed_items),
                            nodes_evicted,
                            edges_evicted,
                        ),
                    )
                    new_wm_row = cur.fetchone()
                    new_wm_id = int(new_wm_row[0]) if new_wm_row is not None else max_polled_id

        return EngineBatchStats(
            events_polled=len(rows),
            events_processed=len(parsed_items),
            nodes_upserted=len(node_id_map),
            edges_inserted=edges_inserted,
            alerts_inserted=alerts_inserted,
            nodes_evicted=nodes_evicted,
            edges_evicted=edges_evicted,
            new_watermark_id=new_wm_id,
        )

    def evict_db_state(
        self,
        *,
        window_seconds: int | None = None,
        max_nodes: int | None = None,
        max_edges: int | None = None,
    ) -> tuple[int, int]:
        """Run bounded SQL eviction on stcai_engine edges and orphan nodes."""
        win_s = self.config.engine_config.window_seconds if window_seconds is None else window_seconds
        cap_n = self.config.engine_config.max_nodes if max_nodes is None else max_nodes
        cap_e = self.config.engine_config.max_edges if max_edges is None else max_edges
        with self.pool.connection() as conn:
            with conn.transaction():
                with conn.cursor() as cur:
                    return self._evict_db_state(cur, window_seconds=win_s, max_nodes=cap_n, max_edges=cap_e)

    def _poll_unread_events(self, watermark_id: int, limit: int) -> list[tuple[int, str, Any]]:
        with self.pool.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT id, raw_sha256, normalized_payload
                    FROM public.ocsf_events
                    WHERE id > %s
                    ORDER BY id ASC
                    LIMIT %s
                    """,
                    (watermark_id, limit),
                )
                return [(int(row[0]), str(row[1]).strip(), row[2]) for row in cur.fetchall()]

    @staticmethod
    def _upsert_nodes(cur: Any, nodes: list[PasteDagNode]) -> dict[str, int]:
        node_id_map: dict[str, int] = {}
        for node in nodes:
            slim_attrs = _sanitize_jsonb_strict(node.attributes)
            cur.execute(
                """
                INSERT INTO stcai_engine.dag_nodes (
                    node_key,
                    hostname,
                    node_type,
                    entity_uid,
                    pid,
                    generation,
                    cycle_version,
                    topo_depth,
                    risk_score,
                    attributes,
                    first_event_time,
                    last_event_time,
                    last_ocsf_event_id,
                    updated_at
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, NOW())
                ON CONFLICT (node_key) DO UPDATE SET
                    topo_depth = GREATEST(stcai_engine.dag_nodes.topo_depth, EXCLUDED.topo_depth),
                    risk_score = GREATEST(stcai_engine.dag_nodes.risk_score, EXCLUDED.risk_score),
                    attributes = stcai_engine.dag_nodes.attributes || EXCLUDED.attributes,
                    first_event_time = LEAST(stcai_engine.dag_nodes.first_event_time, EXCLUDED.first_event_time),
                    last_event_time = GREATEST(stcai_engine.dag_nodes.last_event_time, EXCLUDED.last_event_time),
                    last_ocsf_event_id = COALESCE(
                        GREATEST(stcai_engine.dag_nodes.last_ocsf_event_id, EXCLUDED.last_ocsf_event_id),
                        EXCLUDED.last_ocsf_event_id,
                        stcai_engine.dag_nodes.last_ocsf_event_id
                    ),
                    updated_at = NOW()
                RETURNING id
                """,
                (
                    sanitize_str_for_pg(node.node_key, max_chars=512),
                    sanitize_str_for_pg(node.hostname, max_chars=255),
                    node.node_type,
                    sanitize_str_for_pg(node.entity_uid, max_chars=255) if node.entity_uid else None,
                    node.pid,
                    node.generation,
                    node.cycle_version,
                    node.topo_depth,
                    node.risk_score,
                    Jsonb(slim_attrs),
                    node.first_event_time,
                    node.last_event_time,
                    node.last_ocsf_event_id,
                ),
            )
            row = cur.fetchone()
            if row is not None:
                node_id_map[node.node_key] = int(row[0])
        return node_id_map

    @staticmethod
    def _insert_edges(
        cur: Any,
        edges: list[PasteDagEdge],
        node_id_map: dict[str, int],
    ) -> int:
        missing_keys = sorted(
            {k for e in edges for k in (e.source_node_key, e.target_node_key) if k not in node_id_map}
        )
        if missing_keys:
            cur.execute(
                "SELECT node_key, id FROM stcai_engine.dag_nodes WHERE node_key = ANY(%s)",
                (missing_keys,),
            )
            for key, nid in cur.fetchall():
                node_id_map[str(key)] = int(nid)

        inserted = 0
        for edge in edges:
            if edge.ocsf_event_id is None:
                continue
            src_id = node_id_map.get(edge.source_node_key)
            dst_id = node_id_map.get(edge.target_node_key)
            if src_id is None or dst_id is None or src_id == dst_id:
                continue
            cur.execute(
                """
                INSERT INTO stcai_engine.dag_edges (
                    hostname,
                    source_node_id,
                    target_node_id,
                    relation,
                    ocsf_event_id,
                    class_uid,
                    activity_id,
                    raw_sha256,
                    event_time,
                    weight
                )
                SELECT
                    %s, %s, %s, %s, o.id, o.class_uid, o.activity_id, o.raw_sha256, %s, %s
                FROM public.ocsf_events o
                WHERE o.id = %s
                ON CONFLICT (source_node_id, target_node_id, relation, ocsf_event_id) DO NOTHING
                """,
                (
                    sanitize_str_for_pg(edge.hostname, max_chars=255),
                    src_id,
                    dst_id,
                    edge.relation,
                    edge.event_time,
                    edge.weight,
                    edge.ocsf_event_id,
                ),
            )
            if cur.rowcount and cur.rowcount > 0:
                inserted += int(cur.rowcount)
        return inserted

    @staticmethod
    def _insert_alerts(cur: Any, enriched_matches: list[tuple[DetectionMatch, dict[str, Any]]]) -> int:
        inserted = 0
        for match, subgraph in enriched_matches:
            if match.ocsf_event_id is None:
                continue
            transpiled = _sanitize_jsonb_strict(match.transpiled.model_dump(mode="json"))
            cur.execute(
                """
                INSERT INTO stcai_engine.detection_alerts (
                    alert_fingerprint,
                    rule_id,
                    rule_version,
                    rule_title,
                    severity,
                    hostname,
                    ocsf_event_id,
                    raw_sha256,
                    root_node_key,
                    matched_node_key,
                    mitre_attack_version,
                    mitre_tactics,
                    mitre_techniques,
                    evidence_sha256s,
                    dag_subgraph,
                    transpiled_queries,
                    event_time
                )
                SELECT
                    %s, %s, %s, %s, %s, %s, o.id, o.raw_sha256, %s, %s, %s, %s, %s, %s, %s, %s, %s
                FROM public.ocsf_events o
                WHERE o.id = %s
                ON CONFLICT (alert_fingerprint) DO NOTHING
                """,
                (
                    match.alert_fingerprint,
                    match.rule_id,
                    match.rule_version,
                    sanitize_str_for_pg(match.rule_title, max_chars=256),
                    match.severity,
                    sanitize_str_for_pg(match.hostname, max_chars=255),
                    sanitize_str_for_pg(match.root_node_key, max_chars=512),
                    sanitize_str_for_pg(match.matched_node_key, max_chars=512),
                    match.mitre.attack_version,
                    Jsonb(list(match.mitre.tactics)),
                    Jsonb(list(match.mitre.techniques)),
                    Jsonb(list(match.evidence_sha256s)),
                    Jsonb(_sanitize_jsonb_strict(subgraph)),
                    Jsonb(transpiled),
                    match.event_time,
                    match.ocsf_event_id,
                ),
            )
            if cur.rowcount and cur.rowcount > 0:
                inserted += int(cur.rowcount)
        return inserted

    def _evict_db_state(
        self,
        cur: Any,
        *,
        window_seconds: int,
        max_nodes: int,
        max_edges: int,
    ) -> tuple[int, int]:
        chunk = self.config.evict_db_chunk_size
        edges_evicted = 0
        nodes_evicted = 0

        # 1. Per-host time-window edge eviction (bounded chunks).
        cur.execute(
            """
            SELECT hostname, MAX(last_event_time)
            FROM stcai_engine.dag_nodes
            GROUP BY hostname
            """
        )
        host_max_ts = cur.fetchall()
        cutoff_delta = timedelta(seconds=window_seconds)
        for hostname, max_ts in host_max_ts:
            if max_ts is None:
                continue
            cutoff = max_ts - cutoff_delta
            cur.execute(
                """
                WITH expired AS (
                    SELECT id FROM stcai_engine.dag_edges
                    WHERE hostname = %s AND event_time < %s
                    ORDER BY event_time ASC, id ASC
                    LIMIT %s
                )
                DELETE FROM stcai_engine.dag_edges
                WHERE id IN (SELECT id FROM expired)
                """,
                (hostname, cutoff, chunk),
            )
            edges_evicted += max(0, int(cur.rowcount or 0))

        # 2. Hard edge cap eviction.
        cur.execute("SELECT COUNT(*) FROM stcai_engine.dag_edges")
        edge_count = int(cur.fetchone()[0])
        if edge_count > max_edges:
            excess = min(chunk, edge_count - max_edges)
            cur.execute(
                """
                WITH oldest AS (
                    SELECT id FROM stcai_engine.dag_edges
                    ORDER BY event_time ASC, id ASC
                    LIMIT %s
                )
                DELETE FROM stcai_engine.dag_edges
                WHERE id IN (SELECT id FROM oldest)
                """,
                (excess,),
            )
            edges_evicted += max(0, int(cur.rowcount or 0))

        # 3. Per-host expired orphan node eviction (respects ON DELETE RESTRICT).
        for hostname, max_ts in host_max_ts:
            if max_ts is None:
                continue
            cutoff = max_ts - cutoff_delta
            cur.execute(
                """
                WITH expired AS (
                    SELECT n.id FROM stcai_engine.dag_nodes n
                    WHERE n.hostname = %s
                      AND n.last_event_time < %s
                      AND NOT EXISTS (
                          SELECT 1 FROM stcai_engine.dag_edges e
                          WHERE e.source_node_id = n.id OR e.target_node_id = n.id
                      )
                    ORDER BY n.last_event_time ASC, n.id ASC
                    LIMIT %s
                )
                DELETE FROM stcai_engine.dag_nodes
                WHERE id IN (SELECT id FROM expired)
                """,
                (hostname, cutoff, chunk),
            )
            nodes_evicted += max(0, int(cur.rowcount or 0))

        # 4. Hard node cap eviction (remove oldest edges first if needed to respect ON DELETE RESTRICT).
        cur.execute("SELECT COUNT(*) FROM stcai_engine.dag_nodes")
        node_count = int(cur.fetchone()[0])
        if node_count > max_nodes:
            excess_nodes = min(chunk, node_count - max_nodes)
            cur.execute(
                """
                WITH target_nodes AS (
                    SELECT n.id FROM stcai_engine.dag_nodes n
                    ORDER BY n.last_event_time ASC, n.id ASC
                    LIMIT %s
                ),
                removed_edges AS (
                    DELETE FROM stcai_engine.dag_edges e
                    WHERE e.source_node_id IN (SELECT id FROM target_nodes)
                       OR e.target_node_id IN (SELECT id FROM target_nodes)
                    RETURNING e.id
                )
                SELECT COUNT(*) FROM removed_edges
                """,
                (excess_nodes,),
            )
            edges_evicted += max(0, int(cur.fetchone()[0] or 0))
            cur.execute(
                """
                WITH oldest AS (
                    SELECT n.id FROM stcai_engine.dag_nodes n
                    WHERE NOT EXISTS (
                        SELECT 1 FROM stcai_engine.dag_edges e
                        WHERE e.source_node_id = n.id OR e.target_node_id = n.id
                    )
                    ORDER BY n.last_event_time ASC, n.id ASC
                    LIMIT %s
                )
                DELETE FROM stcai_engine.dag_nodes
                WHERE id IN (SELECT id FROM oldest)
                """,
                (excess_nodes,),
            )
            nodes_evicted += max(0, int(cur.rowcount or 0))

        return edges_evicted, nodes_evicted


__all__ = [
    "EngineBatchStats",
    "EngineStore",
    "EngineStoreConfig",
    "create_engine_pool",
    "redact_engine_error",
]
