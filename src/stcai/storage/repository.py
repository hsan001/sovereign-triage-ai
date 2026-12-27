"""Transactional PostgreSQL repository for raw forensic, OCSF v1.10.0, and DLQ records."""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Any

from psycopg.types.json import Jsonb
from psycopg_pool import ConnectionPool

from stcai.normalizer.ocsf import DlqRecord, OcsfEvent
from stcai.normalizer.parser import NormalizationResult
from stcai.normalizer.sanitization import (
    sanitize_json_value,
    sanitize_str_for_pg,
    verify_sha256_hex,
)
from stcai.storage.migrations import ensure_schema

_URI_SECRET_RE = re.compile(r"(://[^:/\s]+:)[^@\s]+(@)")
_KV_SECRET_RE = re.compile(r"(password\s*=\s*)(\S+)", flags=re.IGNORECASE)


def redact_connection_error(exc: Exception) -> str:
    """Redact credentials from PostgreSQL or Redis connection errors before logging."""
    msg = str(exc)
    msg = _URI_SECRET_RE.sub(r"\1[REDACTED]\2", msg)
    msg = _KV_SECRET_RE.sub(r"\1[REDACTED]", msg)
    return msg


@dataclass(frozen=True)
class ForensicStorageConfig:
    """Connection pool settings sized for a 512 MiB PostgreSQL container."""

    host: str = "postgres"
    port: int = 5432
    dbname: str = "stcai_forensics"
    user: str = "stcai"
    password: str = ""
    min_size: int = 1
    max_size: int = 4
    connect_timeout: int = 5
    statement_timeout_ms: int = 10_000
    lock_timeout_ms: int = 5_000
    idle_in_tx_timeout_ms: int = 10_000

    def to_conninfo_kwargs(self) -> dict[str, Any]:
        options = (
            f"-c statement_timeout={self.statement_timeout_ms} "
            f"-c lock_timeout={self.lock_timeout_ms} "
            f"-c idle_in_transaction_session_timeout={self.idle_in_tx_timeout_ms}"
        )
        return {
            "host": self.host,
            "port": self.port,
            "dbname": self.dbname,
            "user": self.user,
            "password": self.password,
            "connect_timeout": self.connect_timeout,
            "options": options,
        }


@dataclass(frozen=True)
class PersistenceReceipt:
    """Identifiers returned after committing a normalized event or DLQ record."""

    status: str  # "persisted" | "duplicate" | "dlq"
    raw_event_id: int | None = None
    ocsf_event_id: int | None = None
    dlq_record_id: int | None = None
    raw_sha256: str = ""


def create_connection_pool(config: ForensicStorageConfig) -> ConnectionPool[Any]:
    """Create a closed psycopg_pool.ConnectionPool sized safely for 512 MiB Postgres."""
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


class ForensicRepository:
    """Idempotent transactional repository enforcing raw SHA-256 and OCSF bindings."""

    def __init__(self, pool: Any) -> None:
        self.pool = pool

    def ensure_schema(self) -> None:
        """Apply idempotent Phase 2 schema updates and append-only triggers."""
        with self.pool.connection() as conn:
            ensure_schema(conn)

    def persist_normalization_result(
        self,
        result: NormalizationResult,
        stream_id: str,
    ) -> PersistenceReceipt:
        """Persist either (raw_forensic_events + ocsf_events) or dlq_records atomically."""
        if result.is_ok and result.event is not None and result.raw_envelope is not None:
            return self.persist_valid_event(
                source_type=result.source_type,
                stream_id=stream_id,
                raw_sha256=result.raw_sha256,
                raw_envelope=result.raw_envelope,
                raw_bytes=result.raw_bytes,
                event=result.event,
            )
        if result.dlq is not None:
            dlq_id = self.persist_dlq_record(result.dlq, stream_id_override=stream_id)
            return PersistenceReceipt(
                status="dlq",
                dlq_record_id=dlq_id,
                raw_sha256=result.raw_sha256,
            )
        raise ValueError("NormalizationResult must contain either an event or a dlq record")

    def persist_valid_event(
        self,
        *,
        source_type: str,
        stream_id: str,
        raw_sha256: str,
        raw_envelope: dict[str, Any],
        raw_bytes: bytes,
        event: OcsfEvent,
    ) -> PersistenceReceipt:
        """Insert raw_forensic_events and bound ocsf_events idempotently in one transaction."""
        safe_stream_id = sanitize_str_for_pg(stream_id.strip() or "direct", max_chars=128)
        safe_source = sanitize_str_for_pg(source_type.strip() or "unknown", max_chars=64)
        safe_envelope = sanitize_json_value(raw_envelope)
        normalized_dict = sanitize_json_value(event.model_dump(mode="json"))

        with self.pool.connection() as conn:
            with conn.transaction():
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO raw_forensic_events (
                            source_type, stream_id, sha256_hash, raw_payload, raw_bytes
                        )
                        VALUES (%s, %s, %s, %s, %s)
                        ON CONFLICT (sha256_hash) DO NOTHING
                        RETURNING id, sha256_hash
                        """,
                        (safe_source, safe_stream_id, raw_sha256, Jsonb(safe_envelope), raw_bytes),
                    )
                    row = cur.fetchone()
                    inserted_raw = row is not None
                    if row is None:
                        cur.execute(
                            "SELECT id, sha256_hash FROM raw_forensic_events WHERE sha256_hash = %s",
                            (raw_sha256,),
                        )
                        row = cur.fetchone()
                    if row is None:
                        raise RuntimeError("Failed to insert or retrieve raw_forensic_events row")
                    raw_id = int(row[0])
                    bound_sha256 = str(row[1]).strip()

                    cur.execute(
                        """
                        SELECT id FROM ocsf_events
                        WHERE raw_event_id = %s AND ocsf_version = %s
                        LIMIT 1
                        """,
                        (raw_id, event.ocsf_version),
                    )
                    existing_ocsf = cur.fetchone()
                    if existing_ocsf is not None:
                        return PersistenceReceipt(
                            status="duplicate" if not inserted_raw else "persisted",
                            raw_event_id=raw_id,
                            ocsf_event_id=int(existing_ocsf[0]),
                            raw_sha256=bound_sha256,
                        )

                    cur.execute(
                        """
                        INSERT INTO ocsf_events (
                            raw_event_id,
                            raw_sha256,
                            ocsf_version,
                            category_uid,
                            class_uid,
                            activity_id,
                            severity_id,
                            event_time,
                            normalized_payload
                        )
                        SELECT
                            r.id,
                            r.sha256_hash,
                            %s, %s, %s, %s, %s, %s, %s
                        FROM raw_forensic_events r
                        WHERE r.id = %s
                        RETURNING id
                        """,
                        (
                            event.ocsf_version,
                            event.category_uid,
                            event.class_uid,
                            event.activity_id,
                            event.severity_id,
                            event.event_time,
                            Jsonb(normalized_dict),
                            raw_id,
                        ),
                    )
                    ocsf_row = cur.fetchone()
                    if ocsf_row is None:
                        raise RuntimeError("Failed to insert bound ocsf_events row")

                    return PersistenceReceipt(
                        status="persisted",
                        raw_event_id=raw_id,
                        ocsf_event_id=int(ocsf_row[0]),
                        raw_sha256=bound_sha256,
                    )

    def persist_dlq_record(self, dlq: DlqRecord, stream_id_override: str | None = None) -> int:
        """Persist a sanitized DLQ record along with its verbatim raw_bytes."""
        raw_stream_id = stream_id_override if stream_id_override is not None else dlq.stream_id
        stream_id = sanitize_str_for_pg(raw_stream_id.strip(), max_chars=128) if raw_stream_id else None
        if stream_id == "":
            stream_id = None

        with self.pool.connection() as conn:
            with conn.transaction():
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO dlq_records (
                            source_type,
                            stream_id,
                            sha256_hash,
                            raw_payload,
                            raw_bytes,
                            error_code,
                            error_detail,
                            retry_count
                        )
                        VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                        RETURNING id
                        """,
                        (
                            dlq.source_type,
                            stream_id,
                            dlq.sha256_hash,
                            dlq.raw_payload,
                            dlq.raw_bytes,
                            dlq.error_code,
                            dlq.error_detail,
                            dlq.retry_count,
                        ),
                    )
                    row = cur.fetchone()
                    if row is None:
                        raise RuntimeError("Failed to insert dlq_records row")
                    return int(row[0])

    def verify_raw_byte_integrity(self, sha256_hash: str) -> bool:
        """Fetch raw_bytes by SHA-256 and confirm byte-exact digest match."""
        with self.pool.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT sha256_hash, raw_bytes FROM raw_forensic_events WHERE sha256_hash = %s",
                    (sha256_hash,),
                )
                row = cur.fetchone()
                if row is None or row[1] is None:
                    return False
                stored_hash = str(row[0]).strip()
                raw_bytes = bytes(row[1])
                return stored_hash == sha256_hash and verify_sha256_hex(raw_bytes, stored_hash)
