"""Phase 2: PostgreSQL schema, connection pooling, and forensic raw/normalized persistence."""

from stcai.storage.migrations import MIGRATION_LOCK_ID, ensure_schema
from stcai.storage.pipeline import WorkerBatchStats, process_stream_batch
from stcai.storage.repository import (
    ForensicRepository,
    ForensicStorageConfig,
    PersistenceReceipt,
    create_connection_pool,
    redact_connection_error,
)

__all__: list[str] = [
    "ForensicRepository",
    "ForensicStorageConfig",
    "MIGRATION_LOCK_ID",
    "PersistenceReceipt",
    "WorkerBatchStats",
    "create_connection_pool",
    "ensure_schema",
    "process_stream_batch",
    "redact_connection_error",
]
