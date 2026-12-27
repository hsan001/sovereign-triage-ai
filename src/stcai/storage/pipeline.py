"""At-least-once Redis Streams -> OCSF Normalizer -> PostgreSQL worker helper."""

from __future__ import annotations

from dataclasses import dataclass

from stcai.ingestor.streams import RedisStreamConsumer, RedisStreamProducer
from stcai.normalizer.parser import OcsfTelemetryNormalizer
from stcai.storage.repository import ForensicRepository


@dataclass(frozen=True)
class WorkerBatchStats:
    """Counts processed during a single consume-normalize-persist batch."""

    read: int
    persisted: int
    duplicates: int
    dlq: int
    acked: int


def process_stream_batch(
    *,
    consumer: RedisStreamConsumer,
    normalizer: OcsfTelemetryNormalizer,
    repository: ForensicRepository,
    dlq_producer: RedisStreamProducer | None = None,
    count: int = 32,
    block_ms: int = 500,
) -> WorkerBatchStats:
    """Read, normalize, durably commit (event or DLQ), publish stcai:dlq, then XACK."""
    messages = consumer.read_batch(count=count, block_ms=block_ms)
    persisted = 0
    duplicates = 0
    dlq_count = 0
    ack_ids: list[str] = []

    for msg in messages:
        result = normalizer.normalize_raw(
            raw_bytes=msg.raw_bytes,
            source_type=msg.source_type,
            stream_id=msg.stream_id,
            expected_sha256=msg.raw_sha256 or None,
        )
        receipt = repository.persist_normalization_result(result, stream_id=msg.stream_id)
        if receipt.status == "persisted":
            persisted += 1
        elif receipt.status == "duplicate":
            duplicates += 1
        elif receipt.status == "dlq":
            dlq_count += 1
            if dlq_producer is not None and result.dlq is not None:
                dlq_producer.publish_dlq(
                    source_type=result.dlq.source_type,
                    raw_sha256=result.dlq.sha256_hash,
                    error_code=result.dlq.error_code,
                    error_detail=result.dlq.error_detail,
                    source_stream_id=msg.stream_id,
                    raw_payload_text=result.dlq.raw_payload,
                )
        ack_ids.append(msg.stream_id)

    acked = consumer.ack(*ack_ids) if ack_ids else 0
    return WorkerBatchStats(
        read=len(messages),
        persisted=persisted,
        duplicates=duplicates,
        dlq=dlq_count,
        acked=acked,
    )
