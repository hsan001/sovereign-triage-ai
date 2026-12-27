"""Redis Streams producer, consumer group helper, and DLQ publisher for S-TCAI v2.0."""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Any

import redis
from redis.exceptions import OutOfMemoryError, ResponseError

from stcai.ingestor.replay import RawTelemetryFrame

RAW_STREAM_KEY = "stcai:telemetry:raw"
DLQ_STREAM_KEY = "stcai:dlq"
DEFAULT_CONSUMER_GROUP = "stcai-normalizers"
DEFAULT_CONSUMER_NAME = "normalizer-1"
MAX_RAW_PAYLOAD_BYTES = 256 * 1024
DEFAULT_RAW_MAXLEN = 10_000
DEFAULT_DLQ_MAXLEN = 20_000

_SAFE_NAME_RE = re.compile(r"^[a-zA-Z0-9:._-]{1,64}$")


def validate_stream_identifier(value: str, label: str = "identifier") -> str:
    """Validate Redis stream/group/consumer names to block CRLF or whitespace injection."""
    if not _SAFE_NAME_RE.match(value):
        raise ValueError(f"Invalid Redis {label}: {value!r}")
    return value


@dataclass(frozen=True)
class StreamMessage:
    """Raw binary telemetry message read from a Redis Stream."""

    stream_id: str
    source_type: str
    raw_sha256: str
    raw_bytes: bytes
    label: str = "unknown"


def create_redis_client(
    host: str = "redis",
    port: int = 6379,
    password: str | None = None,
    db: int = 0,
    socket_timeout: float = 10.0,
    socket_connect_timeout: float = 5.0,
    health_check_interval: int = 30,
) -> redis.Redis:
    """Create a binary-safe Redis client compatible with redis>=5.0 and redis:7-alpine."""
    return redis.Redis(
        host=host,
        port=port,
        password=password,
        db=db,
        decode_responses=False,
        socket_timeout=socket_timeout,
        socket_connect_timeout=socket_connect_timeout,
        health_check_interval=health_check_interval,
        legacy_responses=True,
    )


def _decode_field(fields: dict[bytes, bytes], key: bytes, default: str = "") -> str:
    raw = fields.get(key)
    if raw is None:
        return default
    return raw.decode("utf-8", errors="replace")


class RedisStreamProducer:
    """Publishes verbatim telemetry frames to stcai:telemetry:raw and failures to stcai:dlq."""

    def __init__(
        self,
        client: Any,
        stream_key: str = RAW_STREAM_KEY,
        dlq_stream_key: str = DLQ_STREAM_KEY,
        max_payload_bytes: int = MAX_RAW_PAYLOAD_BYTES,
    ) -> None:
        self.client = client
        self.stream_key = validate_stream_identifier(stream_key, "stream_key")
        self.dlq_stream_key = validate_stream_identifier(dlq_stream_key, "dlq_stream_key")
        self.max_payload_bytes = max_payload_bytes

    def publish_raw(self, frame: RawTelemetryFrame, maxlen: int = DEFAULT_RAW_MAXLEN) -> str:
        """XADD a RawTelemetryFrame preserving raw_bytes verbatim."""
        if len(frame.raw_bytes) > self.max_payload_bytes:
            raise ValueError(
                f"Raw telemetry payload ({len(frame.raw_bytes)} bytes) exceeds max {self.max_payload_bytes} bytes"
            )
        entry: dict[bytes, bytes] = {
            b"source_type": frame.source_type.encode("utf-8"),
            b"raw_sha256": frame.raw_sha256.encode("ascii"),
            b"label": frame.label.encode("utf-8"),
            b"raw_bytes": frame.raw_bytes,
        }
        try:
            msg_id = self.client.xadd(
                self.stream_key,
                entry,
                maxlen=maxlen,
                approximate=True,
            )
        except OutOfMemoryError as exc:
            raise RuntimeError(
                f"Redis stream {self.stream_key} rejected write under noeviction memory pressure"
            ) from exc
        return msg_id.decode("utf-8") if isinstance(msg_id, bytes) else str(msg_id)

    def publish_dlq(
        self,
        *,
        source_type: str,
        raw_sha256: str,
        error_code: str,
        error_detail: str,
        source_stream_id: str | None = None,
        raw_payload_text: str = "",
        maxlen: int = DEFAULT_DLQ_MAXLEN,
    ) -> str:
        """Publish DLQ metadata to stcai:dlq without dropping unacknowledged events."""
        entry: dict[bytes, bytes] = {
            b"source_type": source_type.encode("utf-8", errors="replace"),
            b"raw_sha256": raw_sha256.encode("ascii", errors="replace"),
            b"error_code": error_code[:64].encode("utf-8", errors="replace"),
            b"error_detail": error_detail[:1024].encode("utf-8", errors="replace"),
            b"source_stream_id": (source_stream_id or "").encode("utf-8", errors="replace"),
            b"raw_payload": raw_payload_text[: self.max_payload_bytes].encode("utf-8", errors="replace"),
        }
        try:
            msg_id = self.client.xadd(
                self.dlq_stream_key,
                entry,
                maxlen=maxlen,
                approximate=True,
            )
        except OutOfMemoryError as exc:
            raise RuntimeError(
                f"Redis DLQ stream {self.dlq_stream_key} rejected write under noeviction memory pressure"
            ) from exc
        return msg_id.decode("utf-8") if isinstance(msg_id, bytes) else str(msg_id)


class RedisStreamConsumer:
    """Consumer-group reader for Redis Streams (Redis 7 compatible XGROUP/XREADGROUP/XACK)."""

    def __init__(
        self,
        client: Any,
        stream_key: str = RAW_STREAM_KEY,
        group_name: str = DEFAULT_CONSUMER_GROUP,
        consumer_name: str = DEFAULT_CONSUMER_NAME,
    ) -> None:
        self.client = client
        self.stream_key = validate_stream_identifier(stream_key, "stream_key")
        self.group_name = validate_stream_identifier(group_name, "group_name")
        self.consumer_name = validate_stream_identifier(consumer_name, "consumer_name")

    def ensure_group(self, start_id: str = "0") -> None:
        """Idempotently create the consumer group and underlying stream."""
        try:
            self.client.xgroup_create(self.stream_key, self.group_name, id=start_id, mkstream=True)
        except ResponseError as exc:
            if "BUSYGROUP" not in str(exc):
                raise

    def read_batch(self, count: int = 16, block_ms: int = 500) -> list[StreamMessage]:
        """Read new unread entries via XREADGROUP without acknowledging them."""
        response = self.client.xreadgroup(
            groupname=self.group_name,
            consumername=self.consumer_name,
            streams={self.stream_key: ">"},
            count=count,
            block=block_ms,
        )
        messages: list[StreamMessage] = []
        if not response:
            return messages
        for _stream_name, entries in response:
            for msg_id, fields in entries:
                stream_id = msg_id.decode("utf-8") if isinstance(msg_id, bytes) else str(msg_id)
                raw_bytes = fields.get(b"raw_bytes", b"")
                messages.append(
                    StreamMessage(
                        stream_id=stream_id,
                        source_type=_decode_field(fields, b"source_type", "unknown"),
                        raw_sha256=_decode_field(fields, b"raw_sha256", ""),
                        raw_bytes=raw_bytes if isinstance(raw_bytes, bytes) else bytes(raw_bytes),
                        label=_decode_field(fields, b"label", "unknown"),
                    )
                )
        return messages

    def ack(self, *message_ids: str) -> int:
        """Acknowledge message IDs only after durable PostgreSQL commit."""
        if not message_ids:
            return 0
        return int(self.client.xack(self.stream_key, self.group_name, *message_ids))
