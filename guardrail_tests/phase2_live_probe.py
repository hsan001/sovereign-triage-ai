"""Air-gapped live E2E probe executed inside sovereign-triage-ai_stcai_airgap."""

from __future__ import annotations

import json
import os
import sys
import uuid

from psycopg import errors as pg_errors
from psycopg.types.json import Jsonb

from stcai.ingestor import (
    RedisStreamConsumer,
    RedisStreamProducer,
    build_mixed_replay_batch,
    build_poison_pill_frames,
    compute_raw_sha256,
    create_redis_client,
    make_raw_frame,
)
from stcai.normalizer import OcsfTelemetryNormalizer, sanitize_json_value
from stcai.storage import (
    ForensicRepository,
    ForensicStorageConfig,
    create_connection_pool,
    process_stream_batch,
)


def main() -> int:
    run_id = uuid.uuid4().hex[:10]
    raw_stream = f"stcai:telemetry:raw:verify_{run_id}"
    dlq_stream = f"stcai:dlq:verify_{run_id}"
    group_name = f"stcai-verify-{run_id}"

    redis_client = create_redis_client(
        host="redis",
        port=6379,
        password=os.environ.get("REDIS_PASSWORD"),
    )
    pg_config = ForensicStorageConfig(
        host="postgres",
        port=5432,
        dbname=os.environ.get("POSTGRES_DB", "stcai_forensics"),
        user=os.environ.get("POSTGRES_USER", "stcai"),
        password=os.environ.get("POSTGRES_PASSWORD", ""),
    )
    pool = create_connection_pool(pg_config)

    summary: dict[str, object] = {}
    try:
        assert redis_client.ping() is True
        producer = RedisStreamProducer(redis_client, stream_key=raw_stream, dlq_stream_key=dlq_stream)
        consumer = RedisStreamConsumer(
            redis_client,
            stream_key=raw_stream,
            group_name=group_name,
            consumer_name="verify-worker-1",
        )
        consumer.ensure_group(start_id="0")

        valid_frames = build_mixed_replay_batch(benign_count=6, seed=42)
        poison_frames = build_poison_pill_frames()
        all_frames = valid_frames + poison_frames

        for frame in all_frames:
            producer.publish_raw(frame)

        with pool:
            pool.wait(timeout=10.0)
            repo = ForensicRepository(pool)
            repo.ensure_schema()
            # Run migration twice to prove idempotency.
            repo.ensure_schema()

            normalizer = OcsfTelemetryNormalizer()
            stats = process_stream_batch(
                consumer=consumer,
                normalizer=normalizer,
                repository=repo,
                dlq_producer=producer,
                count=len(all_frames) + 5,
                block_ms=500,
            )
            assert stats.read == len(all_frames), f"Expected read={len(all_frames)}, got {stats}"
            assert stats.acked == len(all_frames), f"Expected acked={len(all_frames)}, got {stats}"
            assert stats.persisted + stats.duplicates == len(valid_frames), f"Valid mismatch: {stats}"
            assert stats.dlq == len(poison_frames), f"DLQ mismatch: {stats}"

            # Replay one valid frame to prove idempotent duplicate handling (no BEFORE UPDATE failure).
            dup_frame = valid_frames[0]
            dup_msg_id = producer.publish_raw(dup_frame)
            dup_stats = process_stream_batch(
                consumer=consumer,
                normalizer=normalizer,
                repository=repo,
                dlq_producer=producer,
                count=5,
                block_ms=500,
            )
            assert dup_stats.read == 1 and dup_stats.duplicates == 1 and dup_stats.acked == 1
            assert dup_msg_id

            # Verify byte-exact SHA-256 round-trip on every valid frame.
            for frame in valid_frames:
                assert repo.verify_raw_byte_integrity(frame.raw_sha256) is True

            # Verify stcai:dlq stream length matches poison pills.
            dlq_stream_len = int(redis_client.xlen(dlq_stream))
            assert dlq_stream_len == len(poison_frames)

            # Verify append-only trigger blocks UPDATE, DELETE, and TRUNCATE on raw_forensic_events.
            blocked_ops: list[str] = []
            sample_sha = valid_frames[0].raw_sha256
            with pool.connection() as conn:
                with conn.cursor() as cur:
                    for op_name, stmt, params in (
                        (
                            "UPDATE",
                            "UPDATE public.raw_forensic_events SET source_type = 'tampered' WHERE sha256_hash = %s",
                            (sample_sha,),
                        ),
                        (
                            "DELETE",
                            "DELETE FROM public.raw_forensic_events WHERE sha256_hash = %s",
                            (sample_sha,),
                        ),
                        (
                            "TRUNCATE",
                            "TRUNCATE TABLE public.ocsf_events, public.raw_forensic_events CASCADE",
                            (),
                        ),
                    ):
                        try:
                            cur.execute("SAVEPOINT sp_append_only_check")
                            cur.execute(stmt, params)
                        except pg_errors.IntegrityConstraintViolation as exc:
                            if "append-only" not in str(exc).lower():
                                raise AssertionError(f"Unexpected integrity error on {op_name}: {exc}") from exc
                            cur.execute("ROLLBACK TO SAVEPOINT sp_append_only_check")
                            blocked_ops.append(op_name)
                        else:
                            raise AssertionError(f"Append-only trigger failed to block {op_name}")
                    cur.execute("RELEASE SAVEPOINT sp_append_only_check")

                    # Verify ocsf_events.raw_sha256 matches parent raw_forensic_events.sha256_hash.
                    cur.execute(
                        """
                        SELECT COUNT(*) FROM public.ocsf_events o
                        JOIN public.raw_forensic_events r ON r.id = o.raw_event_id
                        WHERE o.raw_sha256 <> r.sha256_hash
                        """
                    )
                    mismatches = int(cur.fetchone()[0])
                    assert mismatches == 0, f"Found {mismatches} cross-table raw_sha256 mismatches"

                    # Verify JSONB accepts sanitized \u0000 keys/values and lone surrogates cleanly.
                    poison_obj = sanitize_json_value({"\x00": "a\x00b", "surrogate": "\ud800"})
                    cur.execute("SELECT %s::jsonb ->> %s", (Jsonb(poison_obj), r"\x00"))
                    assert cur.fetchone()[0] == r"a\x00b"

                    # Verify DLQ bytea sha256 integrity for null-byte & invalid-UTF-8 frames.
                    null_frame = next(f for f in poison_frames if b"\x00" in f.raw_bytes)
                    cur.execute(
                        """
                        SELECT sha256_hash, raw_bytes, encode(sha256(raw_bytes), 'hex')
                        FROM public.dlq_records
                        WHERE sha256_hash = %s
                        LIMIT 1
                        """,
                        (null_frame.raw_sha256,),
                    )
                    dlq_row = cur.fetchone()
                    assert dlq_row is not None
                    assert bytes(dlq_row[1]) == null_frame.raw_bytes
                    assert str(dlq_row[2]).strip() == null_frame.raw_sha256

                    # Verify hash-mismatch poison pill routes to DLQ cleanly.
                    bad_frame = make_raw_frame("sysmon", valid_frames[0].raw_bytes, label="poison_pill")
                    tampered_result = normalizer.normalize_raw(
                        raw_bytes=bad_frame.raw_bytes,
                        source_type="sysmon",
                        stream_id=f"tamper-{run_id}",
                        expected_sha256=compute_raw_sha256(b"different"),
                    )
                    assert tampered_result.is_dlq and tampered_result.dlq is not None
                    assert tampered_result.dlq.error_code == "HASH_MISMATCH"

                    cur.execute("SELECT COUNT(*) FROM public.raw_forensic_events")
                    raw_total = int(cur.fetchone()[0])
                    cur.execute("SELECT COUNT(*) FROM public.ocsf_events")
                    ocsf_total = int(cur.fetchone()[0])
                    cur.execute("SELECT COUNT(*) FROM public.dlq_records")
                    dlq_total = int(cur.fetchone()[0])

            assert blocked_ops == ["UPDATE", "DELETE", "TRUNCATE"]
            summary = {
                "read": stats.read,
                "persisted": stats.persisted,
                "duplicates": stats.duplicates,
                "dlq": stats.dlq,
                "acked": stats.acked,
                "dlq_stream_len": dlq_stream_len,
                "blocked_ops": blocked_ops,
                "raw_total": raw_total,
                "ocsf_total": ocsf_total,
                "dlq_total": dlq_total,
            }
    finally:
        redis_client.delete(raw_stream, dlq_stream)
        redis_client.close()

    print(json.dumps(summary))
    return 0


if __name__ == "__main__":
    sys.exit(main())
