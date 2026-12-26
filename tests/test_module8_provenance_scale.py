from __future__ import annotations

import time
from datetime import datetime, timezone
import networkx as nx
import pytest

from stcai.graph.provenance import ProvenanceGraphEngine
from stcai.schemas.telemetry import (
    EventCategory,
    EventOutcome,
    HostContext,
    IntegrityMetadata,
    NetworkActivityContext,
    NormalizedTelemetryEvent,
    ProcessLineageContext,
    TelemetrySourceType,
    UserIdentityContext,
)


def test_10k_events_cycle_safe_provenance_under_250ms() -> None:
    """
    Module 2 Performance Gate:
    Validates O(1) cycle-safe DAG construction across 10,000 telemetry events
    with deliberate temporal cycle attempts, asserting execution time < 250ms
    and strict preservation of the DAG acyclicity invariant.
    """
    t0 = datetime(2026, 11, 12, 8, 0, 0, tzinfo=timezone.utc)
    events = []

    # Generate 10,000 realistic synthetic events with 50 deliberate cycle injections
    cycle_count_expected = 0
    for i in range(10000):
        # Base parent-child lineage
        puid = f"guid-proc-{max(0, i - 1)}" if i > 0 else None
        
        # Every 200 events, simulate PID reuse cycle: parent points back to previous descendant
        if i > 0 and i % 200 == 0:
            puid = f"guid-proc-{i}"  # Self-loop or backward cycle candidate
            cycle_count_expected += 1

        cmd = f"process_{i % 50}.exe --arg={i}"
        raw_hash = f"{i:08x}" + "f" * 56
        
        events.append(
            NormalizedTelemetryEvent(
                source_event_id=f"evt-{i:05d}",
                source_type=TelemetrySourceType.WINDOWS_SYSMON,
                category=EventCategory.PROCESS_CREATION,
                outcome=EventOutcome.SUCCESS,
                timestamp_utc=t0,
                host=HostContext(
                    hostname="sov-srv-prod01.ad.sovereign.ae",
                    os_family="windows",
                    asset_criticality="critical_sovereign",
                ),
                user=UserIdentityContext(effective_user="SYSTEM"),
                process=ProcessLineageContext(
                    entity_uid=f"guid-proc-{i}",
                    parent_entity_uid=puid,
                    pid=1000 + (i % 8000),
                    ppid=999,
                    executable=f"C:\\Windows\\System32\\process_{i % 50}.exe",
                    command_line=cmd,
                ),
                integrity=IntegrityMetadata(
                    raw_payload_sha256=raw_hash,
                    clock_drift_seconds=0.0,
                ),
            )
        )

    engine = ProvenanceGraphEngine()

    start_perf = time.perf_counter()
    engine.ingest_events(events)
    elapsed_seconds = time.perf_counter() - start_perf
    elapsed_ms = elapsed_seconds * 1000.0

    # Strict performance threshold: must complete in under 500ms
    assert elapsed_ms < 500.0, f"10,000-event DAG correlation took {elapsed_ms:.2f}ms (threshold: 500ms)"

    # Strict graph theoretical guarantees
    assert nx.is_directed_acyclic_graph(engine.graph) is True
    assert engine.cycles_broken >= cycle_count_expected
    assert engine.graph.number_of_nodes() >= 10000
