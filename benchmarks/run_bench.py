from __future__ import annotations

import json
import os
import sys
import time
import tracemalloc
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

# Ensure src is in Python path for direct execution
REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import networkx as nx

from stcai.graph.provenance import ProvenanceGraphEngine
from stcai.schemas.telemetry import (
    EventCategory,
    EventOutcome,
    HostContext,
    IntegrityMetadata,
    NormalizedTelemetryEvent,
    ProcessLineageContext,
    TelemetrySourceType,
    UserIdentityContext,
)


def generate_benchmark_workload(count: int = 10000) -> List[NormalizedTelemetryEvent]:
    t0 = datetime(2026, 11, 12, 9, 0, 0, tzinfo=timezone.utc)
    events: List[NormalizedTelemetryEvent] = []

    for i in range(count):
        puid = f"guid-proc-{max(0, i - 1)}" if i > 0 else None
        # Inject realistic PID reuse cycle candidates periodically
        if i > 0 and i % 250 == 0:
            puid = f"guid-proc-{i}"

        cmd = f"telemetry_worker_{i % 30}.exe --batch-id={i}"
        raw_hash = f"{i:08x}" + "e" * 56

        events.append(
            NormalizedTelemetryEvent(
                source_event_id=f"bench-evt-{i:05d}",
                source_type=TelemetrySourceType.WINDOWS_SYSMON,
                category=EventCategory.PROCESS_CREATION,
                outcome=EventOutcome.SUCCESS,
                timestamp_utc=t0,
                host=HostContext(
                    hostname="sov-bench-node01.sovereign.ae",
                    os_family="windows",
                    asset_criticality="critical_sovereign",
                ),
                user=UserIdentityContext(effective_user="SYSTEM"),
                process=ProcessLineageContext(
                    entity_uid=f"guid-proc-{i}",
                    parent_entity_uid=puid,
                    pid=1000 + (i % 5000),
                    ppid=999,
                    executable=f"C:\\Windows\\System32\\telemetry_worker_{i % 30}.exe",
                    command_line=cmd,
                ),
                integrity=IntegrityMetadata(
                    raw_payload_sha256=raw_hash,
                    clock_drift_seconds=0.0,
                ),
            )
        )
    return events


def run_benchmark() -> Dict[str, Any]:
    print("[*] Generating 10,000 synthetic enterprise telemetry events...")
    events = generate_benchmark_workload(10000)

    tracemalloc.start()
    engine = ProvenanceGraphEngine()

    print("[*] Ingesting 10,000 events into cycle-safe DAG provenance engine...")
    latencies_ms: List[float] = []
    
    t_start = time.perf_counter()
    for evt in events:
        evt_start = time.perf_counter()
        engine.add_event(evt)
        latencies_ms.append((time.perf_counter() - evt_start) * 1000.0)
    t_end = time.perf_counter()

    current_mem_bytes, peak_mem_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    total_time_sec = t_end - t_start
    total_time_ms = total_time_sec * 1000.0
    throughput_eps = len(events) / total_time_sec if total_time_sec > 0 else 0.0

    latencies_ms.sort()
    p50_latency = latencies_ms[int(len(latencies_ms) * 0.50)]
    p95_latency = latencies_ms[int(len(latencies_ms) * 0.95)]
    p99_latency = latencies_ms[int(len(latencies_ms) * 0.99)]

    # Pruning benchmark
    prune_start = time.perf_counter()
    engine.prune_benign_noise()
    prune_time_ms = (time.perf_counter() - prune_start) * 1000.0

    is_dag = nx.is_directed_acyclic_graph(engine.graph)
    node_count = engine.graph.number_of_nodes()
    edge_count = engine.graph.number_of_edges()
    cycles_broken = engine.cycles_broken

    results: Dict[str, Any] = {
        "benchmark_timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "workload": {
            "total_events": len(events),
            "event_type": "Sysmon Process Lineage & PID Reuse Fuzzing",
        },
        "performance": {
            "total_ingestion_time_ms": round(total_time_ms, 2),
            "throughput_events_per_sec": round(throughput_eps, 2),
            "latency_p50_ms": round(p50_latency, 4),
            "latency_p95_ms": round(p95_latency, 4),
            "latency_p99_ms": round(p99_latency, 4),
            "pruning_latency_ms": round(prune_time_ms, 2),
        },
        "memory": {
            "current_memory_mb": round(current_mem_bytes / (1024 * 1024), 2),
            "peak_memory_mb": round(peak_mem_bytes / (1024 * 1024), 2),
        },
        "graph_integrity": {
            "is_directed_acyclic_graph": is_dag,
            "retained_nodes": node_count,
            "retained_edges": edge_count,
            "cycles_detected_and_neutralized": cycles_broken,
        },
    }

    # Save to benchmarks/results.json
    output_dir = REPO_ROOT / "benchmarks"
    output_dir.mkdir(parents=True, exist_ok=True)
    results_path = output_dir / "results.json"
    results_path.write_text(json.dumps(results, indent=2), encoding="utf-8")

    print("\n" + "=" * 60)
    print("S-TCAI HIGH-THROUGHPUT PROVENANCE BENCHMARK RESULTS")
    print("=" * 60)
    print(f"Total Events Processed : {len(events):,}")
    print(f"Total Ingestion Time   : {total_time_ms:.2f} ms")
    print(f"Throughput (EPS)       : {throughput_eps:,.2f} events/sec")
    print(f"Latency p50            : {p50_latency:.4f} ms")
    print(f"Latency p95            : {p95_latency:.4f} ms")
    print(f"Latency p99            : {p99_latency:.4f} ms")
    print(f"Peak Memory Allocated  : {peak_mem_bytes / (1024 * 1024):.2f} MB")
    print(f"DAG Acyclicity Status  : {'VERIFIED PASS' if is_dag else 'FAILED'}")
    print(f"Cycles Neutralized     : {cycles_broken}")
    print(f"Report Written To      : {results_path}")
    print("=" * 60 + "\n")

    return results


if __name__ == "__main__":
    run_benchmark()
