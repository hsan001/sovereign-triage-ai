"""Strict Pydantic v2 models for the Phase 3 PASTE DAG and Sigma v2 engine."""

from __future__ import annotations

from datetime import datetime, timezone
import re
from typing import Annotated, Any, Literal
import uuid

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

ATTACK_VERSION = "20.2"
ATTACK_TECHNIQUE_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")
ATTACK_TACTIC_SLUGS: frozenset[str] = frozenset(
    {
        "reconnaissance",
        "resource_development",
        "initial_access",
        "execution",
        "persistence",
        "privilege_escalation",
        "defense_evasion",
        "credential_access",
        "discovery",
        "lateral_movement",
        "collection",
        "command_and_control",
        "exfiltration",
        "impact",
    }
)

Sha256Hex = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
NodeType = Literal["process", "file", "network"]
SigmaLevel = Literal["informational", "low", "medium", "high", "critical"]
SigmaStatus = Literal["stable", "test", "experimental", "deprecated", "unsupported"]
SigmaCategory = Literal["process_creation", "network_connection", "file_event"]
SigmaProduct = Literal["windows", "linux"]
SigmaService = Literal["sysmon", "auditd"]
VerdictLabel = Literal["alert", "suspicious", "benign"]


class _StrictEngineModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


def _normalize_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


class EngineConfig(_StrictEngineModel):
    """Bounded runtime settings for SlidingWindowPasteEngine under 512 MiB RAM."""

    window_seconds: int = Field(default=3600, ge=1, le=86400 * 7)
    max_nodes: int = Field(default=10_000, ge=4, le=100_000)
    max_edges: int = Field(default=25_000, ge=4, le=250_000)
    hysteresis_ratio: float = Field(default=0.90, ge=0.50, le=1.0)
    evict_batch_size: int = Field(default=500, ge=1, le=5000)
    prune_risk_threshold: int = Field(default=40, ge=1, le=100)
    alert_risk_threshold: int = Field(default=60, ge=1, le=100)
    max_evidence_per_node: int = Field(default=16, ge=1, le=128)
    max_subgraph_nodes: int = Field(default=64, ge=4, le=512)
    max_subgraph_hops: int = Field(default=8, ge=1, le=32)
    decay_tau_seconds: float = Field(default=300.0, gt=0.0, le=86400.0)
    out_of_order_grace_seconds: int = Field(default=30, ge=0, le=3600)

    @model_validator(mode="after")
    def _validate_thresholds(self) -> EngineConfig:
        if self.alert_risk_threshold < self.prune_risk_threshold:
            raise ValueError("alert_risk_threshold must be >= prune_risk_threshold")
        return self


class PasteDagNode(_StrictEngineModel):
    """Immutable host-scoped PASTE causal DAG node snapshot."""

    node_key: str = Field(min_length=1, max_length=512)
    hostname: str = Field(min_length=1, max_length=255)
    node_type: NodeType
    entity_uid: str | None = Field(default=None, max_length=255)
    pid: int | None = Field(default=None, ge=0)
    generation: int = Field(default=0, ge=0)
    cycle_version: int = Field(default=0, ge=0)
    cycle_split_from: str | None = Field(default=None, max_length=512)
    topo_depth: int = Field(default=0, ge=0)
    risk_score: int = Field(default=0, ge=0, le=100)
    risk_reasons: tuple[str, ...] = Field(default_factory=tuple)
    first_event_time: datetime
    last_event_time: datetime
    last_ocsf_event_id: int | None = Field(default=None, ge=1)
    evidence_sha256s: tuple[Sha256Hex, ...] = Field(default_factory=tuple)
    mitre_tags: tuple[str, ...] = Field(default_factory=tuple)
    attributes: dict[str, Any] = Field(default_factory=dict)

    @field_validator("first_event_time", "last_event_time")
    @classmethod
    def _ensure_utc(cls, value: datetime) -> datetime:
        return _normalize_utc(value)

    @model_validator(mode="after")
    def _check_time_order(self) -> PasteDagNode:
        if self.last_event_time < self.first_event_time:
            raise ValueError("last_event_time must be >= first_event_time")
        return self


class PasteDagEdge(_StrictEngineModel):
    """Immutable directed causal edge binding telemetry SHA-256 provenance."""

    hostname: str = Field(min_length=1, max_length=255)
    source_node_key: str = Field(min_length=1, max_length=512)
    target_node_key: str = Field(min_length=1, max_length=512)
    relation: str = Field(pattern=r"^[A-Z][A-Z0-9_]{1,31}$")
    ocsf_event_id: int | None = Field(default=None, ge=1)
    class_uid: int = Field(ge=0)
    activity_id: int = Field(ge=0)
    raw_sha256: Sha256Hex
    event_time: datetime
    weight: float = Field(default=1.0, gt=0.0, le=1.0)

    @field_validator("event_time")
    @classmethod
    def _ensure_utc(cls, value: datetime) -> datetime:
        return _normalize_utc(value)

    @model_validator(mode="after")
    def _no_self_loop(self) -> PasteDagEdge:
        if self.source_node_key == self.target_node_key:
            raise ValueError("DAG edge cannot form a self-loop")
        return self


class EvictionMetrics(_StrictEngineModel):
    """Telemetry describing sliding-window time and cap eviction state."""

    window_seconds: int = Field(ge=1)
    max_nodes: int = Field(ge=1)
    max_edges: int = Field(ge=1)
    evicted_nodes: int = Field(ge=0)
    evicted_edges: int = Field(ge=0)
    evicted_by_time: int = Field(ge=0)
    evicted_by_cap: int = Field(ge=0)
    active_nodes: int = Field(ge=0)
    active_edges: int = Field(ge=0)
    cycles_broken: int = Field(ge=0)
    pid_reuse_splits: int = Field(ge=0)


class PruningMetrics(_StrictEngineModel):
    """Bi-directional ancestral reachability noise-pruning accounting."""

    total_nodes_before: int = Field(ge=0)
    retained_nodes_after: int = Field(ge=0)
    pruned_nodes_count: int = Field(ge=0)
    reduction_percentage: float = Field(ge=0.0, le=100.0)
    high_signal_seed_count: int = Field(ge=0)
    cycles_broken: int = Field(ge=0)


class CorrelatedCausalChain(_StrictEngineModel):
    """Correlated acyclic attack/suspicious subgraph with forensic SHA-256 chain."""

    chain_id: Sha256Hex
    hostname: str = Field(min_length=1, max_length=255)
    root_node_key: str = Field(min_length=1, max_length=512)
    highest_risk_score: int = Field(ge=0, le=100)
    verdict_label: VerdictLabel
    nodes: tuple[PasteDagNode, ...] = Field(default_factory=tuple)
    edges: tuple[PasteDagEdge, ...] = Field(default_factory=tuple)
    evidence_sha256s: tuple[Sha256Hex, ...] = Field(default_factory=tuple)
    mitre_techniques: tuple[str, ...] = Field(default_factory=tuple)
    mitre_tactics: tuple[str, ...] = Field(default_factory=tuple)
    matched_rule_ids: tuple[str, ...] = Field(default_factory=tuple)
    pruning_metrics: PruningMetrics


class MitreAttackMetadata(_StrictEngineModel):
    """Validated MITRE ATT&CK v20.2 tactic and technique metadata."""

    attack_version: Literal["20.2"] = ATTACK_VERSION
    tactics: tuple[str, ...] = Field(default_factory=tuple)
    techniques: tuple[str, ...] = Field(default_factory=tuple)
    subtechniques: tuple[str, ...] = Field(default_factory=tuple)
    tags: tuple[str, ...] = Field(default_factory=tuple)

    @model_validator(mode="after")
    def _validate_attack_ids(self) -> MitreAttackMetadata:
        for tactic in self.tactics:
            if tactic not in ATTACK_TACTIC_SLUGS:
                raise ValueError(f"Unsupported MITRE ATT&CK v20.2 tactic slug: {tactic!r}")
        for tech in self.techniques:
            if not ATTACK_TECHNIQUE_RE.match(tech):
                raise ValueError(f"Invalid MITRE ATT&CK technique ID: {tech!r}")
        for sub in self.subtechniques:
            if not re.match(r"^T\d{4}\.\d{3}$", sub):
                raise ValueError(f"Invalid MITRE ATT&CK sub-technique ID: {sub!r}")
        return self


class SigmaLogSourceV2(_StrictEngineModel):
    """Allowlisted Sigma v2 logsource mapped to OCSF v1.10.0 classes."""

    category: SigmaCategory
    product: SigmaProduct
    service: SigmaService


class SigmaRuleV2(_StrictEngineModel):
    """Validated Sigma v2 YAML detection rule with ATT&CK v20.2 mapping."""

    id: str = Field(min_length=36, max_length=36)
    title: str = Field(min_length=5, max_length=256)
    version: str = Field(default="1.0.0", pattern=r"^\d+\.\d+\.\d+$")
    status: SigmaStatus = "experimental"
    description: str = Field(default="", max_length=2048)
    author: str = Field(min_length=1, max_length=256)
    date: str = Field(pattern=r"^\d{4}-\d{2}-\d{2}$")
    level: SigmaLevel
    logsource: SigmaLogSourceV2
    detection: dict[str, Any]
    tags: tuple[str, ...] = Field(default_factory=tuple)
    falsepositives: tuple[str, ...] = Field(default_factory=tuple)
    mitre: MitreAttackMetadata
    raw_yaml: str = Field(min_length=1, max_length=65536)

    @field_validator("id")
    @classmethod
    def _validate_uuid(cls, value: str) -> str:
        parsed = uuid.UUID(value)
        return str(parsed)


class TranspiledQueryBundle(_StrictEngineModel):
    """Injection-safe Splunk SPL and Microsoft Sentinel KQL queries."""

    rule_id: str = Field(min_length=36, max_length=36)
    splunk_spl: str = Field(min_length=1, max_length=8192)
    sentinel_kql: str = Field(min_length=1, max_length=8192)
    sentinel_table: Literal[
        "DeviceProcessEvents",
        "DeviceNetworkEvents",
        "DeviceFileEvents",
        "Syslog",
    ]
    splunk_source: str = Field(min_length=1, max_length=256)
    mitre_attack_version: Literal["20.2"] = ATTACK_VERSION
    escaping_verified: bool = True


class DetectionMatch(_StrictEngineModel):
    """Deterministic Sigma v2 detection match with forensic lineage."""

    alert_fingerprint: Sha256Hex
    rule_id: str = Field(min_length=36, max_length=36)
    rule_version: str = Field(pattern=r"^\d+\.\d+\.\d+$")
    rule_title: str = Field(min_length=5, max_length=256)
    severity: SigmaLevel
    hostname: str = Field(min_length=1, max_length=255)
    ocsf_event_id: int | None = Field(default=None, ge=1)
    raw_sha256: Sha256Hex
    root_node_key: str = Field(min_length=1, max_length=512)
    matched_node_key: str = Field(min_length=1, max_length=512)
    event_time: datetime
    mitre: MitreAttackMetadata
    evidence_sha256s: tuple[Sha256Hex, ...] = Field(default_factory=tuple)
    transpiled: TranspiledQueryBundle
    matched_selections: tuple[str, ...] = Field(default_factory=tuple)

    @field_validator("event_time")
    @classmethod
    def _ensure_utc(cls, value: datetime) -> datetime:
        return _normalize_utc(value)


__all__ = [
    "ATTACK_TACTIC_SLUGS",
    "ATTACK_TECHNIQUE_RE",
    "ATTACK_VERSION",
    "CorrelatedCausalChain",
    "DetectionMatch",
    "EngineConfig",
    "EvictionMetrics",
    "MitreAttackMetadata",
    "NodeType",
    "PasteDagEdge",
    "PasteDagNode",
    "PruningMetrics",
    "Sha256Hex",
    "SigmaCategory",
    "SigmaLevel",
    "SigmaLogSourceV2",
    "SigmaProduct",
    "SigmaRuleV2",
    "SigmaService",
    "SigmaStatus",
    "TranspiledQueryBundle",
    "VerdictLabel",
]
