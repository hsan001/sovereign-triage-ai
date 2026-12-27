"""Phase 3: Stateful sliding-window PASTE causal DAG and Sigma v2 detection engine."""

from stcai.engine.dag import SlidingWindowPasteEngine
from stcai.engine.migrations import ENGINE_MIGRATION_LOCK_ID, ensure_engine_schema
from stcai.engine.models import (
    ATTACK_TACTIC_SLUGS,
    ATTACK_VERSION,
    CorrelatedCausalChain,
    DetectionMatch,
    EngineConfig,
    EvictionMetrics,
    MitreAttackMetadata,
    PasteDagEdge,
    PasteDagNode,
    PruningMetrics,
    SigmaLogSourceV2,
    SigmaRuleV2,
    TranspiledQueryBundle,
)
from stcai.engine.sigma import (
    SigmaEngine,
    load_builtin_rules,
    load_rules_from_dir,
    parse_sigma_rule,
    transpile_rule,
    transpile_to_sentinel_kql,
    transpile_to_splunk_spl,
    validate_mitre_attack_tags,
)
from stcai.engine.store import (
    EngineBatchStats,
    EngineStore,
    EngineStoreConfig,
    create_engine_pool,
    redact_engine_error,
)

__all__: list[str] = [
    "ATTACK_TACTIC_SLUGS",
    "ATTACK_VERSION",
    "CorrelatedCausalChain",
    "DetectionMatch",
    "ENGINE_MIGRATION_LOCK_ID",
    "EngineBatchStats",
    "EngineConfig",
    "EngineStore",
    "EngineStoreConfig",
    "EvictionMetrics",
    "MitreAttackMetadata",
    "PasteDagEdge",
    "PasteDagNode",
    "PruningMetrics",
    "SigmaEngine",
    "SigmaLogSourceV2",
    "SigmaRuleV2",
    "SlidingWindowPasteEngine",
    "TranspiledQueryBundle",
    "create_engine_pool",
    "ensure_engine_schema",
    "load_builtin_rules",
    "load_rules_from_dir",
    "parse_sigma_rule",
    "redact_engine_error",
    "transpile_rule",
    "transpile_to_sentinel_kql",
    "transpile_to_splunk_spl",
    "validate_mitre_attack_tags",
]
