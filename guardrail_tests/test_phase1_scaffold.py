"""Phase 1, Step 1 guardrail tests verifying the v2.0 multi-package scaffold."""

from __future__ import annotations

import importlib
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_STCAI = REPO_ROOT / "src" / "stcai"

V2_ACTIVE_PACKAGES = (
    "ingestor",
    "normalizer",
    "storage",
    "engine",
)

V2_STUB_PACKAGES = (
    "ai",
    "api",
    "connectors",
)

V1_SUBPACKAGES = (
    "compliance",
    "detection",
    "graph",
    "ingest",
    "schemas",
    "triage",
)

V1_MODULES = (
    "cli",
    "pipeline",
)


def test_stcai_package_version_and_v1_exports() -> None:
    stcai = importlib.import_module("stcai")
    pipeline = importlib.import_module("stcai.pipeline")

    assert stcai.__file__ is not None
    assert Path(stcai.__file__).resolve() == (SRC_STCAI / "__init__.py").resolve()
    assert stcai.__version__ == "2.0.0-alpha.1"
    assert "SovereignPipelineResult" in stcai.__all__
    assert "SovereignTriagePipeline" in stcai.__all__
    assert "__version__" not in stcai.__all__
    assert stcai.SovereignPipelineResult is pipeline.SovereignPipelineResult
    assert stcai.SovereignTriagePipeline is pipeline.SovereignTriagePipeline


def test_py_typed_marker_exists_and_is_empty() -> None:
    marker = SRC_STCAI / "py.typed"
    assert marker.is_file()
    assert marker.stat().st_size == 0


@pytest.mark.parametrize("package_name", V2_ACTIVE_PACKAGES)
def test_v2_active_package_imports_cleanly_with_exports(package_name: str) -> None:
    module = importlib.import_module(f"stcai.{package_name}")
    pkg_dir = SRC_STCAI / package_name

    assert module.__file__ is not None
    assert Path(module.__file__).resolve() == (pkg_dir / "__init__.py").resolve()
    assert isinstance(module.__all__, list)
    assert len(module.__all__) > 0
    for symbol in module.__all__:
        assert hasattr(module, symbol), f"Missing exported symbol {symbol!r} in stcai.{package_name}"
    assert module.__doc__ is not None
    stripped_doc = module.__doc__.strip()
    assert stripped_doc
    assert "\n" not in stripped_doc


@pytest.mark.parametrize("package_name", V2_STUB_PACKAGES)
def test_v2_subpackage_imports_cleanly_as_empty_stub(package_name: str) -> None:
    module = importlib.import_module(f"stcai.{package_name}")
    pkg_dir = SRC_STCAI / package_name

    assert module.__file__ is not None
    assert Path(module.__file__).resolve() == (pkg_dir / "__init__.py").resolve()
    assert isinstance(module.__all__, list)
    assert module.__all__ == []
    assert module.__doc__ is not None
    stripped_doc = module.__doc__.strip()
    assert stripped_doc
    assert "\n" not in stripped_doc

    entries = sorted(p.name for p in pkg_dir.iterdir() if p.name != "__pycache__")
    assert entries == ["__init__.py"]


@pytest.mark.parametrize("package_name", V1_SUBPACKAGES)
def test_v1_subpackage_remains_intact(package_name: str) -> None:
    module = importlib.import_module(f"stcai.{package_name}")
    pkg_dir = SRC_STCAI / package_name

    assert module.__file__ is not None
    assert Path(module.__file__).resolve() == (pkg_dir / "__init__.py").resolve()
    assert isinstance(module.__all__, list)
    assert len(module.__all__) > 0
    for symbol in module.__all__:
        assert hasattr(module, symbol), f"Missing exported symbol {symbol!r} in stcai.{package_name}"


@pytest.mark.parametrize("module_name", V1_MODULES)
def test_v1_top_level_module_remains_intact(module_name: str) -> None:
    module = importlib.import_module(f"stcai.{module_name}")
    expected_file = (SRC_STCAI / f"{module_name}.py").resolve()

    assert module.__file__ is not None
    assert Path(module.__file__).resolve() == expected_file


def test_v1_and_v2_neighbor_namespaces_stay_distinct() -> None:
    v1_normalizer = importlib.import_module("stcai.ingest.normalizer")
    v2_normalizer = importlib.import_module("stcai.normalizer")
    v1_engine = importlib.import_module("stcai.triage.engine")
    v2_engine = importlib.import_module("stcai.engine")

    assert hasattr(v1_normalizer, "SysmonNormalizer")
    assert hasattr(v1_normalizer, "AuditdNormalizer")
    assert hasattr(v2_normalizer, "OcsfTelemetryNormalizer")
    assert v2_normalizer is not v1_normalizer

    assert hasattr(v1_engine, "AirGappedTriageEngine")
    assert hasattr(v2_engine, "SlidingWindowPasteEngine")
    assert hasattr(v2_engine, "SigmaEngine")
    assert v2_engine is not v1_engine
