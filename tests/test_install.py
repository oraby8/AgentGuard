from __future__ import annotations

import importlib.metadata
import importlib.util
from pathlib import Path


def test_distribution_metadata() -> None:
    dist = importlib.metadata.distribution("agentguard")
    assert dist.version == "0.1.0rc2"


def test_py_typed_marker() -> None:
    spec = importlib.util.find_spec("agentguard")
    assert spec is not None and spec.origin is not None
    marker = Path(spec.origin).resolve().parent / "py.typed"
    assert marker.is_file()