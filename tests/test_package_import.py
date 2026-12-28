from __future__ import annotations

import agentguard


def test_typed_exports_importable() -> None:
    assert agentguard.PseudonymContext.generate_key()
    assert agentguard.WILDCARD == "*"
