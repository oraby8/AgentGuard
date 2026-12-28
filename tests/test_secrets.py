from __future__ import annotations

from agentguard import PseudonymContext


def test_pseudonym_context_hides_key_in_repr() -> None:
    key = PseudonymContext.generate_key()
    ctx = PseudonymContext(scope="req-99", key=key)
    shown = repr(ctx)
    assert str(key) not in shown
    assert key.hex() not in shown
    assert "<redacted>" in shown
    assert str(ctx) == shown
