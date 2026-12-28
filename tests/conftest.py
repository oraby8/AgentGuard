from __future__ import annotations

import pytest

from agentguard import PseudonymContext

TEST_KEY = PseudonymContext.generate_key()


@pytest.fixture
def pseudonym() -> PseudonymContext:
    return PseudonymContext(scope="req-1", key=TEST_KEY)
