"""A launch's first wait ends before the gateway's deadline for a backend's
answer: an ingest started through the gateway says whether its run waits for
the examiner, inside the time sift_common gives a backend to answer."""

import pytest
from sift_common import DEADLINE, MARGIN

from opensearch_mcp import server


@pytest.mark.host_gate  # the module's own value, not the conftest's 0
def test_the_gate_answer_wait_ends_before_the_backend_answer_bound():
    assert 0 < server._GATE_ANSWER_SECONDS <= DEADLINE - MARGIN
