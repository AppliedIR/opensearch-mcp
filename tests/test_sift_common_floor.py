"""The sift-common a scan needs is the one this package requires.

A scan's host gate marks its run as writing, and records that it waits for a
place, through sift-common's host_gate.start_writing and record_place_wait.
0.6.6.3 is the first sift-common that has them. Under an older one this
package installs, then every scan fails with an AttributeError before it
writes anything.
"""

from __future__ import annotations

import re
from pathlib import Path

HOST_GATE_STARTS_WRITING = (0, 6, 6, 3)


def _floor() -> tuple[int, ...]:
    pyproject = (Path(__file__).parents[1] / "pyproject.toml").read_text()
    pins = re.findall(r'^\s*"sift-common>=([\d.]+)"', pyproject, re.M)
    assert len(pins) == 1, pins
    return tuple(int(p) for p in pins[0].split("."))


def test_it_requires_a_sift_common_whose_host_gate_starts_writing():
    assert _floor() >= HOST_GATE_STARTS_WRITING, _floor()
