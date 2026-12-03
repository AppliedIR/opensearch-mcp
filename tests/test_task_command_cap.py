"""A task whose Command is too long to index is kept in its record.

OpenSearch refuses a whole record when one keyword value is longer than
32,766 UTF-8 bytes (an immense term), unless the field's ignore_above leaves
that value out of the index. A scheduled task's Command is the evidence's own
text, of any length: the parser copies the program it gives to
process.executable and process.args, which have the event-data cap, and
task.command keeps it as written, so task.command needs the cap too. These
rows send such a task through the real parser and the real flush into the
stand-in cluster that applies that rule with the template the install puts:
the record is stored, its Command kept in task.command and not indexed. An
index made before the cap gets it from the install. Values are synthetic.
"""

from __future__ import annotations

import logging
from unittest.mock import MagicMock, patch

import pytest
from test_case_index_catch_up import LOGGER, _Cluster, _install, _made_before
from test_process_args_cap import CAP, IMMENSE, LONG, TASKS, _cluster, _deployed
from test_windows_parser_ecs import _task

from opensearch_mcp import bulk

CAPPED = {"type": "keyword", "ignore_above": CAP}
ARG = "/run"


def _tasks(tmp_path, command):
    """A task whose Command is `command`, with one argument: (stored, failed)."""
    from opensearch_mcp import parse_tasks

    d = tmp_path / "Tasks"
    d.mkdir()
    (d / "Long").write_text(_task("S-1-5-18", command, ARG), encoding="utf-16")
    count, _skipped, failed = parse_tasks.parse_tasks_dir(
        d, MagicMock(), TASKS, "H1", system_timezone="UTC"
    )
    return count, failed


@pytest.mark.parametrize("command", list(LONG.values()), ids=list(LONG))
def test_a_task_whose_command_is_too_long_to_index_is_stored(tmp_path, command):
    assert len(command.encode()) > IMMENSE and len(command) > CAP
    stored, indexed, answer = _cluster(TASKS)
    bulk.reset_circuit_breaker()
    with patch.object(bulk.helpers, "bulk", side_effect=answer):
        assert _tasks(tmp_path, command) == (1, 0)
    ((doc,), (terms,)) = stored, indexed
    assert doc["task.command"] == command  # kept in the record
    assert "task.command" not in terms  # and not indexed
    assert doc["process.executable"] == command and "process.executable" not in terms
    assert terms["process.args"] == [ARG]  # the argument is indexed


def test_task_command_has_the_event_data_cap():
    assert _deployed(TASKS)["task.command"] == CAPPED


@pytest.mark.parametrize(
    ("have", "was"),
    [({"type": "keyword"}, "none"), ({"type": "keyword", "ignore_above": 256}, "256")],
    ids=["no-cap", "a-lower-cap"],
)
def test_a_tasks_index_made_before_the_cap_gets_it_on_install(have, was, caplog):
    cluster = _Cluster({TASKS: _made_before(TASKS, task__command=have)})
    with caplog.at_level(logging.INFO, logger=LOGGER):
        result = _install(cluster)
    assert cluster.at(TASKS, "task.command") == CAPPED
    assert f"updated {TASKS} task.command ignore_above {was}→{CAP}" in caplog.messages
    assert "task.command" not in result["case_indices"]["mismatched"].get(TASKS, {})
