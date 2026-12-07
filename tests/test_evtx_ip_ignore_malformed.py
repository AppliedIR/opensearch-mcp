"""An evtx record whose ip field holds text that is no address is kept.

OpenSearch refuses a whole record when a value of an ip field is no address,
unless the field's ignore_malformed leaves that value out of the index. An
evtx ip field can hold the evidence's own text (an address field naming a
host), so every ip field the evtx template maps takes ignore_malformed, and
an evtx index made before a field took it gets it from the evtx catch-up:
OpenSearch accepts that change on a mapped ip field. A second catch-up sends
nothing. Values are synthetic.
"""

from __future__ import annotations

import json
import logging
from unittest.mock import MagicMock, patch

import pytest
from test_case_index_catch_up import LOGGER

from opensearch_mcp import mappings

EVTX = "case-c1-evtx-h"


def _shipped() -> dict:
    """The mappings of the shipped evtx template, as the catch-up reads it."""
    return json.loads(mappings._EVTX_TEMPLATE_FILE.read_text())["template"]["mappings"]


# in template order: the order a put names them and the catch-up reports them
IPS = [f for f, m in _shipped()["properties"].items() if m.get("type") == "ip"]
MALFORMED_KEPT = {"type": "ip", "ignore_malformed": True}


def _evtx_made_before(old: dict) -> dict:
    """An evtx index made by the shipped template, but with each field in
    `old` mapped as given there."""
    tmap = _shipped()
    props = {**tmap["properties"], **old}
    nested = mappings._template_props(list(props), props)
    return {"mappings": {"properties": nested, "dynamic_templates": tmap["dynamic_templates"]}}


def _catch_up(index_body: dict, caplog) -> tuple[dict, list]:
    sent = []
    c = MagicMock()
    c.indices.get_mapping.return_value = {EVTX: index_body}
    c.indices.put_mapping.side_effect = lambda index, body: sent.append((index, body))
    with caplog.at_level(logging.INFO, logger=LOGGER):
        result = mappings.patch_evtx_indices(c)
    return result, sent


def test_the_template_maps_the_evtx_address_fields_as_ip():
    assert {"source.ip", "destination.ip", "related.ip", "dns.resolved_ip"} <= set(IPS)


@pytest.mark.parametrize("field", IPS)
def test_every_ip_field_of_the_evtx_template_keeps_a_malformed_value_out(field):
    assert _shipped()["properties"][field] == MALFORMED_KEPT


@pytest.mark.parametrize("field", IPS)
def test_an_evtx_index_made_before_an_ip_field_kept_malformed_values_out_gets_it(field, caplog):
    result, sent = _catch_up(_evtx_made_before({field: {"type": "ip"}}), caplog)
    want = mappings._template_props([field], {field: MALFORMED_KEPT})
    assert sent == [(EVTX, {"properties": want})]
    assert (result["patched"], result["failed"]) == ({EVTX: [field]}, [])
    assert f"updated {EVTX} {field} ignore_malformed false→true" in caplog.messages


def test_an_old_index_gets_every_ip_field_in_one_put_and_a_second_run_sends_nothing(caplog):
    old = {field: {"type": "ip"} for field in IPS}
    result, sent = _catch_up(_evtx_made_before(old), caplog)
    want = mappings._template_props(IPS, {field: MALFORMED_KEPT for field in IPS})
    assert sent == [(EVTX, {"properties": want})]
    assert result["patched"] == {EVTX: IPS}
    # the index as the put left it: the catch-up again changes nothing
    again, sent = _catch_up(_evtx_made_before(dict.fromkeys(IPS, MALFORMED_KEPT)), caplog)
    assert (sent, again["unchanged"]) == ([], [EVTX])


def test_the_audit_of_an_index_given_only_ip_fields_names_ignore_malformed():
    c = MagicMock()
    c.indices.get_mapping.return_value = {EVTX: _evtx_made_before({IPS[0]: {"type": "ip"}})}
    with patch("opensearch_mcp.ops.write") as write:
        mappings.patch_evtx_indices(c, audit=object())
    (call,) = write.call_args_list
    assert call.kwargs["summary"] == "1 evtx index(es) given the template's ignore_malformed"


def test_an_ip_field_already_keeping_malformed_values_out_is_sent_nothing(caplog):
    """The control: an index the shipped template made."""
    result, sent = _catch_up(_evtx_made_before({}), caplog)
    assert (sent, result["unchanged"]) == ([], [EVTX])


@pytest.mark.parametrize("field", IPS)
def test_a_field_the_index_maps_as_no_ip_is_left_as_it_is(field, caplog):
    """An ip field of the template that an old index maps as a keyword (its
    values were indexed as text): ignore_malformed is no keyword parameter,
    and the catch-up sends nothing for it."""
    old = {field: {"type": "keyword", "ignore_above": 8191}}
    result, sent = _catch_up(_evtx_made_before(old), caplog)
    assert (sent, result["unchanged"], result["failed"]) == ([], [EVTX], [])
    assert not [m for m in caplog.messages if "ignore_malformed" in m]


@pytest.mark.parametrize("field", IPS)
def test_an_ip_field_given_ignore_malformed_keeps_its_other_parameters(field, caplog):
    """OpenSearch refuses a put that changes any other parameter of a mapped
    field, so the put sends the index's own parameters with the one added."""
    have = {"type": "ip", "store": True, "doc_values": False}
    result, sent = _catch_up(_evtx_made_before({field: have}), caplog)
    want = mappings._template_props([field], {field: {**have, "ignore_malformed": True}})
    assert sent == [(EVTX, {"properties": want})]
    assert (result["patched"], result["failed"]) == ({EVTX: [field]}, [])
