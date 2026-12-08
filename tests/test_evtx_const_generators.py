"""The scripts that build the cited constant tables from Microsoft's page
sources (tools/build_dns_status.py, tools/build_sddl_tokens.py), run on
synthetic pages in the shapes those sources have.
"""

from __future__ import annotations

import importlib.util
import runpy
import sys
from pathlib import Path

import pytest

TOOLS = Path(__file__).resolve().parent.parent / "tools"


def _load(name):
    spec = importlib.util.spec_from_file_location(name, TOOLS / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def dns():
    return _load("build_dns_status")


@pytest.fixture
def sddl():
    return _load("build_sddl_tokens")


# --- the DNS query status table -------------------------------------------------

LOW = "**ERROR\\_SUCCESS**\n\n0 (0x0)\n\nThe operation completed successfully.\n\n" \
      "**ERROR\\_INVALID\\_FUNCTION**\n\n1 (0x1)\n\nIncorrect function.\n\n" \
      "**ERROR\\_INVALID\\_NAME**\n\n123 (0x7B)\n\nThe filename, directory name, or volume " \
      "label syntax is incorrect.\n"  # fmt: skip
MID = "**ERROR\\_TIMEOUT**\n\n1460 (0x5B4)\n\nThis operation returned because the timeout...\n"
HIGH = "**DNS\\_ERROR\\_RCODE\\_NAME\\_ERROR**\n\n9003 (0x232B)\n\nDNS name does not exist.\n\n" \
       "**DNS\\_INFO\\_NO\\_RECORDS**\n\n9501 (0x251D)\n\nNo records found.\n"  # fmt: skip


def _dns_pages(tmp_path, low=LOW, mid=MID, high=HIGH):
    for page, text in [("0-499", low), ("1300-1699", mid), ("9000-11999", high)]:
        (tmp_path / f"system-error-codes--{page}-.md").write_text(text, encoding="utf-8")
    return tmp_path


def test_dns_status_takes_the_wanted_codes_and_every_dns_code_in_order(dns, tmp_path):
    assert dns.build(_dns_pages(tmp_path)).splitlines() == [
        "code\ttext\tcite",
        "0\tERROR_SUCCESS\tMS-SEC-0-499",
        "123\tERROR_INVALID_NAME\tMS-SEC-0-499",
        "1460\tERROR_TIMEOUT\tMS-SEC-1300-1699",
        "9003\tDNS_ERROR_RCODE_NAME_ERROR\tMS-SEC-9000-11999",
        "9501\tDNS_INFO_NO_RECORDS\tMS-SEC-9000-11999",
    ]


@pytest.mark.parametrize(
    "pages",
    [{"high": HIGH.replace("(0x232B)", "(0x232C)")}, {"mid": "no entry here\n"},
     {"high": HIGH + HIGH.split("\n\n")[0] + "\n\n9003 (0x232B)\n"}],
    ids=["decimal-and-hex-differ", "wanted-code-missing", "code-twice"],
)  # fmt: skip
def test_dns_status_stops_on_a_page_it_cannot_trust(dns, tmp_path, pages):
    with pytest.raises(SystemExit):
        dns.build(_dns_pages(tmp_path, **pages))


def test_dns_status_writes_the_table_to_stdout(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["build_dns_status.py", str(_dns_pages(tmp_path))])
    runpy.run_path(str(TOOLS / "build_dns_status.py"), run_name="__main__")
    assert capsys.readouterr().out.splitlines()[:2] == [
        "code\ttext\tcite",
        "0\tERROR_SUCCESS\tMS-SEC-0-499",
    ]


# --- the SDDL token tables -------------------------------------------------------

ACE = """\
Intro text.

| ACE type string | Constant in Sddl.h | ACE type value |
|-----------------|--------------------|----------------|
| "A" | SDDL\\_ACCESS\\_ALLOWED | ACCESS\\_ALLOWED\\_ACE\\_TYPE |
| "XA" | SDDL\\_CALLBACK\\_ACCESS\\_ALLOWED | ACCESS\\_ALLOWED\\_CALLBACK\\_ACE\\_TYPE |
| "ZA" | SDDL\\_CALLBACK\\_OBJECT\\_ACCESS\\_ALLOWED | ACCESS\\_ALLOWED\\_CALLBACK\\_ACE\\_TYPE |
| "SP" | SDDL\\_SCOPED\\_POLICY\\_ID | SYSTEM\\_SCOPED\\_POLICY\\_ID\\_ACE\\_TYPE {NOTE} |

| ACE flags string | Constant in Sddl.h | ACE flag value |
|------------------|--------------------|----------------|
| "CI" | SDDL\\_CONTAINER\\_INHERIT | CONTAINER\\_INHERIT\\_ACE |
| "CR" | SDDL\\_AUDIT\\_SUCCESS | SUCCESSFUL\\_ACCESS\\_ACE\\_FLAG |

| Access rights string | Constant in Sddl.h | Access right value |
|----------------------|--------------------|--------------------|
| "CR" | SDDL\\_CONTROL\\_ACCESS | ADS\\_RIGHT\\_DS\\_CONTROL\\_ACCESS |
""".replace("{NOTE}", "**Windows Server 2008:** Not available.")
SID = """\
| SDDL SID string | Constant in Sddl.h | Account alias and corresponding RID |
|-----------------|--------------------|-------------------------------------|
| "WD" | SDDL\\_EVERYONE | Everyone. |
| "SY" | SDDL\\_LOCAL\\_SYSTEM | Local system. |
"""


def _sddl_pages(tmp_path, ace=ACE, sid=SID):
    (tmp_path / "ace-strings.md").write_text(ace, encoding="utf-8")
    (tmp_path / "sid-strings.md").write_text(sid, encoding="utf-8")
    return tmp_path


@pytest.mark.parametrize(
    "table, rows",
    [("ace_types", ["A\tACCESS_ALLOWED_ACE_TYPE\tMS-ACE",
                    "XA\tACCESS_ALLOWED_CALLBACK_ACE_TYPE\tMS-ACE",
                    # the page gives ZA XA's constant: [MS-DTYP] 2.5.1.1 names it
                    "ZA\tACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE\tMS-DTYP",
                    "SP\tSYSTEM_SCOPED_POLICY_ID_ACE_TYPE\tMS-ACE"]),
     ("ace_flags", ["CI\tCONTAINER_INHERIT_ACE\tMS-ACE",
                    "CR\tSUCCESSFUL_ACCESS_ACE_FLAG\tMS-ACE"]),
     ("ace_rights", ["CR\tADS_RIGHT_DS_CONTROL_ACCESS\tMS-ACE"]),
     ("sid_aliases", ["WD\tSDDL_EVERYONE\tMS-SIDSTR", "SY\tSDDL_LOCAL_SYSTEM\tMS-SIDSTR"])],
)  # fmt: skip
def test_a_token_table_reads_its_own_source_table_in_page_order(sddl, tmp_path, table, rows):
    assert sddl.build(_sddl_pages(tmp_path), table).splitlines() == ["code\ttext\tcite", *rows]


@pytest.mark.parametrize(
    "pages, table",
    [({"ace": ACE.replace('| "XA"', '| "A"')}, "ace_types"),
     ({"sid": SID.replace("SDDL\\_EVERYONE", "SDDL\\_EVERYONE or SDDL\\_WORLD")}, "sid_aliases"),
     ({"sid": SID.replace("SDDL SID string", "Other table")}, "sid_aliases"),
     ({"ace": ACE.replace(" | ADS\\_RIGHT\\_DS\\_CONTROL\\_ACCESS |", " |")}, "ace_rights")],
    ids=["token-twice", "not-one-constant", "no-table", "no-column"],
)  # fmt: skip
def test_a_token_table_stops_on_a_page_it_cannot_trust(sddl, tmp_path, pages, table):
    with pytest.raises(SystemExit):
        sddl.build(_sddl_pages(tmp_path, **pages), table)


def test_a_token_table_is_written_to_stdout(tmp_path, monkeypatch, capsys):
    argv = ["build_sddl_tokens.py", str(_sddl_pages(tmp_path)), "sid_aliases"]
    monkeypatch.setattr(sys, "argv", argv)
    runpy.run_path(str(TOOLS / "build_sddl_tokens.py"), run_name="__main__")
    assert capsys.readouterr().out.splitlines()[1] == "WD\tSDDL_EVERYONE\tMS-SIDSTR"
