"""Build one of the SDDL token tables a SACL's description reads.

Usage:

    python tools/build_sddl_tokens.py <pages dir> <table> > <out>

<out> is src/opensearch_mcp/mappings/evtx_const_<table>.tsv.

<table> is ace_types, ace_flags, ace_rights or sid_aliases. The source is
Microsoft's ACE Strings and SID Strings pages, from the MicrosoftDocs/win32
repository at commit bc82a65f74ef2c4f2f44a3d7db5f7cfebfdc3583:

    desktop-src/SecAuthZ/ace-strings.md    (ace_types, ace_flags, ace_rights)
    desktop-src/SecAuthZ/sid-strings.md    (sid_aliases)

The pages dir holds those two files under their own names. Each table there
gives a quoted token of one or two letters, its Sddl.h constant and (on the ACE Strings
page) the constant the token stands for. A token's text is that constant: the
third column on the ACE Strings page, the Sddl.h constant on the SID Strings
page. The table's cite key names the page (mappings/evtx_fields_cites.tsv gives
that page's URL at the same commit). Availability notes after a constant
("**Windows ...:** Not available.") are not part of it. The script stops on a
cell that isn't one constant, a token given twice in one table, or a table it
doesn't find.

One token's text comes from [MS-DTYP] instead (OVERRIDES): the ACE Strings page
gives ZA the constant it gives XA, and [MS-DTYP] section 2.5.1.1, revision 42.0
of 11/19/2024 (the DOCX at the MS-DTYP cite's URL, sha256
518a70cbf464a65e4f92f5e94f270e1be77238e2f1ef6a3561a8d1db26a449e9), names ZA
"Object Access Allowed Callback", and its note <82> names that type
ACCESS_ALLOWED_CALLBACK_OBJECT_ACE.
"""

import re
import sys
from pathlib import Path

TABLES = {  # table: (page, the first header cell of each source table, column, cite key)
    "ace_types": ("ace-strings", {"ACE type string"}, 2, "MS-ACE"),
    "ace_flags": ("ace-strings", {"ACE flags string"}, 2, "MS-ACE"),
    "ace_rights": ("ace-strings", {"Access rights string"}, 2, "MS-ACE"),
    "sid_aliases": ("sid-strings", {"SDDL SID string"}, 1, "MS-SIDSTR"),
}
TOKEN = re.compile(r'"([A-Z]{1,2})"')
OVERRIDES = {  # (table, token): (text, cite key)
    ("ace_types", "ZA"): ("ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE", "MS-DTYP"),
}
CONSTANT = re.compile(r"([A-Za-z0-9_]+)(?: \*\*.*)?")


def _cells(line: str) -> list[str]:
    return [c.strip().replace("\\_", "_") for c in line.strip().strip("|").split("|")]


def build(pages: Path, table: str) -> str:
    """The table's text, header first."""
    page, heads, column, cite = TABLES[table]
    rows: dict[str, str] = {}
    source = None  # the header cell of the source table the line is in
    for line in (pages / f"{page}.md").read_text(encoding="utf-8").splitlines():
        if not line.startswith("|"):
            source = None
            continue
        cells = _cells(line)
        token = TOKEN.fullmatch(cells[0])
        if not token:
            source = cells[0] if source is None else source
            continue
        if source not in heads:
            continue
        constant = CONSTANT.fullmatch(cells[column]) if len(cells) > column else None
        if not constant:
            sys.exit(f"{page}: {token[1]}: {cells[column : column + 1]} isn't one constant")
        if token[1] in rows:
            sys.exit(f"{page}: {token[1]} twice in {table}")
        rows[token[1]] = constant[1]
    if not rows:
        sys.exit(f"{page}: no {table} table")
    cells = {t: OVERRIDES.get((table, t), (c, cite)) for t, c in rows.items()}
    lines = ["code\ttext\tcite"] + [f"{t}\t{c}\t{k}" for t, (c, k) in cells.items()]
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    sys.stdout.write(build(Path(sys.argv[1]), sys.argv[2]))
