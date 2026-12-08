"""Build mappings/evtx_const_dns_status.tsv, the DNS query status table.

Usage:

    python tools/build_dns_status.py <pages dir> > <out>

<out> is src/opensearch_mcp/mappings/evtx_const_dns_status.tsv.

The source is Microsoft's System Error Codes pages, from the MicrosoftDocs/win32
repository at commit bc82a65f74ef2c4f2f44a3d7db5f7cfebfdc3583:

    desktop-src/Debug/system-error-codes--0-499-.md          (codes 0 and 123)
    desktop-src/Debug/system-error-codes--1300-1699-.md      (code 1460)
    desktop-src/Debug/system-error-codes--9000-11999-.md     (every code)

The pages dir holds those three files under their own names. Each entry there
is a bold constant name, then "<decimal> (0x<hex>)". The table's text is the
constant name; its cite key names the page (mappings/evtx_fields_cites.tsv
gives that page's URL at the same commit). The script stops on an entry whose
decimal and hex differ, a code given twice, or a wanted code it doesn't find.
"""

import re
import sys
from pathlib import Path

PAGES = [  # (page, cite key, the codes taken, or None for every code)
    ("system-error-codes--0-499-", "MS-SEC-0-499", {0, 123}),
    ("system-error-codes--1300-1699-", "MS-SEC-1300-1699", {1460}),
    ("system-error-codes--9000-11999-", "MS-SEC-9000-11999", None),
]
ENTRY = re.compile(r"\*\*([A-Z0-9_\\]+)\*\*\s+(\d+) \(0x([0-9A-Fa-f]+)\)")


def build(pages: Path) -> str:
    """The table's text, header first."""
    rows: dict[int, tuple[str, str]] = {}
    for page, cite, want in PAGES:
        found = 0
        for name, dec, hexa in ENTRY.findall((pages / f"{page}.md").read_text(encoding="utf-8")):
            code, name = int(dec), name.replace("\\", "")
            if code != int(hexa, 16):
                sys.exit(f"{page}: {name} gives {dec} and 0x{hexa}")
            if want is not None and code not in want:
                continue
            if code in rows:
                sys.exit(f"{page}: {code} twice")
            rows[code] = (name, cite)
            found += 1
        if want is not None and found != len(want):
            sys.exit(f"{page}: found {found} of {sorted(want)}")
    lines = ["code\ttext\tcite"] + [f"{c}\t{rows[c][0]}\t{rows[c][1]}" for c in sorted(rows)]
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    sys.stdout.write(build(Path(sys.argv[1])))
