"""Normalize pyevtx-rs JSON output to ECS fields for OpenSearch indexing."""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import ntpath
import re
import struct
import uuid
from datetime import datetime
from pathlib import Path

from opensearch_mcp.winsplit import _argv, _realm, _split

_INVALID_IPS = {"", "-", "LOCAL", "::"}
_AUDITING = "Microsoft-Windows-Security-Auditing"
_FIELDS_HEADER = [
    "channel",
    "provider",
    "event_id",
    "target",
    "sources",
    "skip",
    "transform",
    "cite",
]


def _num(value) -> int | None:
    """An integer written in decimal or as 0x hex, else None."""
    text = str(value.get("#text") if isinstance(value, dict) else value).strip()
    try:
        return int(text, 16) if text[:2].lower() == "0x" else int(text)
    except ValueError:
        return None


def _long(value) -> int | None:
    """_num's integer when a long field holds it, else None: the field is left
    unwritten and the raw value stays in the event data (a larger number would
    cost its record at the long field, or every later record at serialisation)."""
    number = _num(value)
    return number if number is not None and -(2**63) <= number < 2**63 else None


def _guid(value) -> str | None:
    """A GUID braced and in upper case, the form of Microsoft's sample event
    (MSL4624), from any form of it; a value that isn't a GUID is kept as it is.
    The record stores a GUID as 16 bytes, with no case: Windows' event XML and
    pyevtx-rs render it braced lower (CAPTURE-GUID)."""
    text = str(value).strip()
    try:
        return "{" + str(uuid.UUID(text)).upper() + "}"
    except ValueError:
        return text or None


# the Windows PowerShell engine and provider events' detail block key whose
# value can span lines (the host application's whole command line)
_KV_SPANS = frozenset({"HostApplication"})
# the lines the block ends with, one each, after the command line (measured:
# every 400, 403 and 600 block, two Windows hosts)
_KV_TAIL = ["EngineVersion", "RunspaceId", "PipelineId", "CommandName", "CommandType",
            "ScriptName", "CommandPath", "CommandLine"]  # fmt: skip


def _kv_name(line: str) -> str | None:
    name, sep, _ = line.partition("=")
    return name.strip() if sep else None


def _kv_head(lines: list[str], names: list) -> dict:
    """Each key the lines name to its value: the first line naming it."""
    out: dict = {}
    for name, line in zip(names, lines):
        if name is not None and name not in out:
            out[name] = line.partition("=")[2].strip() or None
    return out


def _kv_block(text: str) -> dict:
    """Each key of a block of Key=Value lines, the shape PowerShell writes its
    host and context details in, to its value: the first line whose name,
    before its first "=", is the key. A block naming the host's command line
    (HostApplication, which can span lines) is read from its end: when its last
    lines are the eight it ends with (_KV_TAIL), the command line runs from its
    own line up to them. Otherwise the command line is the rest of the block,
    and the eight have no value. So no line inside the command line ends it or
    names a field, whatever key it names. Linear in the block's size."""
    lines = text.rstrip().split("\n")
    names = [_kv_name(line) for line in lines]
    span = next((i for i, n in enumerate(names) if n in _KV_SPANS), None)
    out = _kv_head(lines[:span], names[:span])
    if span is None:
        return out
    tail = len(lines) - len(_KV_TAIL)
    whole = tail > span and names[tail:] == _KV_TAIL
    value = "\n".join(lines[span : tail if whole else len(lines)]).partition("=")[2]
    out.setdefault(names[span], value.strip() or None)
    for name, line in zip(_KV_TAIL, lines[tail:] if whole else []):
        out.setdefault(name, line.partition("=")[2].strip() or None)
    return out


def _kv(key: str, value) -> str | None:
    """The value of `key` in a Key=Value block (`_kv_block`)."""
    return _kv_block(str(value)).get(key)


# Microsoft-Windows-PowerShell's ContextInfo (events 4100 and 4103): "Key = Value"
# lines, CRLF ends, the host's command line (Host Application, which can span
# lines) the fifth, and these eleven lines, one each, after it (measured: every
# captured 4100 and 4103 record)
_CONTEXT_SPAN = "Host Application"
_CONTEXT_INFO_TAIL = frozenset({"Engine Version", "Runspace ID", "Pipeline ID", "Command Name",
                                "Command Type", "Script Name", "Command Path", "Sequence Number",
                                "User", "Connected User", "Shell ID"})  # fmt: skip
# a key line's name in a ContextInfo block: words, one space between
_CONTEXT_NAME = re.compile(r"\w+(?: \w+)*")


def _context_info(value) -> dict:
    """Each key of a ContextInfo block to its value, its line ends as LF first.
    The lines before the host's command line (Host Application, which can span
    lines) give their keys' values, the first line naming a key. The lines
    after it are read by their keys, in any order, from the block's end: the
    block's last lines, each a key line (`_CONTEXT_NAME`) naming a key none of
    the others names, back to the first line that isn't one or until the
    eleven keys (_CONTEXT_INFO_TAIL) are all named. The command line runs from
    its own line up to them. Of those lines, the eleven's give their values; a
    key the block lacks has no value, and any other key is not read. So a line
    inside the command line naming a key the block's own lines name is the
    command line's. Linear in the block's size."""
    lines = str(value).replace("\r\n", "\n").rstrip().split("\n")
    names = [_kv_name(line) for line in lines]
    span = next((i for i, n in enumerate(names) if n == _CONTEXT_SPAN), None)
    out = _kv_head(lines[:span], names[:span])
    if span is None:
        return out
    tail, named = len(lines), set()
    while tail - 1 > span and not _CONTEXT_INFO_TAIL <= named:
        name = names[tail - 1]
        if name is None or name in named or name == _CONTEXT_SPAN:
            break
        if not _CONTEXT_NAME.fullmatch(name):
            break
        named.add(name)
        tail -= 1
    value = "\n".join(lines[span:tail]).partition("=")[2]
    out.setdefault(_CONTEXT_SPAN, value.strip() or None)
    for name, line in zip(names[tail:], lines[tail:]):
        if name in _CONTEXT_INFO_TAIL:
            out.setdefault(name, line.partition("=")[2].strip() or None)
    return out


def _ctx(key: str, value) -> str | None:
    """The value of `key` in a ContextInfo block."""
    return _context_info(value).get(key)


def _ctx_remote(key: str, value) -> str | None:
    """The value of `key` in a ContextInfo block whose Connected User is set
    (a remote session's command), else None."""
    block = _context_info(value)
    return block.get(key) if block.get("Connected User") else None


# the lines Windows PowerShell's pipeline context block (event 800) writes, one
# each, between the host's command line and the pipeline's own (measured)
_CONTEXT_TAIL = ["EngineVersion", "RunspaceId", "PipelineId", "ScriptName"]


def _kv_context(key: str, value, command) -> str | None:
    """The value of `key` in Windows PowerShell's pipeline context block (event
    800). The block ends with the pipeline's own command line (CommandLine),
    whose text is the record's first item, and before it EngineVersion,
    RunspaceId, PipelineId and ScriptName, one line each (measured: every 800
    record, two Windows hosts). It is read from its end: the pipeline's command
    line by the first item's text, then those four lines, then the host's
    command line (HostApplication, which can span lines) up to them, and the
    keys before it. So no line inside either command line is read as a key,
    whatever it names. A block of any other shape gives nothing. Linear in
    the block's size."""
    block, text = str(value).rstrip(), str(command or "").rstrip()
    head = block.removesuffix(text) if block.endswith(text) else None
    if head is None or not head.endswith("CommandLine="):
        return None
    lines = head.removesuffix("CommandLine=").split("\n")
    if lines[-1].strip() or [_kv_name(line) for line in lines[-5:-1]] != _CONTEXT_TAIL:
        return None
    lines = lines[:-1]
    names = [_kv_name(line) for line in lines[:-4]]
    if "HostApplication" not in names:
        return None
    span = names.index("HostApplication")
    out: dict = {}
    for name, line in zip(names[:span], lines[:span]):
        if name is not None and name not in out:
            out[name] = line.partition("=")[2].strip() or None
    out["HostApplication"] = "\n".join(lines[span:-4]).partition("=")[2].strip() or None
    for name, line in zip(_CONTEXT_TAIL, lines[-4:]):
        out[name] = line.partition("=")[2].strip() or None
    return out.get(key)


# Sysmon writes IMPHASH as 32 zeros for an image with no import hash: a
# placeholder, no digest of the file, so it fills no field (the raw Hashes
# value keeps it)
_NO_IMPHASH = "0" * 32


def _hash(algo: str, value) -> str | None:
    """One algorithm's digest, in lower case, from a comma list of ALGO=hex
    pairs (Sysmon's Hashes field); None for IMPHASH's all-zero placeholder."""
    for pair in str(value).split(","):
        name, sep, digest = pair.partition("=")
        if sep and name.strip().upper() == algo.upper():
            digest = digest.strip().lower()
            if algo.upper() == "IMPHASH" and digest == _NO_IMPHASH:
                return None
            return digest or None
    return None


# A number's registry details start with its type (measured, Sysmon's
# registry value set), named here as Microsoft's Registry Value Types page names it
_REGISTRY_TYPES = {"DWORD (": "REG_DWORD", "QWORD (": "REG_QWORD"}
# The details Sysmon writes for data it doesn't show; they name no type (CAPTURE-REG)
_NO_REGISTRY_DATA = "Binary Data"


def _registry_type(value) -> str | None:
    """The registry value type a number's details name, else None."""
    text = str(value)
    return next(
        (name for prefix, name in _REGISTRY_TYPES.items() if text.startswith(prefix)), None
    )


def _registry_data(value) -> list[str] | None:
    """A registry value's data, as ECS writes it in registry.data.strings. A
    DWORD's or QWORD's data is its decimal string; data it can't read (more
    than 16 hex digits, no number, or no closing parenthesis) its raw text.
    Sysmon writes a QWORD as its two 32-bit halves, the high half first
    (CAPTURE-REG). The digit limit keeps the string short. Any other details are a
    string value's own data: a REG_SZ value is written as its own text. The one
    exception is "Binary Data", which Sysmon writes in place of the data (a
    REG_MULTI_SZ value, CAPTURE-REG) and which gives None."""
    text = str(value)
    for kind in ("DWORD", "QWORD"):
        if text.startswith(f"{kind} (") and text.endswith(")"):
            break
    else:
        return None if text == _NO_REGISTRY_DATA else [text]
    data = text[len(kind) + 2 : -1].strip()
    parts = [p.strip() for p in data.split("-")] if kind == "QWORD" else [data]
    numbers = [_num(p) if len(p) <= len("0x") + 16 else None for p in parts]
    if None in numbers:
        return [text]
    if kind == "DWORD":
        return [str(numbers[0])]
    if len(numbers) != 2 or not all(0 <= n < 2**32 for n in numbers):
        return [text]
    return [str(numbers[0] << 32 | numbers[1])]


def _sacl_aces(descriptor: str) -> list[str]:
    """The ACE strings of a security descriptor string's SACL (its S: part),
    in order, without their parentheses. A parenthesis inside an ACE (a
    condition) or a quoted string stays part of it."""
    aces: list[str] = []
    depth, start, in_sacl, quoted = 0, 0, False, False
    for i, ch in enumerate(descriptor):
        if quoted:
            quoted = ch != '"'
        elif ch == '"' and depth:
            quoted = True
        elif ch == "(":
            start = i + 1 if depth == 0 else start
            depth += 1
        elif ch == ")" and depth:
            depth -= 1
            if depth == 0 and in_sacl:
                aces.append(descriptor[start:i])
        elif ch == ":" and depth == 0 and i:
            in_sacl = descriptor[i - 1] == "S"  # a component's tag: O, G, D or S
    return aces


def _tokens(table: dict, text: str) -> str:
    """Two-letter tokens by their constant names, joined by " | "; a token
    the table lacks as given."""
    return " | ".join(table.get(text[i : i + 2], text[i : i + 2]) for i in range(0, len(text), 2))


def _ace_text(ace: str) -> str:
    """One ACE string's fields, joined by "; " in their order: the type, flags
    and rights by Microsoft's constant names (hex rights as given), the object
    GUIDs as given, the SID by its Sddl.h alias name or as given, and any
    later field as given. An empty field stays empty."""
    fields = ace.split(";", 6)
    makers = [
        lambda f: _ACE_TYPES.get(f, f),
        lambda f: _tokens(_ACE_FLAGS, f),
        lambda f: f if f.lower().startswith("0x") else _tokens(_ACE_RIGHTS, f),
        str,
        str,
        lambda f: _SID_ALIASES.get(f, f),
    ]
    return "; ".join((makers[i] if i < len(makers) else str)(f) for i, f in enumerate(fields))


def _sacl(value) -> list[str] | None:
    """One string per ACE of a security descriptor's SACL, in ACE order (a
    row's {n} target numbers them), else None."""
    return [_ace_text(ace) for ace in _sacl_aces(str(value))] or None


def _value(text: str) -> str | None:
    return None if text in ("", "-") else text


# An application hive's registry path (measured: Sysmon 13 against a reference parser)
# names no abbreviated hive: it keeps its path and value, with no hive or key.
# Any other path that starts with a backslash is split as before (unmeasured).
_APP_HIVE = "\\REGISTRY\\A\\"


def _token_items(value) -> list[str] | None:
    """A value's %%N message tokens (Windows stores some Security fields as
    the id of a text in the provider's parameter file), split by white space,
    if the value is only such tokens, each N at most 10 digits (a message id
    is 32-bit); else None."""
    items = str(value).split()
    ok = all(
        i[:2] == "%%" and 2 < len(i) <= 12 and i[2:].isascii() and i[2:].isdigit() for i in items
    )
    return items if items and ok else None


# A %%N token inside other text: N at most 10 ASCII digits, as Windows writes a
# message id, with no letter, digit or underscore of any script right after it
# (Python's \w). A value with a run of more than 10 decimal digits of any script
# after %% (Python's \d) is kept whole.
_TOKEN = re.compile(r"%%([0-9]{1,10})(?!\w)")
_TOO_LONG = re.compile(r"%%\d{11}")


def _holds_tokens(value) -> bool:
    """Whether a value is only %%N tokens or a string with one in its text,
    and no %% digit run longer than a message id."""
    if bool(_token_items(value)):
        return True
    return isinstance(value, str) and not _TOO_LONG.search(value) and bool(_TOKEN.search(value))


def _port(value, record) -> int | None:
    """A logon's source port. Windows writes 0 when the logon had no source
    port (Microsoft's 4624 and 4648 pages): 0 beside an address is that port;
    0 with no address is no port."""
    port = _long(value)
    address = _clean_ip(record.get("IpAddress"))
    if port == 0 and (address is None or _ip_version(address) is None):
        return None
    return port


def _signature_valid(value, record) -> bool | None:
    """ECS code_signature.valid from Sysmon's Signed (a signature is present)
    and SignatureStatus (whether it verified): true only for a signature whose
    status is Valid, since ECS valid is a signature verified against the
    file's content; false for no signature or one that failed. None when
    Signed is neither true nor false."""
    signed = {"true": True, "false": False}.get(str(value).strip().lower())
    if signed is None:
        return None
    return signed and str(record.get("SignatureStatus", "")).strip().lower() == "valid"


_SYSMON = "Microsoft-Windows-Sysmon/Operational"
# a record's user names that no user.* field carries but related.user holds:
# 4624's Subject, the account that reported the logon (MSL4624)
_RELATED_NAMES = {("Security", _AUDITING, 4624): ("SubjectUserName",)}
# Sysmon's UtcTime as written: zero-padded ASCII digits, one space, a fraction
_UTC_TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{1,6}")


def _utc_time(payload) -> str | None:
    """A Sysmon event's own time: its UtcTime field, UTC as "YYYY-MM-DD
    HH:MM:SS.fff" (Sysmon's event schema), with the digits as written. None
    when UtcTime is absent, not exactly that form or not a real time, and the
    record time stands."""
    value = payload.get("UtcTime")
    if not isinstance(value, str) or not _UTC_TIME.fullmatch(value):
        return None
    try:
        datetime.strptime(value, "%Y-%m-%d %H:%M:%S.%f")
    except ValueError:
        return None
    return value.replace(" ", "T") + "Z"


# A pipeline detail item's first line: its kind, the command it is about in
# parentheses, its text after ": " (the kinds measured in 4103 Payload and 800's
# third item: CommandInvocation, ParameterBinding, TerminatingError)
_DETAIL_ITEM = re.compile(r"(CommandInvocation|ParameterBinding|TerminatingError)\((.*?)\): (.*)")
# a ParameterBinding's text: the parameter's name, then its value, which can
# span lines
_BOUND = re.compile(r"name=(.*?); value=(.*)", re.DOTALL)


def _invocation_details(value) -> list[dict] | None:
    """A pipeline's details as a list, one object per item, its line ends as
    LF and the ones it starts or ends with dropped. An item starts at a line of
    a kind (`_DETAIL_ITEM`) and takes every line after it up to the next such
    line, blank lines too, so a value written over lines is whole: its type,
    related_command and value (its text after ": "), a ParameterBinding's text
    split into its name and value. Each is as written, quotes and whitespace
    kept. Lines before the first item are one object, their value alone. Text
    of whitespace alone gives None."""
    text = str(value).replace("\r\n", "\n").strip("\n")
    if not text.strip():
        return None
    items: list[list[str]] = []
    for line in text.split("\n"):
        if not items or _DETAIL_ITEM.fullmatch(line):
            items.append([line])
        else:
            items[-1].append(line)
    details = []
    for first, *rest in items:
        kind = _DETAIL_ITEM.fullmatch(first)
        if kind is None:
            details.append({"value": "\n".join([first, *rest])})
            continue
        item = {"type": kind[1], "related_command": kind[2]}
        written = "\n".join([kind[3], *rest])
        bound = _BOUND.fullmatch(written) if kind[1] == "ParameterBinding" else None
        if bound:
            item.update(name=bound[1], value=bound[2])
        else:
            item["value"] = written
        details.append(item)
    return details


# What a row's transform makes of a source value; None means no value
_TRANSFORMS = {
    "none": lambda v: v,
    "hex": lambda v: _long(v if str(v).lower().startswith("0x") else f"0x{v}"),
    "int": _long,
    "bool": lambda v: {"true": True, "false": False}.get(str(v).strip().lower()),
    "lower": lambda v: str(v).lower(),
    "ip": lambda v: _clean_ip(str(v)),
    # a DOMAIN\name split splits a string; any other value is the name as given.
    # An empty or placeholder half is no value (D6)
    "name": lambda v: _value(_split(v)[1]) if isinstance(v, str) else v,
    "domain": lambda v: _value(_split(v)[0]) if isinstance(v, str) else None,
    "realm_name": lambda v: _realm(v)[0] or None,
    "guid": _guid,
    # a registry value's name: the last part of the path a value event names
    "leaf": lambda v: _value(str(v).rpartition("\\")[2]),
    "registry_type": _registry_type,
    "registry_data": _registry_data,
    "sacl": _sacl,
    # a value holding %%N message tokens, as stored (a tokens row's text beside it)
    "tokens_raw": lambda v: v if _holds_tokens(v) else None,
    # text with Windows' CRLF line ends as LF, its blank edges trimmed
    "text_lines": lambda v: str(v).replace("\r\n", "\n").strip() or None,
    # the same, its leading whitespace kept: a command's text as written
    "text_lines_lead": lambda v: str(v).replace("\r\n", "\n").rstrip() or None,
    # ECS network.direction of a host's event, from the host's point of view:
    # a connection it initiated is egress, one it accepted ingress
    "direction": lambda v: {"true": "egress", "false": "ingress"}.get(str(v).strip().lower()),
    "port": _port,  # reads the record's IpAddress too
    "invocation_details": _invocation_details,
    "signature_valid": _signature_valid,  # reads the record's SignatureStatus too
    "const": None,  # the row's sources are the value, always a list
}
# A DOMAIN\name split's two halves come from one source: the first the record
# has. A half that source lacks is absent, never taken from the next source.
_ONE_SOURCE = (_TRANSFORMS["name"], _TRANSFORMS["domain"])
# The transforms a row names with a parameter, as name:parameter
_PARAMETERISED = {"kv": _kv, "hashes": _hash, "ctx": _ctx, "ctx_remote": _ctx_remote}
# The transforms that also read the record's other items: kvctx (800's context
# block, read against the pipeline's command line, the first item)
_RECORD_PARAMETERISED = {"kvctx": lambda key, v, record: _kv_context(key, v, record.get("param1"))}
_TAKES_RECORD: set = {_port, _signature_valid}


def _code_text(table: dict, value) -> str | None:
    """The text a cited table gives a numeric code, else None."""
    return table.get(_num(value))


def _code_named(table: dict, value):
    """The text a cited table gives a numeric code; a code the table lacks, or
    a value that isn't a code, as written."""
    return table.get(_num(value), value)


def _flag_names(table: dict, value) -> list[str] | None:
    """The names of the bits a numeric value sets, in the cited table's
    order, else None. A set bit the table lacks gives no name."""
    n = _num(value)
    names = [text for bit, text in table.items() if n is not None and bit and n & bit == bit]
    return names or None


def _token_texts(table: dict, value) -> str | list[str] | None:
    """The text a cited table gives each %%N token of a value made only of
    tokens, in order (one token's text alone, several a list); a token the
    table lacks as given. A string mixing tokens with other text is that
    string with each token's text in its place, the rest kept as it is. A
    value with no token gives None."""
    items = _token_items(value)
    if items is None:
        if not _holds_tokens(value):
            return None
        return _TOKEN.sub(lambda m: table.get(int(m[1]), m[0]), value)
    texts = [table.get(int(i[2:]), i) for i in items]
    return texts[0] if len(texts) == 1 else texts


# The most characters an answer, and a query's answers, are read as records:
# a DNS name is at most 255 octets (RFC 1035 2.3.4) and a message at most
# 65,535 (RFC 1035 4.2.2). Past either, the text is data alone, so the work
# per record is bounded.
_DNS_ANSWER_MAX = 1024
_DNS_RESULTS_MAX = 65536


def _dns_typed(item: str) -> tuple[str, str] | None:
    """A "type: N data" answer's N, as written, and data, else None. N is a
    DNS RR type, a 16-bit number: 1 to 5 digits, up to 65535. Whitespace,
    line ends too, may
    come before and after N; the data is one line. Read left to right, never
    backtracking, so the time is linear in the answer's length."""
    if not item.startswith("type:"):
        return None
    rest = item[len("type:") :].lstrip()
    digits = 0
    while digits < len(rest) and rest[digits].isdecimal():
        digits += 1
    code, rest = rest[:digits], rest[digits:]
    if not 1 <= digits <= 5 or not rest[:1].isspace():
        return None
    data = rest.lstrip()
    if not data or "\n" in data or int(code) > 0xFFFF:
        return None
    return code, data


def _dns_address(item: str) -> tuple[str, int] | None:
    """An answer that is an address: its text and RR type, A (1) for IPv4
    and AAAA (28) for IPv6, an IPv4-mapped address as its IPv4 address. Any
    address is one, the unspecified ones too. None for anything else."""
    try:
        address = ipaddress.ip_address(item)
    except ValueError:
        return None
    address = getattr(address, "ipv4_mapped", None) or address
    return str(address), 1 if address.version == 4 else 28


def _dns_answers(table: dict, value) -> list[dict] | None:
    """A DNS query's answers, each ended by ";", as ECS dns.answers: an
    address is an A record's data, an AAAA record's when it is IPv6 (an
    IPv4-mapped address as its IPv4 address); "type: N data", N up to
    65535, is a record of the type the cited table names N (N as written
    when the table lacks it); anything else is data alone. An answer longer
    than _DNS_ANSWER_MAX is data alone, and answers longer than
    _DNS_RESULTS_MAX in all are one answer, their text as written. No answer
    gives None."""
    text = str(value)
    if len(text) > _DNS_RESULTS_MAX:
        return [{"data": text}]
    answers = []
    for item in (part.strip() for part in text.split(";")):
        if not item:
            continue
        if len(item) > _DNS_ANSWER_MAX:
            answers.append({"data": item})
        elif typed := _dns_typed(item):
            code, data = typed
            answers.append({"data": data, "type": table.get(int(code), code)})
        elif found := _dns_address(item):
            address, code = found
            answers.append({"data": address, "type": table.get(code, str(code))})
        else:
            answers.append({"data": item})
    return answers or None


# The transforms whose parameter names a cited constant table, as
# name:table (mappings/evtx_const_<table>.tsv)
_TABLE_TRANSFORMS = {
    "code": _code_text,
    "named": _code_named,
    "flags": _flag_names,
    "tokens": _token_texts,
    "dns_answers": _dns_answers,
}


def _transform(name: str):
    """The function a row's transform cell names, or None for const; raises
    KeyError on a name that isn't one, a parameter that is empty or has
    spaces around it, or a constant table that isn't there (ValueError on
    one it can't trust). Steps joined by "|" apply in order, each to what the
    one before it made, None ending them; only the first may read the record,
    and none may be const."""
    if name in _TRANSFORMS:
        return _TRANSFORMS[name]
    if "|" in name:
        first, *rest = [_transform(step) for step in name.split("|")]
        if first is None or any(s is None or s in _TAKES_RECORD for s in rest):
            raise KeyError(name)

        def then(value):
            for step in rest:
                value = None if value is None else step(value)
            return value

        if first in _TAKES_RECORD:
            composed = lambda v, record: then(first(v, record))  # noqa: E731
            _TAKES_RECORD.add(composed)
            return composed
        return lambda v: then(first(v))
    kind, sep, param = name.partition(":")
    if not sep or not param or param != param.strip():
        raise KeyError(name)
    if kind in _TABLE_TRANSFORMS:
        path = _MAPPINGS / f"evtx_const_{param}.tsv"
        if not (param.isascii() and param.replace("_", "").isalnum()) or not path.is_file():
            raise KeyError(name)
        table, apply = load_constant_table(path, _code), _TABLE_TRANSFORMS[kind]
        return lambda v: apply(table, v)
    if kind in _RECORD_PARAMETERISED:
        read = _RECORD_PARAMETERISED[kind]
        function = lambda v, record: read(param, v, record)  # noqa: E731
        _TAKES_RECORD.add(function)
        return function
    if kind not in _PARAMETERISED:
        raise KeyError(name)
    return lambda v: _PARAMETERISED[kind](param, v)


# A target's index: the item's number in the list its transform gives, each
# item written to the field so numbered
_INDEX = "{n}"


def _index_ok(cells: list[str]) -> bool:
    """Whether a row's cells hold the index only where it may be: once, in
    the target's last dotted name and beside other text there."""
    target = cells[3]
    if any(_INDEX in c for i, c in enumerate(cells) if i != 3):
        return False
    last = target.rpartition(".")[2]
    return target.count(_INDEX) == 0 or (
        _INDEX in last and last != _INDEX and target.count(_INDEX) == 1
    )


def load_fields_table(path) -> dict[tuple, list[tuple]]:
    """The evtx fields table: for each (channel, provider, event id), its rows
    (target, sources, values to skip, transform function) in file order. A
    row's event id may be a comma list, one row for each id, or `*`: every id
    of its channel and provider, or with a `*` channel and provider every
    record. A const row's sources are its value, always an array (its function
    is None). Raises
    ValueError on a table it can't trust, never returning an empty one: an
    empty table would silently give every event the generic fields again."""
    lines = [line for line in Path(path).read_text(encoding="utf-8").splitlines() if line]
    if not lines or lines[0].split("\t") != _FIELDS_HEADER:
        raise ValueError(f"{path}: the header isn't {_FIELDS_HEADER}")
    table: dict[tuple, list[tuple]] = {}
    for n, line in enumerate(lines[1:], 2):
        cells = line.split("\t")
        if len(cells) != len(_FIELDS_HEADER):
            raise ValueError(f"{path}:{n}: {len(cells)} cells, not {len(_FIELDS_HEADER)}")
        channel, provider, eids, target, sources, skip, transform, cite = cells
        ids = eids.split(",")
        if ("*" in (channel, provider) and (channel, provider, eids) != ("*", "*", "*")) or (
            "*" in ids and ids != ["*"]
        ):
            raise ValueError(f"{path}:{n}: a `*` row names * alone, or * * * : {cells}")
        try:
            function = _transform(transform)
        except KeyError:
            raise ValueError(
                f"{path}:{n}: transform {transform!r} isn't a name, or name:parameter"
                f" with no spaces around the parameter: {cells}"
            ) from None
        if not cite.strip() or not all(i.isdigit() or i == "*" for i in ids):
            raise ValueError(f"{path}:{n}: cite or event id not valid: {cells}")
        if not _index_ok(cells):
            raise ValueError(f"{path}:{n}: {_INDEX} is an index in a target's last name only")
        for eid in ids:
            rows = table.setdefault((channel, provider, eid if eid == "*" else int(eid)), [])
            if any(row[0] == target for row in rows):
                raise ValueError(f"{path}:{n}: {target} repeated for its key")
            rows.append((target, sources.split(","), set(skip.split(",")) | {""}, function))
    if not table:
        raise ValueError(f"{path}: no rows")
    return table


_CONSTANT_HEADER = ["code", "text", "cite"]


def _code(code: str) -> int:
    """A constant table's numeric code: decimal, or hex with 0x."""
    return int(code, 0)


def load_constant_table(path, parse) -> dict:
    """A cited constant table (code, text, cite): each code, as `parse` makes
    it, to its text, in file order. Lines starting with # before the header
    are comments (a table read from a file names that file there). Raises
    ValueError on a table it can't trust, never returning an empty one."""
    lines = [line for line in Path(path).read_text(encoding="utf-8").splitlines() if line]
    comments = 0
    while lines and lines[0].startswith("#"):
        lines.pop(0)
        comments += 1
    if not lines or lines[0].split("\t") != _CONSTANT_HEADER:
        raise ValueError(f"{path}: the header isn't {_CONSTANT_HEADER}")
    table: dict = {}
    for n, line in enumerate(lines[1:], 2 + comments):
        cells = line.split("\t")
        if len(cells) != len(_CONSTANT_HEADER) or not all(c.strip() for c in cells):
            raise ValueError(f"{path}:{n}: not a code, a text and a cite: {cells}")
        code, text, _cite = cells
        try:
            key = parse(code)
        except ValueError:
            raise ValueError(f"{path}:{n}: code {code!r} isn't valid") from None
        if key in table:
            raise ValueError(f"{path}:{n}: code {code!r} repeated")
        table[key] = text
    if not table:
        raise ValueError(f"{path}: no rows")
    return table


_MAPPINGS = Path(__file__).resolve().parent / "mappings"
_FIELDS = load_fields_table(_MAPPINGS / "evtx_fields.tsv")
# The standard keyword bits, levels and opcodes every provider shares, the
# Security-Auditing task numbers (the task messages the provider's manifest
# gives, which are the audit subcategories the Microsoft event pages name: Audit
# Policy Change keeps its leading "Audit ") and each channel's module. A keyword
# row's cite lists its bit's value and enum name; its text is the name Windows
# renders for the bit (a record's rendered keywords, or a provider's keyword
# display name), measured, not that page's name. Bit 49 (WdiContext) has no
# row: Windows' metadata gives it no display name, so Windows renders none.
# Correlation Hint (bit 54) keeps the page's name, reasoned: no record or
# provider metadata carrying it was found to measure (a named limit)
_KEYWORD_NAMES = load_constant_table(_MAPPINGS / "evtx_const_keywords.tsv", _code)
_LEVEL_NAMES = load_constant_table(_MAPPINGS / "evtx_const_levels.tsv", _code)
_OPCODE_NAMES = load_constant_table(_MAPPINGS / "evtx_const_opcodes.tsv", _code)
# A provider whose manifest names its own opcodes: Windows renders an opcode as its
# message there, the generic names for the codes it doesn't name
_OPCODE_TABLES: dict[str, dict] = {
    "Microsoft-Windows-PowerShell": {
        **_OPCODE_NAMES,
        **load_constant_table(_MAPPINGS / "evtx_const_powershell_opcodes.tsv", _code),
    },
}
_TASK_NAMES = load_constant_table(_MAPPINGS / "evtx_const_security_tasks.tsv", _code)
# Each provider's task names by task number, from its cited table (a provider's
# manifest names its tasks, and Windows renders a task as its message there): the
# event's task, and its action unless _ACTION_TABLES has the provider. A provider
# it lacks has neither
_TASK_TABLES: dict[str, dict] = {
    _AUDITING: _TASK_NAMES,
    "Microsoft-Windows-Sysmon": load_constant_table(
        _MAPPINGS / "evtx_const_sysmon_tasks.tsv", _code
    ),
    "Microsoft-Windows-PowerShell": load_constant_table(
        _MAPPINGS / "evtx_const_powershell_tasks.tsv", _code
    ),
    "PowerShell": load_constant_table(
        _MAPPINGS / "evtx_const_classic_powershell_tasks.tsv", _code
    ),
}
# The action a provider's event has, by event id, from its cited table: a Sysmon
# event's title on Microsoft's Sysmon page. An id it lacks has no action
_ACTION_TABLES: dict[str, dict] = {
    "Microsoft-Windows-Sysmon": load_constant_table(
        _MAPPINGS / "evtx_const_sysmon_actions.tsv", _code
    ),
}
# The outcome a provider's event id always has, by event id, from its cited
# table. The record's audit keywords, where set, come first
_OUTCOME_TABLES: dict[str, dict] = {
    "Microsoft-Windows-Sysmon": load_constant_table(
        _MAPPINGS / "evtx_const_sysmon_outcomes.tsv", _code
    ),
}
_MODULES = load_constant_table(_MAPPINGS / "evtx_const_modules.tsv", str)
# The SDDL tokens of an ACE string, and the SID aliases, by Microsoft's names
_ACE_TYPES = load_constant_table(_MAPPINGS / "evtx_const_ace_types.tsv", str)
_ACE_FLAGS = load_constant_table(_MAPPINGS / "evtx_const_ace_flags.tsv", str)
_ACE_RIGHTS = load_constant_table(_MAPPINGS / "evtx_const_ace_rights.tsv", str)
_SID_ALIASES = load_constant_table(_MAPPINGS / "evtx_const_sid_aliases.tsv", str)
# Every %%N message text of msobjs.dll, the Security-Auditing provider's
# parameter file, and the fields that list flags: their texts are always a list
_MSOBJS = load_constant_table(_MAPPINGS / "evtx_const_msobjs.tsv", _code)
_TOKEN_LISTS = {"UserAccountControl"}
_KEYWORD_BITS = {text: bit for bit, text in _KEYWORD_NAMES.items()}
_FAILURE_BIT, _SUCCESS_BIT = _KEYWORD_BITS["Audit Failure"], _KEYWORD_BITS["Audit Success"]
# every field the table names, in the order it first names them
FIELDS_TARGETS = list(dict.fromkeys(row[0] for rows in _FIELDS.values() for row in rows))
# the targets that are the event-data field their row reads: written in place
_EVENT_DATA = "winlog.event_data."
_IN_PLACE = {
    target
    for rows in _FIELDS.values()
    for target, sources, *_ in rows
    if target.startswith(_EVENT_DATA) and target.removeprefix(_EVENT_DATA) in sources
}


def _row_key(row) -> tuple:
    target, sources, skip, function = row
    return target, tuple(sources), frozenset(skip), function


def _decode_tokens(doc: dict, stored_data: dict, moved: dict) -> None:
    """Every other field of a Security-Auditing record's event data holding
    %%N tokens holds their texts too, as the rows' fields do: into moved,
    with the value as stored in <Field>Raw. A flag field's texts are a list."""
    for key, value in stored_data.items():
        texts = None if key in moved else _token_texts(_MSOBJS, value)
        if texts is not None:
            doc.setdefault(f"{_EVENT_DATA}{key}Raw", value)
            moved[key] = texts
    for key in _TOKEN_LISTS & moved.keys():
        if isinstance(moved[key], str) and f"{_EVENT_DATA}{key}Raw" in doc:
            moved[key] = [moved[key]]


# the rows every record without rows of its own takes; a keyed row the same as
# one (a keyed id's copy of a generic row) is handled as that row is
_GENERIC_ROWS = {_row_key(row) for row in _FIELDS.get(("*", "*", "*"), [])}
# the channels whose rows the Sysmon and PowerShell parity writes: each of
# their rows skips a nested value and copies a scalar as text, as a generic
# row does
_GUARDED_CHANNELS = frozenset({
    "Microsoft-Windows-Sysmon/Operational", "Microsoft-Windows-PowerShell/Operational",
    "Windows PowerShell",
})  # fmt: skip
# the channels whose every row skips a nested value, so the record is kept
# with the value raw in its event data
_NESTED_SKIPPED = _GUARDED_CHANNELS | {"Security"}


def _rows_for(channel, provider, eid) -> tuple[list, list]:
    """The rows a record's channel, provider and event id take, and the
    fields it takes only from them. A key the table has rows for takes every
    field the table names only from its rows. A record with none takes each
    field from the most specific `*` row naming it: its channel and
    provider's, else every record's."""
    rows = _FIELDS.get((channel, provider, eid))
    if rows:
        return rows, FIELDS_TARGETS
    rows = _FIELDS.get((channel, provider, "*"), [])
    own = {row[0] for row in rows}
    rows = rows + [row for row in _FIELDS.get(("*", "*", "*"), []) if row[0] not in own]
    return rows, [row[0] for row in rows]


def _coerce_list_item(item):
    """Coerce a list element: recurse dicts, stringify scalars."""
    if isinstance(item, dict):
        return _coerce_scalars(item)
    if isinstance(item, list):
        return [_coerce_list_item(i) for i in item]
    if item is not None:
        return str(item)
    return item


def _coerce_scalars(d: dict) -> dict:
    """Coerce scalar values to strings, recurse into nested dicts."""
    result = {}
    for k, v in d.items():
        if isinstance(v, dict):
            result[k] = _coerce_scalars(v)
        elif isinstance(v, list):
            result[k] = [_coerce_list_item(i) for i in v]
        elif v is not None:
            result[k] = str(v)
        else:
            result[k] = v
    return result


def _clean_ip(value: str | None) -> str | None:
    """The value for an ip field, stripped: None for no value or a
    placeholder ("-", "", "LOCAL", "::"), the IPv4 address for an
    IPv4-mapped IPv6 address (::ffff:a.b.c.d), any other value as given.

    A value that is no address is returned too. Every ip field of the evtx
    template has ignore_malformed, so the record is indexed and only that
    value is left out of the field's index.
    """
    if not value or str(value).strip() in _INVALID_IPS:
        return None
    value = str(value).strip()
    try:
        mapped = getattr(ipaddress.ip_address(value), "ipv4_mapped", None)
    except ValueError:
        return value
    return str(mapped) if mapped else value


# A row's source naming the record header's SID (System/Security@UserID), not an
# event-data item
_HEADER_USER = "System/Security@UserID"


def _header_sid(system: dict) -> str | None:
    """System/Security@UserID: the SID in the record header, often the
    account the provider ran as. None when absent or empty, whatever shape
    `Security` has (null on most Security records)."""
    sec = system.get("Security")
    attrs = sec.get("#attributes") if isinstance(sec, dict) else None
    uid = attrs.get("UserID") if isinstance(attrs, dict) else None
    return uid if isinstance(uid, str) and uid else None


def _attrs(node) -> dict:
    attrs = node.get("#attributes") if isinstance(node, dict) else None
    return attrs if isinstance(attrs, dict) else {}


def _header(system: dict, provider_name: str, eid=None) -> dict:
    """The record-header fields OSS Winlogbeat keeps (sys/winevent/event.go):
    an absent or zero number is left out, and so is a code with no name."""
    keywords = _num(system.get("Keywords")) or 0
    opcode, level = system.get("Opcode"), system.get("Level")
    opcodes = _OPCODE_TABLES.get(provider_name, _OPCODE_NAMES)
    task = _TASK_TABLES.get(provider_name, {}).get(_num(system.get("Task")))
    actions = _ACTION_TABLES.get(provider_name)
    action = task if actions is None else actions.get(eid)
    correlation, execution = _attrs(system.get("Correlation")), _attrs(system.get("Execution"))
    if keywords & _FAILURE_BIT:
        outcome = "failure"
    elif keywords & _SUCCESS_BIT:
        outcome = "success"
    else:
        outcome = _OUTCOME_TABLES.get(provider_name, {}).get(eid)
    record_id = system.get("EventRecordID")
    return {
        "event.provider": provider_name or None,
        "event.kind": "event",
        "event.outcome": outcome,
        "event.action": action,
        "winlog.task": task,
        "winlog.provider_guid": _guid(_attrs(system.get("Provider")).get("Guid") or ""),
        "winlog.record_id": str(record_id) if record_id else None,
        "winlog.computer_name": system.get("Computer"),
        "winlog.version": _long(system.get("Version")) or None,
        "winlog.opcode": None if opcode is None else opcodes.get(_num(opcode)),
        "winlog.keywords": [n for bit, n in _KEYWORD_NAMES.items() if keywords & bit] or None,
        "log.level": None if level is None else _LEVEL_NAMES.get(_num(level)),
        "winlog.activity_id": _guid(correlation.get("ActivityID") or ""),
        "winlog.related_activity_id": _guid(correlation.get("RelatedActivityID") or ""),
        "winlog.process.pid": _long(execution.get("ProcessID")) or None,
        "winlog.process.thread.id": _long(execution.get("ThreadID")) or None,
    }


def _params(data) -> dict:
    """Unnamed <Data> values as param1..N by their 1-based position, empty
    ones skipped (OSS Winlogbeat sys/winevent/maputil.go)."""
    if isinstance(data, dict):
        data = data.get("#text")
    values = [data] if isinstance(data, str) else data if isinstance(data, list) else []
    return {
        f"param{n}": str(v).replace("\r\n", "\n")
        for n, v in enumerate(values, 1)
        if v not in (None, "") and not isinstance(v, (dict, list))
    }


def _ip_version(value) -> str | None:
    try:
        return f"ipv{ipaddress.ip_address(str(value)).version}"
    except ValueError:
        return None


# The protocols the Community ID spec (v1, github.com/corelight/community-id-spec,
# the spec ECS's network.community_id names) hashes with their ports: each ECS
# network.transport name and its IANA protocol number
_PORT_PROTOCOLS = {"tcp": 6, "udp": 17, "sctp": 132}


def _community_id(doc: dict) -> str | None:
    """A connection's Community ID: the spec's v1 SHA-1 of its 5-tuple with the
    default seed, its lower (address, port) end first, so both ends give one ID.
    None without a whole 5-tuple of a protocol the spec hashes with ports."""
    proto = _PORT_PROTOCOLS.get(doc.get("network.transport"))
    ends = []
    for side in ("source", "destination"):
        try:
            address = ipaddress.ip_address(str(doc.get(f"{side}.ip"))).packed
            port = int(doc[f"{side}.port"])
        except (KeyError, TypeError, ValueError):
            return None
        ends.append((address, port))
    if proto is None or not all(0 <= port <= 0xFFFF for _, port in ends):
        return None
    (src, sport), (dst, dport) = sorted(ends)
    flow = struct.pack("!H", 0) + src + dst + struct.pack("!BxHH", proto, sport, dport)
    digest = hashlib.sha1(flow, usedforsecurity=False).digest()
    return "1:" + base64.b64encode(digest).decode()


def _derive(doc: dict, names=()) -> None:
    """The fields ECS derives from others: a process's file name and
    arguments, a file's name, directory and extension, a registry path's hive
    and key, a connection's network layer and Community ID, a DNS answer's IPs, and the
    related.* sets. names: the record's other user names for related.user
    (_RELATED_NAMES)."""
    for exe, name in (
        ("process.executable", "process.name"),
        ("process.parent.executable", "process.parent.name"),
    ):
        if doc.get(exe):
            doc[name] = ntpath.basename(str(doc[exe]))
    for prefix in ("process", "process.parent"):
        line = doc.get(f"{prefix}.command_line")
        if isinstance(line, str) and line.strip():
            args = _argv(line)
            doc[f"{prefix}.args"], doc[f"{prefix}.args_count"] = args, len(args)
    # registry.key is the path after its hive, its last part kept, value or not
    # (a reference parser: Sysmon 12 and 13, DeleteKey, DeleteValue and a value set)
    path = doc.get("registry.path")
    if isinstance(path, str) and not path.startswith(_APP_HIVE):
        hive, _, key = path.partition("\\")
        doc.update({k: v for k, v in (("registry.hive", hive), ("registry.key", key)) if v})
    if doc.get("network.transport"):
        for address in (doc.get("source.ip"), doc.get("destination.ip")):
            if address and (version := _ip_version(address)):
                doc["network.type"] = version
                break
    if community_id := _community_id(doc):
        doc["network.community_id"] = community_id
    if doc.get("dns.question.name"):
        doc["network.protocol"] = "dns"
    # An address resolves the query only as an A or AAAA record's data (the
    # IANA RR types): one in another type's data, a TXT record's, is text.
    answers = doc.get("dns.answers")
    resolved = [
        a["data"]
        for a in (answers if isinstance(answers, list) else [])
        if isinstance(a, dict) and a.get("type") in ("A", "AAAA") and _ip_version(a.get("data"))
    ]
    if resolved:
        doc["dns.resolved_ip"] = list(dict.fromkeys(resolved))
    # A PTR record's data is a host name (RFC 1035 3.3.12): a related host. No
    # other type's data is one here, a CNAME's included
    pointed = [
        a["data"]
        for a in (answers if isinstance(answers, list) else [])
        if isinstance(a, dict) and a.get("type") == "PTR"
    ]
    if doc.get("file.path"):
        directory, name = ntpath.split(str(doc["file.path"]))
        parts = {"file.name": name, "file.directory": directory}
        parts["file.extension"] = ntpath.splitext(name)[1][1:]
        doc.update({k: v for k, v in parts.items() if v})
    hashes = [
        v for k, v in doc.items() if k.split(".")[-2:-1] == ["hash"] or k.endswith(".imphash")
    ]
    related = {
        "related.user": [
            doc.get(k)
            for k in (
                "user.name",
                "user.target.name",
                "user.effective.name",
                "user.changes.name",
                "source.user.name",
                "destination.user.name",
            )
        ]
        + list(names),
        "related.ip": [doc.get("source.ip"), doc.get("destination.ip"), *resolved],
        "related.hash": hashes,
        "related.hosts": [
            *(doc.get(k) for k in ("source.domain", "destination.domain", "dns.question.name")),
            *pointed,
        ],
    }
    # A related.* list holds values to pivot on, so it drops "" and "-": "-" is the
    # placeholder Windows writes in a field that has no value, not a user or host
    for field, values in related.items():
        values = list(
            dict.fromkeys(v for v in values if isinstance(v, str) and v not in ("", "-"))
        )
        if values:
            doc[field] = values


def normalize_event(data: dict) -> dict:
    """Flatten pyevtx-rs quirks before indexing.

    Handles:
    - EventID as int, string, or dict with #text
    - Timestamps nested in #attributes
    - EventData null (returns None, not {})
    - Provider always a dict with #attributes
    """
    system = data.get("Event", {}).get("System", {})

    # Normalize EventID — can be int, string, or dict with #text
    eid = system.get("EventID")
    if isinstance(eid, dict):
        eid = eid.get("#text", eid)
    try:
        eid = int(eid)
    except (TypeError, ValueError):
        eid = None

    # Extract timestamp
    tc = system.get("TimeCreated", {})
    if isinstance(tc, dict):
        tc = tc.get("#attributes", {}).get("SystemTime") or None
    else:
        tc = str(tc) if tc else None

    # Extract provider name (always a dict from pyevtx-rs)
    provider = system.get("Provider", {})
    provider_name = ""
    if isinstance(provider, dict):
        provider_name = provider.get("#attributes", {}).get("Name", "")

    # EventData can be null — use `or {}` to safely handle None.
    # Some events use UserData instead of EventData (WMI, TerminalServices,
    # Application-Experience, etc). Fall back to UserData if EventData is absent.
    event = data.get("Event", {})
    event_data = event.get("EventData") or {}
    user_data = event.get("UserData") or {}

    # Flatten UserData: it wraps content in a provider-specific key
    # e.g. {"Operation_ClientFailure": {"#attributes": {...}, "User": "...", ...}}
    # Extract the inner dict, stripping the wrapper key and xmlns attributes.
    flat_user_data = {}
    ud_name = None
    if user_data and not event_data:
        if isinstance(user_data, dict):
            key, val = next(iter(user_data.items()))  # truthy, so it has a first item
        else:
            key, val = None, user_data
        if isinstance(val, dict):
            flat_user_data = {k: v for k, v in val.items() if k != "#attributes"}
            ud_name = key
        else:  # If it's not a dict, store as-is
            flat_user_data = user_data

    # Use EventData if available, otherwise flattened UserData
    payload = event_data if event_data else flat_user_data
    if not isinstance(payload, dict):  # a value of another type has no named fields
        payload = {}
    # Store both for searchability
    stored_data = event_data if event_data else (flat_user_data if flat_user_data else {})

    # The record header's fields; the table's rows write the payload's below
    doc = {
        "event.code": eid,
        "winlog.event_id": eid,
        "winlog.channel": system.get("Channel"),
        "host.name": system.get("Computer"),
        "@timestamp": (system.get("Channel") == _SYSMON and _utc_time(payload)) or tc,
        "winlog.provider_name": provider_name,
        "winlog.user.identifier": _header_sid(system),
        **_header(system, provider_name, eid),
        # the channel's module, from its cited table; a channel it doesn't name has none
        "event.module": _MODULES.get(system.get("Channel")),
    }
    if ud_name:
        pairs = {
            k: str(v).replace("\r\n", "\n")
            for k, v in flat_user_data.items()
            if v not in (None, "") and not isinstance(v, (dict, list))
        }
        if pairs:
            doc["winlog.user_data"] = {**pairs, "xml_name": ud_name}

    # The record's rows (`_rows_for`). A row writes the first source present,
    # not None, not a value to skip and that its transform makes a value of. A
    # const row's sources are its value: a list, as ECS defines every field a
    # const row writes (the table test).
    rows, claimed = _rows_for(system.get("Channel"), provider_name, eid)
    for target in claimed:
        doc.pop(target, None)
    # Unnamed <Data> values are paramN, to the rows as in the stored event
    # data; a named field of the same name keeps its value.
    params = {}
    if isinstance(event_data, dict) and event_data.get("Data") is not None:
        params = _params(event_data["Data"])
    payload = {**params, **payload}
    # the header's SID, to the rows by a name no event-data item can have (set
    # last, so an item of that name doesn't replace it)
    payload[_HEADER_USER] = _header_sid(system)
    for row in rows:
        target, sources, skip, function = row
        if function is None:
            doc[target] = list(sources)
            continue
        # a generic row, and every row of a channel 211 maps, copies a scalar,
        # as text; a nested value stays raw only
        generic = function is not None and (
            _row_key(row) in _GENERIC_ROWS or system.get("Channel") in _GUARDED_CHANNELS
        )
        nested_skipped = generic or system.get("Channel") in _NESTED_SKIPPED
        for source in sources:
            value = payload.get(source)
            if nested_skipped and isinstance(value, (dict, list)):
                continue
            if generic and value is not None:
                value = str(value)
            if value is None or str(value) in skip:
                continue
            value = function(value, payload) if function in _TAKES_RECORD else function(value)
            if value is None and function in _ONE_SOURCE:
                break
            if value is not None and _INDEX in target:  # item i to the field numbered i
                items = value if isinstance(value, list) else [value]
                doc.update({target.replace(_INDEX, str(i)): v for i, v in enumerate(items)})
                break
            if value is not None:
                doc[target] = value
                break
    names = _RELATED_NAMES.get((system.get("Channel"), provider_name, eid), ())
    _derive(doc, [payload.get(name) for name in names])

    # Unnamed <Data> values join the stored event data as paramN; a named
    # field of the same name keeps its value.
    if params:
        stored_data = {**stored_data, **{k: v for k, v in params.items() if k not in stored_data}}
    # A row whose target is the event-data field it reads writes in place:
    # its value replaces the stored one (the record's own dict is not changed)
    if isinstance(stored_data, dict):
        moved = {t.removeprefix(_EVENT_DATA): doc.pop(t) for t in _IN_PLACE & doc.keys()}
        if provider_name == _AUDITING:
            _decode_tokens(doc, stored_data, moved)
        stored_data = {**stored_data, **moved}

    # Coerce EventData/UserData scalar values to strings for consistent dynamic
    # mapping. Prevents type conflicts across Event IDs (e.g., LogonType: "3" vs 3).
    # Top-level ECS fields above keep their proper types (int, ip, keyword).
    # Nested dicts/lists are left as-is (UserData wrappers, Data elements).
    if isinstance(stored_data, dict) and stored_data:
        doc["winlog.event_data"] = _coerce_scalars(stored_data)
    else:
        doc["winlog.event_data"] = stored_data

    # Strip None values — most events only populate 5-6 of the ~15 mapped fields.
    # Saves ~60% of field storage at scale. Keeps empty dict {} and empty string "".
    return {k: v for k, v in doc.items() if v is not None}
