"""Path resolution helpers — handles sudo and case-insensitive lookups."""

from __future__ import annotations

import logging
import os
import re
import stat
from datetime import datetime, timedelta, timezone
from pathlib import Path


def vhir_home() -> Path:
    """Get the real user's home directory, even under sudo.

    When running as root via sudo, Path.home() returns /root/.
    The actual user's home is resolved via SUDO_USER.
    """
    if os.geteuid() == 0:
        sudo_user = os.environ.get("SUDO_USER")
        if sudo_user:
            try:
                import pwd

                return Path(pwd.getpwnam(sudo_user).pw_dir)
            except KeyError:
                pass
    return Path.home()


def vhir_dir() -> Path:
    """Return ~/.vhir/ for the real user."""
    return vhir_home() / ".vhir"


def members(folder) -> tuple[list[Path], list[Path]]:
    """(kept, skipped links): a folder's entries a folder ingest reads, never
    a link (the gate's walk skips links), and the links, to be named. Every
    walk lists every folder at every level through this, so host detection,
    previews and the worker see the same files and skip the same links."""
    kept: list[Path] = []
    links: list[Path] = []
    for p in Path(folder).iterdir():
        (links if p.is_symlink() else kept).append(p)
    return kept, links


def resolve_case_insensitive(base: Path, rel_path: str) -> Path | None:
    """Resolve a relative path case-insensitively under base.

    Windows paths have inconsistent case in triage images (KAPE, Velociraptor).
    Linux is case-sensitive. This walks each path component and matches
    case-insensitively.

    Returns the resolved Path if found, None if any component is missing.
    """
    current = base
    for part in Path(rel_path).parts:
        # Try exact match first (fast path)
        candidate = current / part
        try:
            exists = candidate.exists()
        except OSError:  # a folder we can't search (e.g. lost+found) can't hold it
            return None
        if exists:
            current = candidate
            continue
        # Case-insensitive scan
        lower = part.lower()
        found = False
        try:
            for child in current.iterdir():
                if child.name.lower() == lower:
                    current = child
                    found = True
                    break
        except OSError:
            return None
        if not found:
            return None
    return current


# Windows time zone ids → IANA: Unicode CLDR windowsZones, territory "001" for
# every id (CLDR 48, as ICU compiles it in Ubuntu tzdata 2026c's
# /usr/share/zoneinfo-icu/44/le/windowsZones.res). Kept: Asia/Kolkata,
# Asia/Kathmandu and UTC (CLDR spells them Asia/Calcutta, Asia/Katmandu and
# Etc/UTC; the same offsets), and "Japan Standard Time" (not in CLDR).
_WIN_TZ_MAP = {
    "AUS Central Standard Time": "Australia/Darwin",
    "AUS Eastern Standard Time": "Australia/Sydney",
    "Afghanistan Standard Time": "Asia/Kabul",
    "Alaskan Standard Time": "America/Anchorage",
    "Aleutian Standard Time": "America/Adak",
    "Altai Standard Time": "Asia/Barnaul",
    "Arab Standard Time": "Asia/Riyadh",
    "Arabian Standard Time": "Asia/Dubai",
    "Arabic Standard Time": "Asia/Baghdad",
    "Argentina Standard Time": "America/Buenos_Aires",
    "Astrakhan Standard Time": "Europe/Astrakhan",
    "Atlantic Standard Time": "America/Halifax",
    "Aus Central W. Standard Time": "Australia/Eucla",
    "Azerbaijan Standard Time": "Asia/Baku",
    "Azores Standard Time": "Atlantic/Azores",
    "Bahia Standard Time": "America/Bahia",
    "Bangladesh Standard Time": "Asia/Dhaka",
    "Belarus Standard Time": "Europe/Minsk",
    "Bougainville Standard Time": "Pacific/Bougainville",
    "Canada Central Standard Time": "America/Regina",
    "Cape Verde Standard Time": "Atlantic/Cape_Verde",
    "Caucasus Standard Time": "Asia/Yerevan",
    "Cen. Australia Standard Time": "Australia/Adelaide",
    "Central America Standard Time": "America/Guatemala",
    "Central Asia Standard Time": "Asia/Bishkek",
    "Central Brazilian Standard Time": "America/Cuiaba",
    "Central Europe Standard Time": "Europe/Budapest",
    "Central European Standard Time": "Europe/Warsaw",
    "Central Pacific Standard Time": "Pacific/Guadalcanal",
    "Central Standard Time": "America/Chicago",
    "Central Standard Time (Mexico)": "America/Mexico_City",
    "Chatham Islands Standard Time": "Pacific/Chatham",
    "China Standard Time": "Asia/Shanghai",
    "Cuba Standard Time": "America/Havana",
    "Dateline Standard Time": "Etc/GMT+12",
    "E. Africa Standard Time": "Africa/Nairobi",
    "E. Australia Standard Time": "Australia/Brisbane",
    "E. Europe Standard Time": "Europe/Chisinau",
    "E. South America Standard Time": "America/Sao_Paulo",
    "Easter Island Standard Time": "Pacific/Easter",
    "Eastern Standard Time": "America/New_York",
    "Eastern Standard Time (Mexico)": "America/Cancun",
    "Egypt Standard Time": "Africa/Cairo",
    "Ekaterinburg Standard Time": "Asia/Yekaterinburg",
    "FLE Standard Time": "Europe/Kiev",
    "Fiji Standard Time": "Pacific/Fiji",
    "GMT Standard Time": "Europe/London",
    "GTB Standard Time": "Europe/Bucharest",
    "Georgian Standard Time": "Asia/Tbilisi",
    "Greenland Standard Time": "America/Godthab",
    "Greenwich Standard Time": "Atlantic/Reykjavik",
    "Haiti Standard Time": "America/Port-au-Prince",
    "Hawaiian Standard Time": "Pacific/Honolulu",
    "India Standard Time": "Asia/Kolkata",
    "Iran Standard Time": "Asia/Tehran",
    "Israel Standard Time": "Asia/Jerusalem",
    "Japan Standard Time": "Asia/Tokyo",
    "Jordan Standard Time": "Asia/Amman",
    "Kaliningrad Standard Time": "Europe/Kaliningrad",
    "Korea Standard Time": "Asia/Seoul",
    "Libya Standard Time": "Africa/Tripoli",
    "Line Islands Standard Time": "Pacific/Kiritimati",
    "Lord Howe Standard Time": "Australia/Lord_Howe",
    "Magadan Standard Time": "Asia/Magadan",
    "Magallanes Standard Time": "America/Punta_Arenas",
    "Marquesas Standard Time": "Pacific/Marquesas",
    "Mauritius Standard Time": "Indian/Mauritius",
    "Middle East Standard Time": "Asia/Beirut",
    "Montevideo Standard Time": "America/Montevideo",
    "Morocco Standard Time": "Africa/Casablanca",
    "Mountain Standard Time": "America/Denver",
    "Mountain Standard Time (Mexico)": "America/Mazatlan",
    "Myanmar Standard Time": "Asia/Rangoon",
    "N. Central Asia Standard Time": "Asia/Novosibirsk",
    "Namibia Standard Time": "Africa/Windhoek",
    "Nepal Standard Time": "Asia/Kathmandu",
    "New Zealand Standard Time": "Pacific/Auckland",
    "Newfoundland Standard Time": "America/St_Johns",
    "Norfolk Standard Time": "Pacific/Norfolk",
    "North Asia East Standard Time": "Asia/Irkutsk",
    "North Asia Standard Time": "Asia/Krasnoyarsk",
    "North Korea Standard Time": "Asia/Pyongyang",
    "Omsk Standard Time": "Asia/Omsk",
    "Pacific SA Standard Time": "America/Santiago",
    "Pacific Standard Time": "America/Los_Angeles",
    "Pacific Standard Time (Mexico)": "America/Tijuana",
    "Pakistan Standard Time": "Asia/Karachi",
    "Paraguay Standard Time": "America/Asuncion",
    "Qyzylorda Standard Time": "Asia/Qyzylorda",
    "Romance Standard Time": "Europe/Paris",
    "Russia Time Zone 10": "Asia/Srednekolymsk",
    "Russia Time Zone 11": "Asia/Kamchatka",
    "Russia Time Zone 3": "Europe/Samara",
    "Russian Standard Time": "Europe/Moscow",
    "SA Eastern Standard Time": "America/Cayenne",
    "SA Pacific Standard Time": "America/Bogota",
    "SA Western Standard Time": "America/La_Paz",
    "SE Asia Standard Time": "Asia/Bangkok",
    "Saint Pierre Standard Time": "America/Miquelon",
    "Sakhalin Standard Time": "Asia/Sakhalin",
    "Samoa Standard Time": "Pacific/Apia",
    "Sao Tome Standard Time": "Africa/Sao_Tome",
    "Saratov Standard Time": "Europe/Saratov",
    "Singapore Standard Time": "Asia/Singapore",
    "South Africa Standard Time": "Africa/Johannesburg",
    "South Sudan Standard Time": "Africa/Juba",
    "Sri Lanka Standard Time": "Asia/Colombo",
    "Sudan Standard Time": "Africa/Khartoum",
    "Syria Standard Time": "Asia/Damascus",
    "Taipei Standard Time": "Asia/Taipei",
    "Tasmania Standard Time": "Australia/Hobart",
    "Tocantins Standard Time": "America/Araguaina",
    "Tokyo Standard Time": "Asia/Tokyo",
    "Tomsk Standard Time": "Asia/Tomsk",
    "Tonga Standard Time": "Pacific/Tongatapu",
    "Transbaikal Standard Time": "Asia/Chita",
    "Turkey Standard Time": "Europe/Istanbul",
    "Turks And Caicos Standard Time": "America/Grand_Turk",
    "US Eastern Standard Time": "America/Indianapolis",
    "US Mountain Standard Time": "America/Phoenix",
    "UTC": "UTC",
    "UTC+12": "Etc/GMT-12",
    "UTC+13": "Etc/GMT-13",
    "UTC-02": "Etc/GMT+2",
    "UTC-08": "Etc/GMT+8",
    "UTC-09": "Etc/GMT+9",
    "UTC-11": "Etc/GMT+11",
    "Ulaanbaatar Standard Time": "Asia/Ulaanbaatar",
    "Venezuela Standard Time": "America/Caracas",
    "Vladivostok Standard Time": "Asia/Vladivostok",
    "Volgograd Standard Time": "Europe/Volgograd",
    "W. Australia Standard Time": "Australia/Perth",
    "W. Central Africa Standard Time": "Africa/Lagos",
    "W. Europe Standard Time": "Europe/Berlin",
    "W. Mongolia Standard Time": "Asia/Hovd",
    "West Asia Standard Time": "Asia/Tashkent",
    "West Bank Standard Time": "Asia/Hebron",
    "West Pacific Standard Time": "Pacific/Port_Moresby",
    "Yakutsk Standard Time": "Asia/Yakutsk",
    "Yukon Standard Time": "America/Whitehorse",
}
_WIN_TZ_LOWER = {k.lower(): v for k, v in _WIN_TZ_MAP.items()}


def resolve_timezone(tz_name: str | None) -> str | None:
    """Resolve a timezone name to IANA format.

    Handles:
    - Windows names from registry ("Eastern Standard Time" → "America/New_York"),
      in any case, with a NUL tail or outer spaces cut
    - IANA names passed through ("America/New_York" → "America/New_York")
    - None, or a name with a space that isn't a Windows id → None
    - a name that doesn't start with an ASCII letter, or has "..", → None: a path
      ("/x", ":/x", "../x", "Europe/../x") is never opened, and the POSIX form
      "<+03>-3" is not read, so it is counted
    - any name dateutil raises on → None
    """
    if not tz_name:
        return None

    from dateutil.tz import gettz

    # A registry value can carry a NUL tail and stray spaces
    name = tz_name.split("\x00", 1)[0].strip()

    try:
        # The map first: dateutil reads a Windows id such as "Russia Time Zone 3"
        # as a POSIX string, at the wrong offset
        iana = _WIN_TZ_LOWER.get(name.lower())
        if iana is not None:
            return iana if gettz(iana) is not None else None

        # dateutil opens the file a name leads to: only a zone's name reaches it
        first = name[:1]
        if not (first.isascii() and first.isalpha()) or ".." in name:
            return None

        # No IANA or POSIX name has whitespace: an unknown Windows-style name stays unknown
        if not any(c.isspace() for c in name) and gettz(name) is not None:
            return name
    except Exception:  # dateutil raises on a file it can't read as a zone: no zone
        return None

    return None


_TIMESTAMP_CANDIDATES = [
    "@timestamp",
    "timestamp",
    "ts",
    "datetime",
    "event_time",
    "time",
    "CreatedTime",
    "EventTime",
    "date",
]

# Files whose records had no time field in this ingest run (reset per run;
# each file once, by full path: every host's procs.csv is its own file);
# reported on the console and in the ingest status.
NO_TIME_FIELD: list[str] = []


# A log2timeline/psort CSV's time is three columns, date (MM/DD/YYYY), time
# (HH:MM:SS) and timezone; its record is known by those and MACB
L2T_TIME = "date+time"
_L2T_COLUMNS = ("date", "time", "timezone", "MACB")
_L2T_DATE = re.compile(r"(\d{2})/(\d{2})/(\d{4})", re.ASCII)
_L2T_CLOCK = re.compile(r"(\d{2}):(\d{2}):(\d{2})", re.ASCII)


def auto_detect_time_field(sample: dict, extra: tuple[str, ...] = ()) -> str | None:
    """Find the timestamp field from a sample record; `extra` are candidates
    one parser alone may use. A log2timeline CSV's record gives L2T_TIME,
    which event_time reads from its three time columns."""
    if "@timestamp" not in sample and all(c in sample for c in _L2T_COLUMNS):
        return L2T_TIME
    for candidate in (*_TIMESTAMP_CANDIDATES, *extra):
        if candidate in sample:
            return candidate
    return None


# What OpenSearch's default date format reads, strict_date_optional_time:
# yyyy[-MM[-dd[THH[:mm[:ss[.f]]][zone]]]], 1 to 9 fraction digits after a
# point or a comma, the zone Z or ±HH[[:]mm]. Never fromisoformat: 3.10's
# rejects a 9-digit fraction, Z, +0000 and 2023-01, which the index reads.
_INDEX_TIME = re.compile(
    r"(\d{4})(?:-(\d\d)(?:-(\d\d)(?:T(\d\d)(?::(\d\d)(?::(\d\d)(?:[.,](\d{1,9}))?)?)?"
    r"(Z|[+-]\d\d(?::?\d\d)?)?)?)?)?",
    re.ASCII,
)
# The widest offset the index reads (Java's ZoneOffset); Python's timezone takes up to 24 h
_MAX_OFFSET = timedelta(hours=18)
# An epoch written as text (Zeek's ts, a CSV column): the integer part's width,
# leading zeros aside, says the unit (10 digits: seconds from 2001; 13: ms; 16:
# µs). Digits of any other width (20230129, 202301292357) get no @timestamp and
# are counted; zero is no time and isn't counted.
_EPOCH_TEXT = re.compile(r"(\d+)(\.\d+)?")
_EPOCH_DIVISOR = {9: 1, 10: 1, 13: 1e3, 16: 1e6}
_SIGNED_EPOCH_TEXT = re.compile(r"-\d+(\.\d+)?", re.ASCII)  # read like the number it is
_EPOCH_MILLIS = re.compile(r"-?\d+(\.\d+)?", re.ASCII)  # what the index reads as epoch_millis
# Hayabusa writes local time as "2022-11-28 18:48:24.526 +00:00", which the
# index doesn't read; as UTC ISO it does
_HAYABUSA = "%Y-%m-%d %H:%M:%S.%f %z"
_NO_TIME = ("", "-")


def _epoch_text(val: str) -> str | None:
    """The UTC ISO time of a seconds, milliseconds or microseconds epoch
    written as text, or None."""
    m = _EPOCH_TEXT.fullmatch(val.strip())
    divisor = _EPOCH_DIVISOR.get(len(m.group(1).lstrip("0"))) if m else None
    if divisor is None:
        return None
    return datetime.fromtimestamp(float(m.group(0)) / divisor, tz=timezone.utc).isoformat()


def _index_time(val: str) -> datetime | None:
    """`val` as the index reads it (strict_date_optional_time), or None. With
    no zone it's UTC, as the index reads it: never astimezone(), which would
    read it in this box's zone."""
    m = _INDEX_TIME.fullmatch(val)
    if not m:
        return None
    year, month, day, hour, minute, second, fraction, zone = m.groups()
    try:
        offset = timezone.utc
        if zone and zone != "Z":
            sign = -1 if zone[0] == "-" else 1
            hours, minutes = int(zone[1:3]), int(zone[3:].lstrip(":") or 0)
            if minutes > 59 or timedelta(hours=hours, minutes=minutes) > _MAX_OFFSET:
                return None
            offset = timezone(sign * timedelta(hours=hours, minutes=minutes))
        micro = int((fraction or "").ljust(6, "0")[:6])
        return datetime(
            int(year), int(month or 1), int(day or 1),
            int(hour or 0), int(minute or 0), int(second or 0), micro, tzinfo=offset,
        )  # fmt: skip
    except ValueError:  # no such day, hour or offset
        return None


def _epoch_number(val: float) -> tuple[str | None, bool]:
    """A number's time, by its size (µs, ms, else seconds), and whether it's
    counted as not understood."""
    try:
        if val > 1e15:
            val = val / 1e6
        elif val > 1e12:
            val = val / 1e3
        return datetime.fromtimestamp(val, tz=timezone.utc).isoformat(), False
    except (ValueError, OverflowError, OSError):  # ns, 10**400: no epoch we can read
        return None, True


def _value_time(val) -> tuple[str | None, bool]:
    """A time field's value as @timestamp, and whether it's counted."""
    if isinstance(val, bool) or not isinstance(val, (int, float, str)):
        return None, True
    if not isinstance(val, str):
        return _epoch_number(val)
    text = val.strip()
    if _EPOCH_TEXT.fullmatch(text):
        epoch = _epoch_text(text)
        return (epoch, False) if epoch else (None, float(text) != 0)
    if _SIGNED_EPOCH_TEXT.fullmatch(text):
        try:
            number = float(text) if "." in text else int(text)
        except ValueError:  # more digits than int() reads
            return None, True
        return _epoch_number(number) if number else (None, False)
    if _index_time(val) is not None:
        return val, False  # read by the index as it is: written unchanged
    try:
        return datetime.strptime(val, _HAYABUSA).astimezone(timezone.utc).isoformat(), False
    except (ValueError, OverflowError):  # not Hayabusa's form, or out of range in UTC
        return None, True


def _l2t_time(record: dict) -> tuple[str | None, bool]:
    """A log2timeline row's date and time in its zone, as UTC. A local time a
    DST change makes ambiguous is taken at its first occurrence (fold=0)."""
    from dateutil.tz import gettz

    date, clock = (str(record.get(c) or "").strip() for c in ("date", "time"))
    if date in _NO_TIME and clock in _NO_TIME:
        return None, False
    zone = record.get("timezone")
    zone = resolve_timezone(zone) if isinstance(zone, str) else None
    d, t = _L2T_DATE.fullmatch(date), _L2T_CLOCK.fullmatch(clock)
    if not (d and t and zone):
        return None, True
    (month, day, year), (hour, minute, second) = map(int, d.groups()), map(int, t.groups())
    try:
        local = datetime(year, month, day, hour, minute, second, tzinfo=gettz(zone))
        return local.astimezone(timezone.utc).isoformat(), False
    except (ValueError, OverflowError):
        return None, True


def event_time(record: dict, field: str | None) -> tuple[str | None, bool]:
    """A record's event time from its time field (the caller's time_field, or
    auto_detect_time_field's): (the @timestamp to write, or None to write
    none; True when the value is counted in TIME_NOT_UNDERSTOOD).

    @timestamp is written only as the index reads it: an epoch (a number, or
    digit text of an epoch's width) and Hayabusa's form as UTC ISO; a value
    the index reads as a date, unchanged. Any other value is counted, never
    written, since the index would drop it with no error. No value (missing
    or null), empty text, `-` and zero are no time, neither written nor
    counted; false, {} and [] are counted. A row's own @timestamp is
    left as it is, and counted if the index wouldn't read it."""
    if field == L2T_TIME:
        return _l2t_time(record)
    val = record.get(field) if field else None
    no_number = isinstance(val, bool) or not isinstance(val, (int, float))
    text = val.strip() if isinstance(val, str) else None
    if val is None or text in _NO_TIME or (not no_number and val == 0):
        return None, False
    if field == "@timestamp":
        if isinstance(val, str):
            return None, not (_EPOCH_MILLIS.fullmatch(val) or _index_time(val))
        return None, no_number
    return _value_time(val)


def window_time(val) -> datetime | None:
    """The UTC time a time window filters a record's @timestamp by, or None
    (the row is kept): a number by its size (ms, else seconds), text as the
    index reads it."""
    try:
        if isinstance(val, (int, float)) and not isinstance(val, bool):
            return datetime.fromtimestamp(val / 1e3 if val > 1e12 else val, tz=timezone.utc)
        when = _index_time(val) if isinstance(val, str) else None
        return when.astimezone(timezone.utc) if when else None
    except (ValueError, OverflowError, OSError):
        return None


# (file, time field, count) of this run's time values the index wouldn't read
# as a date (a time of day, free text, digits of no epoch's width such as
# 20230129, which it would read as epoch milliseconds in 1970): not used as
# @timestamp, and named in the note
TIME_NOT_UNDERSTOOD: list[tuple[str, str, int]] = []


def no_time_field_note() -> str:
    """What to tell the examiner about NO_TIME_FIELD and TIME_NOT_UNDERSTOOD, or ""."""
    notes = []
    if NO_TIME_FIELD:
        first = Path(NO_TIME_FIELD[0])
        notes.append(
            f"No time field detected in {len(NO_TIME_FIELD)} file(s), "
            f"e.g. {first.parent.name}/{first.name}: "
            "no @timestamp, so idx_timeline won't show them. Re-ingest with time_field=<column>."
        )
    by_field: dict[str, int] = {}
    for _, field, n in TIME_NOT_UNDERSTOOD:
        by_field[field] = by_field.get(field, 0) + n
    for field, n in by_field.items():
        notes.append(f"{n} values in {field} not understood; not used as the timestamp")
    return "; ".join(notes)


def fs_name(name: str) -> str:
    """A host name from evidence as one file or folder name: `[A-Za-z0-9._-]`
    kept, anything else `_`, `.` and `..` as `_` and `__`, at most 64 kept.
    When that changed anything, `~` and a hash of the original follow: the
    mapping never keeps `~`, so two names never share one."""
    import hashlib
    import re

    safe = re.sub(r"[^A-Za-z0-9._-]", "_", name)[:64]
    safe = "_" * len(safe) if safe in (".", "..") else safe
    if safe == name:
        return safe
    digest = hashlib.sha256(name.encode("utf-8", "surrogatepass")).hexdigest()
    return f"{safe}~{digest[:12]}"


class StagingRefused(ValueError):
    """A staging folder that isn't a folder of its own inside the case's
    extractions/."""


def check_staging(case_dir: Path, staging: Path) -> None:
    """Refuse a staging folder that isn't strictly inside the case's
    extractions/ once resolved: extractions/ itself is refused too, as a run
    removes its staging folder first. extractions/ isn't resolved, so a link
    there is refused."""
    root = case_dir.resolve() / "extractions"
    real = staging.resolve()
    if root not in real.parents:
        raise StagingRefused(
            f"Refusing to stage into {staging}: it resolves to {real}, not a folder inside {root}."
        )


def share_staged(case_dir: Path, staged: Path, writable: bool = False) -> None:
    """Make a staged copy readable (or, if ``writable``, writable) by the
    group Windows reaches the share as. A copy keeps its source's mode and a
    new folder follows the umask, so a 0600 file, a 0700 folder or umask 077
    leaves a copy Windows is refused.

    Only adds bits, on ``staged`` (a folder, or a file) and what it holds,
    and on the folders between it and extractions/: files get g+r (g+rw when
    writable), folders g+rx (g+rwx). The folders and files of the copy also
    get owner rwx / w, so a later run can remove and replace them. Never
    extractions/ itself, the case root or anything above; never a link, a
    file with another hard link, or what another user owns. A failure to
    change a mode is logged: the tool then reports what it couldn't read.
    """
    log = logging.getLogger(__name__)
    root = case_dir / "extractions"
    try:
        staged.relative_to(root)
    except ValueError:
        log.warning("Not changing the modes of %s: not inside %s", staged, root)
        return
    uid = os.geteuid()

    def add(path: Path, bits: int) -> bool:
        """Add ``bits`` to ``path`` unless it's a link, not ours, or a shared file."""
        try:
            st = os.lstat(path)
            if stat.S_ISLNK(st.st_mode) or st.st_uid != uid:
                return False
            if not stat.S_ISDIR(st.st_mode) and st.st_nlink > 1:
                return False
            mode = stat.S_IMODE(st.st_mode)
            if mode | bits != mode:
                os.chmod(path, mode | bits)
        except OSError as e:
            log.warning("Could not change the mode of %s: %s", path, e)
            return False
        return True

    group_dir = stat.S_IRGRP | stat.S_IXGRP | (stat.S_IWGRP if writable else 0)
    group_file = stat.S_IRGRP | (stat.S_IWGRP if writable else 0)
    for parent in staged.parents:  # the folders made on the way, never extractions/
        if parent == root:
            break
        add(parent, group_dir)
    if os.path.islink(staged):
        return
    if staged.is_file():
        add(staged, group_file | stat.S_IWUSR)
        return
    for folder, dirs, files in os.walk(staged):  # links to folders aren't entered
        here = Path(folder)
        if not add(here, group_dir | stat.S_IRWXU):
            continue
        dirs[:] = [d for d in dirs if not os.path.islink(here / d)]
        for name in files:
            add(here / name, group_file | stat.S_IWUSR)


def sanitize_index_component(value: str) -> str:
    """Sanitize a hostname or case_id for use in OpenSearch index names."""
    import re

    return re.sub(r"[^a-z0-9._-]", "-", value.lower())


def legacy_index_name(case_id: str, artifact_type: str, hostname: str) -> str:
    """A pre-0.6.4 index name, case-{case}-{type}-{host}: for reading old data only."""
    return (
        f"case-{sanitize_index_component(case_id)}"
        f"-{sanitize_index_component(artifact_type)}"
        f"-{sanitize_index_component(hostname)}"
    )


def build_index_name(c12: str, artifact_type: str) -> str:
    """The index every write of `artifact_type` in a case goes to:
    case-{c12}-{type}-0. No host appears in it."""
    return f"case-{c12}-{sanitize_index_component(artifact_type)}-0"


_STEM_MAX = 100


def stem_type(prefix: str, stem: str) -> str:
    """The artifact type for a per-file index (`json-`, `delim-`, `zeek-`,
    `bodyfile-`): `<prefix>-<stem>`, where the stem has `_` for `-` (so no
    other template's `case-*-<type>-*` pattern can match), is cut to 92
    bytes plus `_<hash>` past 100, and gets a trailing `_` when it equals a
    template's type. A non-ASCII stem, whose characters the name can't keep
    (`日志` and `記録` both sanitize to `__`), gets `_<hash>` too."""
    import hashlib

    from opensearch_mcp.mappings import template_type_tokens

    s = sanitize_index_component(stem).replace("-", "_")
    if s.startswith(prefix + "_"):
        s = s[len(prefix) + 1 :]
    if not stem.isascii():
        s += "_" + hashlib.sha256(stem.encode()).hexdigest()[:7]
    if len(s.encode()) > _STEM_MAX:
        s = s[:92] + "_" + hashlib.sha256(stem.encode()).hexdigest()[:7]
    if s in template_type_tokens():
        s += "_"
    return f"{prefix}-{s}"


def validate_index_name(index_name: str) -> str | None:
    """Return error message if index name is invalid, None if OK."""
    if index_name != index_name.lower():
        return (
            f"Index name '{index_name}' contains uppercase characters. "
            "OpenSearch requires lowercase index names. "
            "This is likely a filename with mixed case in the path."
        )
    if any(c in index_name for c in ' ,"*\\<|>?/'):
        return f"Index name '{index_name}' contains invalid characters."
    return None


def relative_evidence_path(file_path: Path, volume_root: Path) -> str:
    """Compute a volume-root-relative path for dedup IDs.

    Normalizes absolute mount paths so the same evidence file produces
    the same relative path regardless of where the volume is mounted.
    Falls back to the filename if the file isn't under volume_root.
    """
    try:
        return str(file_path.relative_to(volume_root))
    except ValueError:
        return file_path.name
