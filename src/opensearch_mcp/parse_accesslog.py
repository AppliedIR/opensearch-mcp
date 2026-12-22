"""Apache/Nginx combined/common access log parser."""

from __future__ import annotations

import hashlib
import re
from datetime import datetime, timezone
from pathlib import Path

from dateutil.parser import parse as dateutil_parse
from opensearchpy import OpenSearch

from opensearch_mcp import outcomes
from opensearch_mcp.bulk import OLD_RID_KEY, flush_bulk

_COMBINED_RE = re.compile(
    r"^(\S+) \S+ (\S+) \[([^\]]+)\] "
    r'"(\S+) (\S+)(?: (\S+))?" (\d{3}) (\d+|-)'
    r'(?: "([^"]*)" "([^"]*)")?'
)


def _parse_access_ts(ts_str: str) -> str:
    """Parse: 25/Jan/2023:15:10:30 +0000 → ISO 8601."""
    try:
        return datetime.strptime(ts_str, "%d/%b/%Y:%H:%M:%S %z").isoformat()
    except ValueError:
        try:
            return dateutil_parse(ts_str).isoformat()
        except Exception:
            return ts_str


def ingest_accesslog(
    path: Path,
    client: OpenSearch,
    index_name: str,
    hostname: str,
    time_from: datetime | None = None,
    time_to: datetime | None = None,
    source_file: str = "",
    ingest_audit_id: str = "",
    pipeline_version: str = "",
    host_dict=None,
) -> tuple[int, int, int]:
    """Parse and index access log. Returns (indexed, skipped, bulk_failed)."""
    count = skipped = bulk_failed = 0
    actions: list[dict] = []

    with open(path, "r", encoding="utf-8-sig", errors="replace") as f:
        for line_no, line in enumerate(f, 1):  # every physical line counts
            line = line.strip()
            if not line:
                continue

            m = _COMBINED_RE.match(line)
            if not m:
                skipped += 1
                outcomes.unreadable()  # a line it can't read: lost, not filtered
                continue

            doc: dict = {
                "source.ip": m.group(1),
                "user.name": m.group(2) if m.group(2) != "-" else None,
                "@timestamp": _parse_access_ts(m.group(3)),
                "http.request.method": m.group(4),
                "url.path": m.group(5),
                "http.version": m.group(6),
                "http.response.status_code": int(m.group(7)),
                "http.response.bytes": (int(m.group(8)) if m.group(8) != "-" else None),
            }
            if m.group(9) is not None:
                ref = m.group(9)
                doc["http.request.referrer"] = ref if ref != "-" else None
            if m.group(10) is not None:
                doc["user_agent.original"] = m.group(10)

            doc = {k: v for k, v in doc.items() if v is not None}

            if (time_from or time_to) and "@timestamp" in doc:
                try:
                    ts = datetime.fromisoformat(doc["@timestamp"])
                    if ts.tzinfo is None:
                        ts = ts.replace(tzinfo=timezone.utc)
                    if time_from and ts < time_from:
                        skipped += 1
                        continue
                    if time_to and ts > time_to:
                        skipped += 1
                        continue
                except (ValueError, TypeError):
                    pass

            # Dedup: content-based key
            head = f"{index_name}:{source_file or path.name}"
            fields = (
                f":{doc.get('@timestamp', '')}"
                f":{doc.get('source.ip', '')}"
                f":{doc.get('http.request.method', '')}"
                f":{doc.get('url.path', '')}"
                f":{doc.get('http.response.status_code', '')}"
                f":{doc.get('http.response.bytes', '')}"
                f":{doc.get('user_agent.original', '')}"
            )
            # the line number (as w3c's data_seq) and every parsed field
            id_input = (
                f"{head}:{line_no}"
                f":{doc.get('user.name', '')}"
                f":{doc.get('http.version', '')}"
                f":{doc.get('http.request.referrer', '')}{fields}"
            )
            doc_id = hashlib.sha256(id_input.encode()).hexdigest()[:20]
            old_rid = hashlib.sha256(f"{head}{fields}".encode()).hexdigest()[:20]  # 0.6.4's

            doc["host.name"] = hostname
            if hostname:
                if host_dict is not None:
                    resolved = host_dict.resolve(hostname)
                    doc["host.id"] = resolved if resolved else hostname
                else:
                    doc["host.id"] = hostname
            doc["vhir.parse_method"] = "accesslog"
            if source_file:
                doc["vhir.source_file"] = source_file
            if ingest_audit_id:
                doc["vhir.ingest_audit_id"] = ingest_audit_id
            if pipeline_version:
                doc["pipeline_version"] = pipeline_version

            actions.append(
                {"_index": index_name, "_id": doc_id, "_source": doc, OLD_RID_KEY: old_rid}
            )
            if len(actions) >= 1000:
                flushed, failed = flush_bulk(client, actions)
                count += flushed
                bulk_failed += failed
                actions = []

    if actions:
        flushed, failed = flush_bulk(client, actions)
        count += flushed
        bulk_failed += failed

    return count, skipped, bulk_failed
