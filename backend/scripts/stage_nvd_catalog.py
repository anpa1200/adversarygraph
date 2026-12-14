"""Emit validated NVD 2.0 archive records for a PostgreSQL COPY stage.

This tool has no network, database, enrichment, or scanner calls. Fetch the
official annual .json.gz archives and their SHA-256 from NVD .meta files
separately. The expected checksum is for the uncompressed JSON.
"""
import argparse
import csv
import gzip
import hashlib
import json
import re
import sys
from pathlib import Path
from urllib.parse import urlsplit

CVE_ID = re.compile(r"CVE-\d{4}-\d{4,}")
MAX_JSON_BYTES = 800_000_000
DB_COLUMNS = (
    "cve_id", "description", "published", "last_modified", "vuln_status",
    "cvss_version", "cvss_score", "cvss_severity", "cvss_vector", "cwe_ids",
    "cpe_matches", "references", "tags", "raw",
)


def archive_records(path: Path):
    expected = path.with_name(path.name.removesuffix(".json.gz") + ".sha256").read_text().strip().lower()
    if not re.fullmatch(r"[a-f0-9]{64}", expected):
        raise ValueError(f"{path.name}: missing valid feed checksum")
    with gzip.open(path, "rb") as src:
        data = src.read(MAX_JSON_BYTES + 1)
    if len(data) > MAX_JSON_BYTES or hashlib.sha256(data).hexdigest() != expected:
        raise ValueError(f"{path.name}: feed size or checksum validation failed")
    payload = json.loads(data)
    records = payload.get("vulnerabilities")
    if not isinstance(records, list) or payload.get("totalResults") != len(records):
        raise ValueError(f"{path.name}: feed is not a complete NVD snapshot")
    return records


def clean_text(value, max_length=None):
    text = str(value or "").replace("\0", "").replace("\r", " ").replace("\n", " ").strip()
    return text[:max_length] if max_length is not None else text


def advisory_references(items):
    refs = {}
    for reference in items or []:
        if not isinstance(reference, dict):
            continue
        tags = {clean_text(x).lower() for x in reference.get("tags") or []}
        url = clean_text(reference.get("url"))
        try:
            parsed = urlsplit(url)
        except ValueError:
            continue
        if (parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password
                or "exploit" in tags or not tags.intersection({"vendor advisory", "patch", "mitigation"})):
            continue
        refs.setdefault(url, {"url": url, "source": clean_text(reference.get("source")), "tags": sorted(tags)})
    return list(refs.values())


def cpes_for(configurations):
    values = set()
    queue = list(configurations or [])
    while queue:
        node = queue.pop()
        if not isinstance(node, dict):
            continue
        queue.extend(node.get("nodes") or [])
        queue.extend(node.get("children") or [])
        for match in node.get("cpeMatch") or []:
            if isinstance(match, dict) and match.get("vulnerable"):
                criteria = clean_text(match.get("criteria"))
                if criteria:
                    values.add(criteria)
    return sorted(values)


def normalize(cve, feed):
    cve_id = clean_text(cve.get("id"))
    if not CVE_ID.fullmatch(cve_id):
        raise ValueError(f"{feed}: invalid CVE identifier")
    descriptions = [d for d in cve.get("descriptions") or []
                    if isinstance(d, dict) and clean_text(d.get("value"))]
    chosen = next((d for d in descriptions if d.get("lang") == "en"),
                  descriptions[0] if descriptions else {})
    metric = {}
    metrics = cve.get("metrics") or {}
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        options = [x for x in metrics.get(key) or [] if isinstance(x, dict) and x.get("cvssData")]
        if options:
            metric = next((x for x in options if x.get("type") == "Primary"), options[0])
            break
    cvss = metric.get("cvssData") or {}
    cwes = sorted({clean_text(d.get("value")) for w in cve.get("weaknesses") or []
                   for d in w.get("description") or []
                   if re.fullmatch(r"CWE-\d+", clean_text(d.get("value")))})
    severity = clean_text(cvss.get("baseSeverity") or metric.get("baseSeverity"), 30)
    source = {"source": "nvd-cve-2.0", "feed": feed, "description_language": clean_text(chosen.get("lang"))}
    tags = ["tag:nvd", f"cve:{cve_id}"] + [f"cwe:{cwe}" for cwe in cwes]
    if severity:
        tags.append(f"risk:{severity.lower()}")
    return [
        cve_id, clean_text(chosen.get("value")), clean_text(cve.get("published"), 50) or None,
        clean_text(cve.get("lastModified"), 50) or None, clean_text(cve.get("vulnStatus"), 80),
        clean_text(cvss.get("version"), 20), str(cvss["baseScore"])[:20] if cvss.get("baseScore") is not None else "",
        severity, clean_text(cvss.get("vectorString"), 255),
        *[json.dumps(x, separators=(",", ":")) for x in (
            cwes, cpes_for(cve.get("configurations")), advisory_references(cve.get("references")), tags, source
        )],
    ]


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("archive", nargs="+", type=Path)
    args = ap.parse_args()
    writer = csv.writer(sys.stdout, quoting=csv.QUOTE_ALL, lineterminator="\n")
    full_count = 0
    for archive in args.archive:
        feed = archive.name.removesuffix(".json.gz")
        records = archive_records(archive)
        for item in records:
            writer.writerow(normalize(item["cve"], feed))
        full_count += len(records)
        print(f"{feed}: {len(records):,} records staged", file=sys.stderr)
    print(f"Total stage rows: {full_count:,} (modified feed overlaps annual snapshots)", file=sys.stderr)


if __name__ == "__main__":
    main()
