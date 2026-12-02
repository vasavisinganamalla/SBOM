"""Index NVD CVE 2.0 feeds for offline severity enrichment."""
import gzip
import sqlite3
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path

import ijson

INDEX_NAME = "nvd.sqlite"
DATA_FEEDS = "https://nvd.nist.gov/vuln/data-feeds"
METRIC_FAMILIES = ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2")


def preferred_metric(metrics):
    for family in METRIC_FAMILIES:
        available = []
        for metric in metrics.get(family, []):
            data = metric.get("cvssData", {})
            score, vector = data.get("baseScore"), data.get("vectorString")
            if type(score) in (int, float) and 0 <= score <= 10 and isinstance(vector, str) and vector:
                source = metric.get("source") or ""
                available.append((metric.get("type") == "Primary", source == "nvd@nist.gov",
                                  float(score), vector, source))
        if available:
            _, _, score, vector, source = max(available)
            return score, vector, source
    return None, None, None


def import_feed(directory: Path, feed: Path):
    directory.mkdir(parents=True, exist_ok=True)
    open_feed = gzip.open if feed.suffix == ".gz" else open
    imported_at = datetime.now(UTC).isoformat()
    try:
        with closing(sqlite3.connect(directory / INDEX_NAME)) as index, index, open_feed(feed, "rb") as stream:
            index.execute("BEGIN IMMEDIATE")
            index.execute("""
                CREATE TABLE IF NOT EXISTS cves (
                    id TEXT PRIMARY KEY, modified TEXT NOT NULL, score REAL, vector TEXT,
                    metric_source TEXT, imported_at TEXT NOT NULL, feed TEXT NOT NULL
                )
            """)
            index.execute("CREATE INDEX IF NOT EXISTS cves_imported_at ON cves(imported_at)")
            count = 0
            for entry in ijson.items(stream, "vulnerabilities.item", use_float=True):
                cve = entry["cve"]
                modified = datetime.fromisoformat(cve["lastModified"])
                modified = (modified.replace(tzinfo=UTC) if modified.tzinfo is None
                            else modified.astimezone(UTC))
                score, vector, source = (None, None, None) if cve.get("vulnStatus") == "Rejected" else (
                    preferred_metric(cve.get("metrics", {}))
                )
                index.execute("""
                    INSERT INTO cves VALUES (?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(id) DO UPDATE SET
                        modified=excluded.modified, score=excluded.score, vector=excluded.vector,
                        metric_source=excluded.metric_source, imported_at=excluded.imported_at, feed=excluded.feed
                    WHERE excluded.modified >= cves.modified
                """, (cve["id"], modified.isoformat(timespec="microseconds"), score, vector,
                      source, imported_at, feed.name))
                count += 1
            if not count:
                raise ValueError("NVD feed must contain at least one CVE record")
    except (ijson.JSONError, EOFError, KeyError, TypeError, sqlite3.Error) as error:
        raise ValueError(f"Could not import NVD feed {feed.name}: {error}") from error
    return count


def enrich(directory, records):
    path = directory / INDEX_NAME
    if not path.is_file():
        return None
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as index:
        index.row_factory = sqlite3.Row
        index.execute("BEGIN")
        # A failed first import can leave an empty database file.
        if not index.execute("SELECT 1 FROM sqlite_master WHERE name='cves' AND type='table'").fetchone():
            return None
        for record in records:
            candidates = []
            for cve in (alias for alias in record["aliases"] if alias.startswith("CVE-")):
                metric = index.execute("SELECT * FROM cves WHERE id=? AND score IS NOT NULL", (cve,)).fetchone()
                if metric is None:
                    continue
                candidates.append(metric)
                record["evidence"].append({
                    "provider": "NVD", "source": DATA_FEEDS, "id": cve,
                    "url": f"https://nvd.nist.gov/vuln/detail/{cve}", "updated_at": metric["modified"],
                    "snapshot_imported_at": metric["imported_at"], "snapshot_file": metric["feed"],
                    "cvss": metric["score"], "cvss_vector": metric["vector"], "metric_source": metric["metric_source"],
                })
            if record["cvss"] is None and candidates:
                selected = max(candidates, key=lambda metric: (metric["score"], metric["id"]))
                record.update(cvss=selected["score"], cvss_vector=selected["vector"], cvss_provider="NVD")
        latest = index.execute("SELECT MAX(imported_at) FROM cves").fetchone()[0]
    return {"source": DATA_FEEDS, "snapshot_imported_at": latest}
