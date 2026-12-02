"""Execute an uploaded SBOM analysis and persist its completed report."""
import json
import os
from pathlib import Path

from ..analysis import analyze
from ..config import DEFAULT_DATA, DEFAULT_MODEL


def analyze_upload(body, project, ranker):
    health_path = os.getenv("SENTINEL_HEALTH")
    package_health = json.loads(Path(health_path).read_bytes()) if health_path else None
    return analyze(json.loads(body), Path(os.getenv("SENTINEL_DATA", str(DEFAULT_DATA))),
                   project, ranker, Path(os.getenv("SENTINEL_MODEL", str(DEFAULT_MODEL))), package_health)


def save_scan(conn, project_id, report):
    scan_id = report["scan_id"]
    conn.execute("INSERT INTO scans (id, project_id, report) VALUES (?, ?, ?)",
                 (scan_id, project_id, json.dumps(report)))
    conn.executemany("INSERT INTO findings VALUES (?, ?, ?)",
                     [(finding["id"], scan_id, json.dumps(finding))
                      for finding in report["investigation_queue"]])
