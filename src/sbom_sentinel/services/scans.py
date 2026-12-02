"""Execute an uploaded SBOM analysis and persist its completed report."""
import json
import os
from pathlib import Path

from ..analysis import analyze
from ..config import DEFAULT_DATA, DEFAULT_MODEL


def analyze_upload(body, project, ranker, project_id=None):
    health_path = os.getenv("SENTINEL_HEALTH")
    package_health = json.loads(Path(health_path).read_bytes()) if health_path else None
    source = None
    if project_id and (source_map_path := os.getenv("SENTINEL_SOURCE_MAP")):
        source_map = json.loads(Path(source_map_path).read_bytes())
        if not isinstance(source_map, dict):
            raise ValueError("Source map must be a JSON object keyed by project ID")
        if (directory := source_map.get(project_id)) is not None:
            if not isinstance(directory, str) or not Path(directory).is_absolute():
                raise ValueError("The configured project source path must be absolute")
            source = Path(directory)
    return analyze(json.loads(body), Path(os.getenv("SENTINEL_DATA", str(DEFAULT_DATA))),
                   project, ranker, Path(os.getenv("SENTINEL_MODEL", str(DEFAULT_MODEL))), package_health, source)


def save_scan(conn, project_id, report):
    scan_id = report["scan_id"]
    conn.execute("INSERT INTO scans (id, project_id, report) VALUES (?, ?, ?)",
                 (scan_id, project_id, json.dumps(report)))
    conn.executemany("INSERT INTO findings VALUES (?, ?, ?)",
                     [(finding["id"], scan_id, json.dumps(finding))
                      for finding in report["investigation_queue"]])
