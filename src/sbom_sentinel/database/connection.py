"""SQLite connections and forward-compatible schema initialization."""
import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path

INITIAL_SCHEMA = """
            CREATE TABLE IF NOT EXISTS projects (id TEXT PRIMARY KEY, name TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS sboms (id TEXT PRIMARY KEY, project_id TEXT NOT NULL
                REFERENCES projects(id), body TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS scans (id TEXT PRIMARY KEY, project_id TEXT NOT NULL
                REFERENCES projects(id), report TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
            CREATE TABLE IF NOT EXISTS findings (id TEXT PRIMARY KEY, scan_id TEXT NOT NULL
                REFERENCES scans(id), body TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS feedback (id TEXT PRIMARY KEY, finding_id TEXT NOT NULL
                REFERENCES findings(id), priority INTEGER NOT NULL, note TEXT NOT NULL,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP);
"""
JOB_SCHEMA = """
CREATE TABLE IF NOT EXISTS jobs (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL REFERENCES projects(id),
    sbom_id TEXT NOT NULL REFERENCES sboms(id),
    ranker TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'queued'
        CHECK (status IN ('queued', 'running', 'completed', 'failed')),
    scan_id TEXT REFERENCES scans(id),
    error TEXT,
    attempts INTEGER NOT NULL DEFAULT 0,
    claim_token TEXT,
    lease_until INTEGER,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS jobs_claim ON jobs(status, lease_until, created_at);
CREATE INDEX IF NOT EXISTS feedback_finding ON feedback(finding_id);
CREATE INDEX IF NOT EXISTS findings_scan ON findings(scan_id);
CREATE INDEX IF NOT EXISTS scans_project ON scans(project_id, created_at);
"""


@contextmanager
def db():
    path = Path(os.getenv("SENTINEL_DB", "data/sentinel.sqlite"))
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path, timeout=15)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA foreign_keys=ON")
        version = conn.execute("PRAGMA user_version").fetchone()[0]
        if version == 0:
            # Legacy databases already have some of these tables and retain their data.
            conn.executescript("BEGIN IMMEDIATE;" + INITIAL_SCHEMA + JOB_SCHEMA + "PRAGMA user_version=1; COMMIT;")
        elif version != 1:
            raise RuntimeError(f"Unsupported SQLite schema version {version}")
        with conn:
            yield conn
    finally:
        conn.close()
