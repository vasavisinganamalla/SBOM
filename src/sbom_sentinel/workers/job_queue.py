"""Durable SQLite scan queue with fenced claims and crash recovery."""
from time import time
from uuid import uuid4

from ..database.connection import db
from ..services.scans import save_scan

LEASE_SECONDS = 900
MAX_ATTEMPTS = 3
VISIBLE_FIELDS = "id, project_id, status, scan_id, error, attempts, created_at"


def enqueue(project_id, sbom_id, ranker):
    with db() as conn:
        job_id = store_job(conn, project_id, sbom_id, ranker)
    return job_status(job_id)


def store_job(conn, project_id, sbom_id, ranker):
    job_id = uuid4().hex
    conn.execute("INSERT INTO jobs (id, project_id, sbom_id, ranker) VALUES (?, ?, ?, ?)",
                 (job_id, project_id, sbom_id, ranker))
    return job_id


def job_status(job_id):
    with db() as conn:
        row = conn.execute(f"SELECT {VISIBLE_FIELDS} FROM jobs WHERE id=?", (job_id,)).fetchone()
        return dict(row) if row else None


def claim():
    now = int(time())
    with db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("""
            UPDATE jobs SET status='failed', claim_token=NULL, lease_until=NULL,
                            error='Worker stopped before finishing after three attempts'
            WHERE status='running' AND lease_until<=? AND attempts>=?
        """, (now, MAX_ATTEMPTS))
        row = conn.execute("""
            SELECT jobs.id, jobs.project_id, jobs.ranker, sboms.body, projects.name
            FROM jobs JOIN sboms ON jobs.sbom_id=sboms.id JOIN projects ON jobs.project_id=projects.id
            WHERE jobs.status='queued' OR (jobs.status='running' AND jobs.lease_until<=?)
            ORDER BY jobs.created_at, jobs.rowid LIMIT 1
        """, (now,)).fetchone()
        if row is None:
            return None
        token = uuid4().hex
        conn.execute("""
            UPDATE jobs SET status='running', attempts=attempts+1, claim_token=?, lease_until=?
            WHERE id=?
        """, (token, now + LEASE_SECONDS, row["id"]))
        return {**dict(row), "token": token}


def finish(job, *, report=None, error=None):
    with db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        current = conn.execute("SELECT claim_token FROM jobs WHERE id=? AND status='running'",
                               (job["id"],)).fetchone()
        if current is None or current["claim_token"] != job["token"]:
            return False
        if report is not None:
            save_scan(conn, job["project_id"], report)
        conn.execute("""
            UPDATE jobs SET status=?, scan_id=?, error=?, claim_token=NULL, lease_until=NULL WHERE id=?
        """, ("completed" if report is not None else "failed",
              report["scan_id"] if report is not None else None, error, job["id"]))
        return True


def renew(job):
    now = int(time())
    with db() as conn:
        result = conn.execute("""
            UPDATE jobs SET lease_until=?
            WHERE id=? AND status='running' AND claim_token=? AND lease_until>?
        """, (now + LEASE_SECONDS, job["id"], job["token"], now))
        return result.rowcount == 1
