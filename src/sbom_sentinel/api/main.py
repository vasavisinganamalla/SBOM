"""Local REST API and SQLite persistence."""
import json
import os
from io import BytesIO
from pathlib import Path
from typing import Literal
from uuid import uuid4
from zipfile import BadZipFile, ZipFile

from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.responses import Response
from pydantic import BaseModel, Field

from ..analysis import METHODS, compare_rankings
from ..config import DEFAULT_MODEL, DEMO_EVALUATION, DEMO_MODEL
from ..database.connection import db
from ..services.scans import analyze_upload, save_scan
from ..workers.job_queue import enqueue, job_status, store_job
from ..ingestion import MAX_UPLOAD, ingest
from ..project_upload import MAX_PROJECT_ARCHIVE, project_document
from ..reports import investigation_csv, investigation_html, investigation_vex
from .middleware import RequestBodyLimit

app = FastAPI(title="SBOM Sentinel", version="0.1.0")
app.add_middleware(RequestBodyLimit)
PREFIX = "/api/v1"


def get_row(sql, args):
    with db() as conn:
        row = conn.execute(sql, args).fetchone()
    if row is None:
        raise HTTPException(404, "Record not found")
    return row


class Project(BaseModel):
    name: str = Field(min_length=1, max_length=120, pattern=r"\S")


class Scan(BaseModel):
    sbom_id: str
    ranker: str = "baseline"


class Feedback(BaseModel):
    priority: int = Field(ge=0, le=3, strict=True)
    note: str = Field(min_length=1, max_length=2000)


@app.get(PREFIX + "/health")
def health():
    with db() as conn:
        conn.execute("SELECT 1").fetchone()
    return {"status": "ok"}


@app.get(PREFIX + "/projects")
def projects():
    with db() as conn:
        return [dict(row) for row in conn.execute("SELECT * FROM projects ORDER BY name, id")]


@app.post(PREFIX + "/projects", status_code=201)
def create_project(project: Project):
    result = {"id": uuid4().hex, "name": project.name.strip()}
    with db() as conn:
        conn.execute("INSERT INTO projects VALUES (:id, :name)", result)
    return result


@app.delete(PREFIX + "/projects/{project_id}", status_code=204)
def delete_project(project_id: str):
    with db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        if conn.execute("SELECT 1 FROM projects WHERE id=?", (project_id,)).fetchone() is None:
            raise HTTPException(404, "Project not found")
        conn.execute("DELETE FROM jobs WHERE project_id=?", (project_id,))
        conn.execute("""
            DELETE FROM feedback WHERE finding_id IN (
                SELECT findings.id FROM findings JOIN scans ON scans.id=findings.scan_id WHERE scans.project_id=?
            )
        """, (project_id,))
        conn.execute("DELETE FROM findings WHERE scan_id IN (SELECT id FROM scans WHERE project_id=?)", (project_id,))
        conn.execute("DELETE FROM scans WHERE project_id=?", (project_id,))
        conn.execute("DELETE FROM sboms WHERE project_id=?", (project_id,))
        conn.execute("DELETE FROM projects WHERE id=?", (project_id,))
    return Response(status_code=204)


@app.post(PREFIX + "/projects/{project_id}/sbom", status_code=201)
def upload(project_id: str, file: UploadFile):
    get_row("SELECT id FROM projects WHERE id=?", (project_id,))
    raw = file.file.read(MAX_UPLOAD + 1)
    if len(raw) > MAX_UPLOAD:
        raise HTTPException(413, "SBOM exceeds 20 MiB")
    try:
        document = json.loads(raw)
        if isinstance(document, dict):
            document.pop("_sentinel_source_scan", None)
        ingest(document)
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError) as error:
        raise HTTPException(422, f"Invalid SBOM: {error}") from error
    sbom_id = uuid4().hex
    with db() as conn:
        conn.execute("INSERT INTO sboms VALUES (?, ?, ?)", (sbom_id, project_id, json.dumps(document)))
    return {"id": sbom_id}


@app.post(PREFIX + "/project-scans", status_code=202)
def upload_project(file: UploadFile | None = File(default=None),
                   files: list[UploadFile] | None = File(default=None),
                   ranker: str = Form(default="baseline")):
    if ranker not in METHODS:
        raise HTTPException(422, "Unknown ranking method")
    if bool(file) == bool(files):
        raise HTTPException(422, "Choose one project file or one project folder")
    filename = file.filename or "project" if file else "project-folder.zip"
    if file and filename.lower().endswith(".zip"):
        file.file.seek(0, 2)
        if file.file.tell() > MAX_PROJECT_ARCHIVE:
            raise HTTPException(413, "Project ZIP exceeds 100 MiB")
        file.file.seek(0)
        raw = file.file
    elif file:
        raw = file.file.read(MAX_UPLOAD + 1)
        if len(raw) > MAX_UPLOAD:
            raise HTTPException(413, "Individual project files are limited to 20 MiB. Use a ZIP for a larger project")
    else:
        in_memory = BytesIO()
        size = 0
        with ZipFile(in_memory, "w") as archive:
            for member in files:
                content = member.file.read(MAX_UPLOAD - size + 1)
                size += len(content)
                if size > MAX_UPLOAD:
                    raise HTTPException(413, "Project folder exceeds 20 MiB")
                archive.writestr(member.filename or "unnamed", content)
        raw = in_memory.getvalue()
        first = files[0].filename or ""
        if "/" in first:
            filename = first.split("/", 1)[0] + ".zip"
    try:
        name, document = project_document(raw, filename)
        ingest(document)
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError, BadZipFile, RuntimeError, OSError, OverflowError) as error:
        raise HTTPException(422, f"Could not read the project: {error}") from error
    project = {"id": uuid4().hex, "name": name.strip()[:120] or "Uploaded project"}
    sbom_id = uuid4().hex
    with db() as conn:
        conn.execute("INSERT INTO projects VALUES (:id, :name)", project)
        conn.execute("INSERT INTO sboms VALUES (?, ?, ?)", (sbom_id, project["id"], json.dumps(document)))
        job_id = store_job(conn, project["id"], sbom_id, ranker)
    return {"project": project, "job": job_status(job_id)}


@app.get(PREFIX + "/projects/{project_id}/scans")
def list_scans(project_id: str):
    get_row("SELECT id FROM projects WHERE id=?", (project_id,))
    with db() as conn:
        return [dict(row) for row in conn.execute(
            "SELECT id, created_at FROM scans WHERE project_id=? ORDER BY created_at DESC, rowid DESC",
            (project_id,))]


@app.post(PREFIX + "/projects/{project_id}/scans", status_code=201)
def create_scan(project_id: str, request: Scan):
    if request.ranker not in METHODS:
        raise HTTPException(422, "Unknown ranking method")
    row = get_row("SELECT sboms.body, projects.name FROM sboms JOIN projects ON projects.id=sboms.project_id "
                  "WHERE sboms.project_id=? AND sboms.id=?", (project_id, request.sbom_id))
    try:
        result = analyze_upload(row["body"], row["name"], request.ranker, project_id)
    except (ValueError, ImportError) as error:
        raise HTTPException(422, str(error)) from error
    with db() as conn:
        save_scan(conn, project_id, result)
    return result


@app.post(PREFIX + "/projects/{project_id}/jobs", status_code=202)
def start_scan_job(project_id: str, request: Scan):
    if request.ranker not in METHODS:
        raise HTTPException(422, "Unknown ranking method")
    get_row("SELECT id FROM sboms WHERE project_id=? AND id=?", (project_id, request.sbom_id))
    return enqueue(project_id, request.sbom_id, request.ranker)


@app.get(PREFIX + "/jobs/{job_id}")
def read_job(job_id: str):
    result = job_status(job_id)
    if result is None:
        raise HTTPException(404, "Job not found")
    return result


@app.get(PREFIX + "/scans/{scan_id}")
def scan(scan_id: str):
    row = get_row("SELECT report, created_at FROM scans WHERE id=?", (scan_id,))
    return {**json.loads(row["report"]), "status": "completed", "created_at": row["created_at"]}


@app.get(PREFIX + "/scans/{scan_id}/ranking-comparison")
def ranking_comparison(scan_id: str):
    configured = os.getenv("SENTINEL_MODEL")
    model = Path(configured) if configured else DEFAULT_MODEL
    demo = not configured and not model.is_file() and DEMO_MODEL.is_file()
    findings, model_error = compare_rankings(scan(scan_id)["investigation_queue"], DEMO_MODEL if demo else model)
    return {"findings": findings, "demo_model": demo, "model_error": model_error}


@app.get(PREFIX + "/scans/{scan_id}/labels")
def export_labels(scan_id: str):
    scan_row = get_row("SELECT project_id, created_at, report FROM scans WHERE id=?", (scan_id,))
    schema_version = json.loads(scan_row["report"]).get("feature_schema_version")
    with db() as conn:
        rows = conn.execute("""
            SELECT findings.id, findings.body, feedback.priority
            FROM findings JOIN feedback ON feedback.rowid = (
                SELECT rowid FROM feedback WHERE finding_id = findings.id ORDER BY rowid DESC LIMIT 1
            )
            WHERE findings.scan_id = ?
          AND COALESCE(json_extract(findings.body, '$.finding_type'), '') != 'source'
            ORDER BY findings.id
        """, (scan_id,)).fetchall()
    labels = (
        {"project_id": scan_row["project_id"], "scan_id": scan_id, "finding_id": row["id"],
         "snapshot_date": scan_row["created_at"][:10], "label_source": "human_review",
         "priority_label": row["priority"], "feature_schema_version": schema_version,
         "features": json.loads(row["body"])["features"]}
        for row in rows
    )
    return Response("".join(json.dumps(label) + "\n" for label in labels),
                    media_type="application/x-ndjson",
                    headers={"Content-Disposition": 'attachment; filename="sentinel-labels.jsonl"'})


@app.get(PREFIX + "/scans/{scan_id}/reports")
def export_report(scan_id: str, format: Literal["json", "csv", "html", "vex"] = "json",
                  product_purl: str | None = None):
    result = scan(scan_id)
    if format == "csv":
        return Response(investigation_csv(result), media_type="text/csv",
                        headers={"Content-Disposition": 'attachment; filename="sentinel-report.csv"'})
    if format == "html":
        with db() as conn:
            reviews = dict(conn.execute("""
                SELECT findings.id, feedback.priority
                FROM findings JOIN feedback ON feedback.rowid = (
                    SELECT rowid FROM feedback WHERE finding_id=findings.id ORDER BY rowid DESC LIMIT 1
                ) WHERE findings.scan_id=?
            """, (scan_id,)).fetchall())
        return Response(investigation_html(result, reviews), media_type="text/html", headers={
            "Content-Disposition": 'attachment; filename="sentinel-report.html"',
            "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'",
            "X-Content-Type-Options": "nosniff",
        })
    if format == "vex":
        try:
            document = investigation_vex(result, product_purl)
        except ValueError as error:
            raise HTTPException(422, str(error)) from error
        return Response(json.dumps(document, indent=2), media_type="application/openvex+json",
                        headers={"Content-Disposition": 'attachment; filename="sentinel-openvex.json"'})
    return Response(json.dumps(result, indent=2), media_type="application/json",
                    headers={"Content-Disposition": 'attachment; filename="sentinel-report.json"'})


@app.get(PREFIX + "/scans/{scan_id}/{view}")
def scan_view(scan_id: str, view: str):
    result = scan(scan_id)
    keys = {"components": "components", "graph": "graph", "rankings": "investigation_queue",
            "vulnerabilities": "investigation_queue"}
    if view not in keys:
        raise HTTPException(404, "Unknown scan view")
    return result[keys[view]]


@app.get(PREFIX + "/findings/{finding_id}/evidence")
def evidence(finding_id: str):
    return json.loads(get_row("SELECT body FROM findings WHERE id=?", (finding_id,))["body"])["evidence"]


@app.get(PREFIX + "/findings/{finding_id}/explanation")
def explanation(finding_id: str):
    finding = json.loads(get_row("SELECT body FROM findings WHERE id=?", (finding_id,))["body"])
    return {"contributions": finding["explanation"], "base_value": finding["explanation_base_value"]}


@app.post(PREFIX + "/findings/{finding_id}/feedback", status_code=201)
def feedback(finding_id: str, review: Feedback):
    get_row("SELECT id FROM findings WHERE id=?", (finding_id,))
    review_id = uuid4().hex
    with db() as conn:
        conn.execute("INSERT INTO feedback (id, finding_id, priority, note) VALUES (?, ?, ?, ?)",
                     (review_id, finding_id, review.priority, review.note))
    return {"id": review_id}


@app.get(PREFIX + "/models/evaluation")
def model_evaluation():
    path = Path(os.getenv("SENTINEL_EVALUATION", "artifacts/metrics/evaluation.json"))
    if not path.is_file() and not os.getenv("SENTINEL_MODEL") and not DEFAULT_MODEL.is_file():
        path = DEMO_EVALUATION
    if not path.is_file():
        raise HTTPException(404, "No evaluation saved. Run the training and evaluation steps in the README.")
    return json.loads(path.read_bytes())
