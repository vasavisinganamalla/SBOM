import json
from io import BytesIO
from zipfile import ZipFile

from fastapi.testclient import TestClient

from sbom_sentinel.api.main import app
from sbom_sentinel.workers.scan_worker import run_once


def archives(files):
    buffer = BytesIO()
    with ZipFile(buffer, "w") as archive:
        for name, contents in files.items():
            archive.writestr(name, contents)
    return buffer.getvalue()


def test_project_zip_can_exceed_previous_request_limit(tmp_path, monkeypatch):
    monkeypatch.setenv("SENTINEL_DB", str(tmp_path / "test.sqlite"))
    archive = archives({
        "project/assets/video.bin": bytes(22 * 1024 * 1024),
        "project/requirements.txt": "requests==2.19.0\n",
    })
    with TestClient(app) as client:
        response = client.post("/api/v1/project-scans", files={"file": ("project.zip", archive)})
        assert response.status_code == 202, response.text
        assert response.json()["project"]["name"] == "project"


def test_project_zip_upload_ranks_findings_with_dependency_locations(tmp_path, monkeypatch):
    monkeypatch.setenv("SENTINEL_DB", str(tmp_path / "test.sqlite"))
    monkeypatch.setenv("SENTINEL_DATA", str(tmp_path))
    (tmp_path / "PyPI.zip").write_bytes(archives({"record.json": json.dumps({
        "id": "TEST-LOCATION", "affected": [{
            "package": {"name": "urllib3", "ecosystem": "PyPI"}, "versions": ["1.24.1"],
        }],
    })}))
    client = TestClient(app)
    broken = client.post("/api/v1/project-scans", files={
        "file": ("unsafe.zip", archives({"../requirements.txt": "urllib3==1.24.1"})),
    })
    assert broken.status_code == 422
    assert client.get("/api/v1/projects").json() == []
    response = client.post("/api/v1/project-scans", files={"file": ("sample.zip", archives({
        "sample/backend/requirements.txt": "# Dependency\nurllib3==1.24.1\n",
        "sample/frontend/package-lock.json": json.dumps({
            "lockfileVersion": 3,
            "packages": {
                "": {"dependencies": {"top": "^1"}},
                "node_modules/top": {"version": "1.0.0", "dependencies": {"nested": "^2"}},
                "node_modules/nested": {"version": "2.0.0"},
            },
        }),
    }))})
    assert response.status_code == 202 and response.json()["project"]["name"] == "sample"
    assert run_once()
    job = client.get("/api/v1/jobs/" + response.json()["job"]["id"]).json()
    scan = client.get("/api/v1/scans/" + job["scan_id"]).json()
    finding, = scan["investigation_queue"]
    assert finding["rank"] == 1 and finding["explanation"]
    assert finding["component"]["dependency_locations"] == ["sample/backend/requirements.txt:2"]
    nested = next(item for item in scan["components"] if item["name"] == "nested")
    assert nested["dependency_locations"] == ["sample/frontend/package-lock.json#/packages/node_modules~1nested"]
    assert nested["dependency_path"] == ["sample", "top", "nested"]


def test_pnpm_lockfile_resolves_workspace_dependencies_and_reports_lines():
    from sbom_sentinel.ingestion import ingest
    from sbom_sentinel.project_upload import project_document

    lock = """lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      '@scope/outer':
        version: 1.2.3
packages:
  '@scope/outer@1.2.3': {}
  nested@2.0.0: {}
snapshots:
  '@scope/outer@1.2.3':
    dependencies:
      nested: 2.0.0
  nested@2.0.0: {}
"""
    _, document = project_document(archives({
        "example/frontend/pnpm-lock.yaml": lock, "example/requirements.txt": "-e .",
    }), "example.zip")
    _, inventory, _ = ingest(document)
    packages = {item["package"]: item for item in inventory}
    assert packages["@scope/outer"]["dependency_depth"] == 1
    assert packages["nested"]["dependency_path"] == ["example", "@scope/outer", "nested"]
    assert packages["nested"]["dependency_locations"] == ["example/frontend/pnpm-lock.yaml:14"]


def test_source_only_folder_reports_rank_reason_and_line(tmp_path, monkeypatch):
    monkeypatch.setenv("SENTINEL_DB", str(tmp_path / "test.sqlite"))
    monkeypatch.setenv("SENTINEL_DATA", str(tmp_path))
    client = TestClient(app)
    response = client.post("/api/v1/project-scans", files=[
        ("files", ("parking/app.py", b"import subprocess\nsubprocess.run(command, shell=True)\n")),
        ("files", ("parking/README.md", b"Project docs")),
        ("files", ("parking/invalid.py", b"def :")),
    ])
    assert response.status_code == 202, response.text
    assert response.json()["project"]["name"] == "parking"
    assert run_once()
    result = client.get("/api/v1/jobs/" + response.json()["job"]["id"]).json()
    report = client.get("/api/v1/scans/" + result["scan_id"]).json()
    finding, = report["investigation_queue"]
    assert finding["rank"] == 1 and finding["finding_type"] == "source"
    assert "shell interpretation" in finding["reason"]
    assert finding["component"]["dependency_locations"] == ["parking/app.py:2:1"]
    assert report["source_scan"] == {"files_scanned": 1, "parse_errors": ["parking/invalid.py"]}


def test_zip_with_source_and_no_manifest(tmp_path, monkeypatch):
    monkeypatch.setenv("SENTINEL_DB", str(tmp_path / "test.sqlite"))
    monkeypatch.setenv("SENTINEL_DATA", str(tmp_path))
    with TestClient(app) as client:
        response = client.post("/api/v1/project-scans", files={
            "file": ("web.zip", archives({"web/index.js": "eval(input);", "web/node_modules/skip.js": "eval(input);"})),
        })
        assert response.status_code == 202, response.text
        assert run_once()
        result = client.get("/api/v1/jobs/" + response.json()["job"]["id"]).json()
        report = client.get("/api/v1/scans/" + result["scan_id"]).json()
        finding, = report["investigation_queue"]
        assert finding["advisory_id"] == "JS-EVAL"
        assert finding["component"]["dependency_locations"] == ["web/index.js:1:1"]


def test_delete_project_removes_saved_history_and_preserves_other_projects(tmp_path, monkeypatch):
    from sbom_sentinel.database.connection import db

    monkeypatch.setenv("SENTINEL_DB", str(tmp_path / "test.sqlite"))
    monkeypatch.setenv("SENTINEL_DATA", str(tmp_path))
    with TestClient(app) as client:
        other = client.post("/api/v1/projects", json={"name": "Keep this project"}).json()
        uploaded = client.post("/api/v1/project-scans", files={"file": ("example.py", "eval(value)\n")}).json()
        assert run_once()
        project_path = "/api/v1/projects/" + uploaded["project"]["id"]
        job_path = "/api/v1/jobs/" + uploaded["job"]["id"]
        report_path = "/api/v1/scans/" + client.get(job_path).json()["scan_id"]
        finding, = client.get(report_path).json()["investigation_queue"]
        feedback_path = "/api/v1/findings/" + finding["id"] + "/feedback"
        assert client.post(feedback_path, json={"priority": 2, "note": "Needs review"}).status_code == 201
        assert client.delete(project_path).status_code == 204
        assert client.delete(project_path).status_code == 404
        assert client.get(job_path).status_code == client.get(report_path).status_code == 404
        assert client.get("/api/v1/projects").json() == [other]
        with db() as conn:
            for table in ("jobs", "sboms", "scans", "findings", "feedback"):
                assert conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0] == 0
