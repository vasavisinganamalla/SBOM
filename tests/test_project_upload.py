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
