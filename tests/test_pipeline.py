import csv
import gzip
from io import StringIO
import json
from pathlib import Path
from zipfile import ZipFile

from fastapi.testclient import TestClient

from sbom_sentinel.api.main import app
from sbom_sentinel.ingestion import ingest
from sbom_sentinel.intelligence import affected_version

SAMPLE = Path(__file__).parents[1] / "data/samples/cyclonedx-python-sample.json"


def test_offline_upload_scan_and_review(tmp_path, monkeypatch):
    monkeypatch.setenv("SENTINEL_DATA", str(tmp_path))
    monkeypatch.setenv("SENTINEL_DB", str(tmp_path / "test.sqlite"))
    client = TestClient(app)
    project = client.post("/api/v1/projects", json={"name": "=<checkout-api>"}).json()["id"]
    base = f"/api/v1/projects/{project}"
    assert client.post(base + "/sbom", files={"file": ("invalid.json", b"[]")}).status_code == 422
    upload = client.post(base + "/sbom", files={"file": ("sbom.json", SAMPLE.read_bytes())})
    assert upload.status_code == 201
    scan_input = {"sbom_id": upload.json()["id"]}
    report = client.post(base + "/scans", json=scan_input).json()
    assert report["summary"]["components_with_osv_coverage"] == 0
    assert report["investigation_queue"] == []
    assert client.get(f'/api/v1/scans/{report["scan_id"]}/reports?format=vex').status_code == 422

    advisory = {
        "id": "TEST-001", "aliases": ["CVE-2000-0001"], "modified": "2025-01-01T00:00:00Z",
        "affected": [{"package": {"ecosystem": "PyPI", "name": "urllib3"},
                      "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.25"}]}]}],
    }
    with ZipFile(tmp_path / "PyPI.zip", "w") as archive:
        archive.writestr("advisory.json", json.dumps(advisory))
    (tmp_path / "kev.json").write_text(json.dumps({"vulnerabilities": [{"cveID": "CVE-2000-0001"}]}))
    with gzip.open(tmp_path / "epss.csv.gz", "wt") as stream:
        stream.write("#model_version:test\ncve,epss,percentile\nCVE-2000-0001,0.5,0.9\n")

    scan = client.post(base + "/scans", json=scan_input)
    assert scan.status_code == 201
    report = scan.json()
    finding, = report["investigation_queue"]
    assert finding["rank"] == 1 and finding["urgent"]
    assert finding["epss"] == 0.5 and finding["fixed_versions"] == ["1.25"]
    assert finding["reachability"]["status"] == "unknown"
    assert finding["component"]["dependency_path"] == ["checkout-api", "requests", "urllib3"]
    monkeypatch.setenv("SENTINEL_MODEL", str(tmp_path / "missing-model.json"))
    comparisons = client.get(f'/api/v1/scans/{report["scan_id"]}/ranking-comparison').json()
    scores = comparisons["findings"][finding["id"]]
    assert set(scores) == {"baseline", "cvss", "rank_sum", "ml"}
    assert scores["baseline"]["score"] == finding["priority_score"]
    assert scores["baseline"]["explanation"]["CISA KEV"] == 20
    assert scores["cvss"]["reason"] == "No CVSS rating recorded"
    assert scores["rank_sum"]["reason"] == "No repository maintenance evidence recorded"
    assert scores["ml"]["reason"]
    path = f'/api/v1/findings/{finding["id"]}'
    assert len(client.get(path + "/evidence").json()) == 3
    assert client.get(path + "/explanation").json()["contributions"]["CISA KEV"] == 20
    assert client.post(path + "/feedback", json={"priority": 3, "note": "Reviewed"}).status_code == 201
    assert client.post(path + "/feedback", json={"priority": 2, "note": "Revised"}).status_code == 201
    labels = client.get(f'/api/v1/scans/{report["scan_id"]}/labels')
    label, = [json.loads(line) for line in labels.text.splitlines()]
    assert label["priority_label"] == 2 and label["label_source"] == "human_review"
    assert label["project_id"] == project and label["features"] == finding["features"]
    exported = client.get(f'/api/v1/scans/{report["scan_id"]}/reports')
    assert exported.json()["investigation_queue"] == [finding]
    exported_csv = client.get(f'/api/v1/scans/{report["scan_id"]}/reports?format=csv')
    exported_row, = csv.DictReader(StringIO(exported_csv.text))
    assert exported_csv.headers["content-type"].startswith("text/csv")
    assert exported_row["project"] == "'=<checkout-api>"
    assert exported_row["advisory_id"] == finding["advisory_id"]
    assert json.loads(exported_row["evidence"]) == finding["evidence"]
    export_path = f'/api/v1/scans/{report["scan_id"]}/reports'
    html = client.get(export_path, params={"format": "html"})
    assert html.status_code == 200 and "&lt;checkout-api&gt;" in html.text
    assert "<checkout-api>" not in html.text and "Reviewed priority 2" in html.text
    vex = client.get(export_path, params={"format": "vex", "product_purl": "pkg:generic/checkout-api@1.0"})
    assert vex.status_code == 200
    statement, = vex.json()["statements"]
    assert statement["vulnerability"]["name"] == finding["advisory_id"]
    assert statement["status"] == "under_investigation"
    assert statement["products"] == [{
        "@id": "pkg:generic/checkout-api@1.0",
        "subcomponents": [{"@id": finding["component"]["purl"]}],
    }]


def test_spdx_relationships():
    document = {
        "spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT",
        "packages": [{"SPDXID": ref, "name": ref} for ref in ("root", "dependency", "detached")],
        "relationships": [
            {"spdxElementId": "SPDXRef-DOCUMENT", "relatedSpdxElement": "root", "relationshipType": "DESCRIBES"},
            {"spdxElementId": "dependency", "relatedSpdxElement": "root", "relationshipType": "DEPENDENCY_OF"},
        ],
    }
    format_, inventory, graph = ingest(document)
    indexed = {component["ref"]: component for component in inventory}
    assert format_ == "SPDX"
    assert graph["edges"] == [{"source": "root", "target": "dependency"}]
    assert indexed["dependency"]["is_direct_dependency"] is True
    assert indexed["detached"]["is_direct_dependency"] is None


def test_version_boundaries_and_fixed_version():
    affected = {"versions": ["1.2.0"], "ranges": [
        {"type": "SEMVER", "events": [{"introduced": "1.1.0"}, {"fixed": "1.3.0"}]}
    ]}
    assert affected_version("npm", "1.1.0", affected) == (True, "1.3.0")
    assert affected_version("npm", "1.2.0", affected) == (True, "1.3.0")
    assert affected_version("npm", "1.3.0", affected) == (False, None)


def test_dependency_context_counts_nearest_routes_even_with_cycles():
    document = {
        "bomFormat": "CycloneDX",
        "metadata": {"component": {"bom-ref": "root"}},
        "components": [{"name": ref, "bom-ref": ref} for ref in ("a", "b", "c", "detached")],
        "dependencies": [
            {"ref": "root", "dependsOn": ["a", "b"]},
            {"ref": "a", "dependsOn": ["c"]},
            {"ref": "b", "dependsOn": ["c"]},
            {"ref": "c", "dependsOn": ["a"]},
        ],
    }
    _, inventory, _ = ingest(document)
    rows = {row["ref"]: row for row in inventory}
    assert rows["a"]["dependency_path_count"] == 1
    assert rows["c"]["dependency_path_count"] == 2
    assert rows["c"]["dependency_path"] == ["root", "a", "c"]
    assert rows["detached"]["dependency_path_count"] is None


def test_sync_keeps_previous_feed_and_attempts_remaining_feeds(tmp_path, monkeypatch):
    from io import BytesIO

    import pytest

    from sbom_sentinel import intelligence

    previous = tmp_path / "npm.zip"
    previous.write_bytes(b"previous snapshot")
    monkeypatch.setattr(intelligence, "FEEDS", {"npm.zip": "unavailable", "kev.json": "available"})

    def open_feed(url, timeout):
        if url == "unavailable":
            raise ConnectionResetError("test connection reset")
        return BytesIO(b'{"vulnerabilities": []}')

    monkeypatch.setattr(intelligence, "urlopen", open_feed)
    with pytest.raises(RuntimeError, match="npm.zip"):
        intelligence.sync(tmp_path)
    assert previous.read_bytes() == b"previous snapshot"
    assert json.loads((tmp_path / "kev.json").read_bytes()) == {"vulnerabilities": []}
