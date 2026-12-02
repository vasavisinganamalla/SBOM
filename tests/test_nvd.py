import gzip
import json
from zipfile import ZipFile

import pytest

from sbom_sentinel.analysis import analyze
from sbom_sentinel.nvd import import_feed

CVE = "CVE-2000-0001"
VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


def write_feed(path, modified, status="Analyzed"):
    with gzip.open(path, "wt", encoding="utf-8") as stream:
        json.dump({"vulnerabilities": [{"cve": {
            "id": CVE, "lastModified": modified, "vulnStatus": status,
            "metrics": {"cvssMetricV31": [
                {"type": "Secondary", "source": "cna@example.org",
                 "cvssData": {"baseScore": 7.0, "vectorString": VECTOR}},
                {"type": "Primary", "source": "nvd@nist.gov",
                 "cvssData": {"baseScore": 9.8, "vectorString": VECTOR}},
            ]},
        }}]}, stream)


def test_offline_nvd_enriches_only_matched_aliases_and_keeps_latest_record(tmp_path):
    document = {"bomFormat": "CycloneDX", "components": [
        {"name": "example", "purl": "pkg:pypi/example@1.0"},
    ]}
    advisory = {"id": "TEST-001", "aliases": [CVE], "affected": [
        {"package": {"name": "example", "ecosystem": "PyPI"}, "versions": ["1.0"]},
    ]}
    feed = tmp_path / "nvd.json.gz"
    write_feed(feed, "2025-01-01T00:00:00.200")
    assert import_feed(tmp_path, feed) == 1
    assert analyze(document, tmp_path)["investigation_queue"] == []

    with ZipFile(tmp_path / "PyPI.zip", "w") as archive:
        archive.writestr("entry.json", json.dumps(advisory))
    finding, = analyze(document, tmp_path)["investigation_queue"]
    evidence = next(item for item in finding["evidence"] if item["provider"] == "NVD")
    assert finding["cvss_provider"] == "NVD" and finding["features"]["cvss"] == 9.8
    assert evidence["metric_source"] == "nvd@nist.gov"

    # A malformed refresh must preserve the existing index.
    invalid = tmp_path / "broken.json"
    invalid.write_text('{"vulnerabilities": [')
    with pytest.raises(ValueError, match="Could not import NVD feed"):
        import_feed(tmp_path, invalid)
    assert analyze(document, tmp_path)["investigation_queue"][0]["cvss"] == 9.8

    write_feed(feed, "2025-01-01T00:00:00.500", status="Rejected")
    import_feed(tmp_path, feed)
    write_feed(feed, "2025-01-01T00:00:00.200")
    import_feed(tmp_path, feed)
    assert analyze(document, tmp_path)["investigation_queue"][0]["cvss"] is None


def test_osv_severity_takes_precedence(tmp_path):
    feed = tmp_path / "nvd.json.gz"
    write_feed(feed, "2025-01-01T00:00:00")
    import_feed(tmp_path, feed)
    advisory = {"id": "TEST-001", "aliases": [CVE], "affected": [
        {"package": {"name": "example", "ecosystem": "PyPI"}, "versions": ["1.0"]},
    ], "severity": [{
        "type": "CVSS_V3", "score": "CVSS:3.1/AV:L/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
    }]}
    with ZipFile(tmp_path / "PyPI.zip", "w") as archive:
        archive.writestr("entry.json", json.dumps(advisory))
    document = {"bomFormat": "CycloneDX", "components": [
        {"name": "example", "purl": "pkg:pypi/example@1.0"},
    ]}
    finding, = analyze(document, tmp_path)["investigation_queue"]
    assert finding["cvss_provider"] == "OSV"
    assert finding["features"]["cvss_av_local"] is True
    assert any(item["provider"] == "NVD" and item["cvss"] == 9.8 for item in finding["evidence"])
