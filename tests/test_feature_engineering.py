import json
import sys
from pathlib import Path
from zipfile import ZipFile

from sbom_sentinel.cli import main
from sbom_sentinel.features import FEATURES, build_features


def test_feature_normalization_distinguishes_zero_from_unknown():
    values = build_features({
        "cvss": 0, "epss": 1.1, "known_exploited": False, "fixed_versions": [],
        "component": {"dependency_depth": 2, "dependency_path_count": 3},
        "package_health": {"contributors": 4, "lines_of_code": 10, "scorecard_score": float("nan")},
        "reachability": {"status": "unknown", "confidence": None},
    })
    assert tuple(values) == FEATURES
    assert values["cvss"] == 0 and values["cvss_missing"] is False
    assert values["known_exploited"] is False and values["known_exploited_missing"] is False
    assert values["epss"] is None and values["epss_missing"] is True
    assert values["scorecard_score"] is None and values["scorecard_score_missing"] is True
    assert values["code_per_contributor"] == 2.5 and values["dependency_path_count"] == 3
    assert values["reachability_unknown"] is True and values["reachability_verified_reachable"] is False


def test_cli_exports_unlabeled_features_with_identity(tmp_path, monkeypatch, capsys):
    sample = Path(__file__).parents[1] / "data/samples/cyclonedx-python-sample.json"
    advisory = {"id": "TEST-PYPI", "severity": [{
        "type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    }], "affected": [
        {"package": {"ecosystem": "PyPI", "name": "urllib3"}, "versions": ["1.24.1"]},
    ]}
    with ZipFile(tmp_path / "PyPI.zip", "w") as archive:
        archive.writestr("test.json", json.dumps(advisory))
    monkeypatch.setattr(sys, "argv", [
        "sbom-sentinel", "extract-features", "--offline", "--sbom", str(sample),
        "--data-dir", str(tmp_path), "--project", "checkout-api",
    ])
    main()
    row, = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert row["project_id"] == "checkout-api" and row["advisory_id"] == "TEST-PYPI"
    assert row["feature_schema_version"] == 2 and "priority_label" not in row
    assert row["features"]["dependency_path_count"] == 1
    assert row["features"]["cvss_av_network"] is True
    assert row["features"]["cvss_ac_low"] is True
