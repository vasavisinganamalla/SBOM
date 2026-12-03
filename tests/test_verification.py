import json

from sbom_sentinel import verification


def sbom(*packages):
    return {"bomFormat": "CycloneDX", "components": [
        {"name": name, "purl": f"pkg:pypi/{name}@1.0"} for name in packages
    ]}


def test_compare_distinguishes_agreement_from_verified_evidence():
    result = verification.compare(sbom("both", "syft-only"), sbom("both", "verified"), sbom("verified", "missed"))
    states = {row["package"]: row["status"] for row in result["packages"]}
    assert states == {"both": "generator_agreement", "missed": "evidence_only",
                      "syft-only": "needs_review", "verified": "confirmed"}
    assert result["summary"]["trivy"]["evidence_matched"] == 1
    assert result["summary"]["trivy"]["evidence_missed"] == 1


def test_project_comparison_keeps_results_when_optional_tool_fails(tmp_path, monkeypatch):
    def generate(_, tool):
        if tool == "trivy":
            raise FileNotFoundError("Trivy unavailable")
        return sbom("example")
    monkeypatch.setattr(verification, "generate", generate)
    result = verification.compare_project(tmp_path)
    assert result["status"] == "partial"
    assert "trivy" in result["tool_errors"]


def test_benchmark_refuses_uncounted_negative_without_snapshot(tmp_path):
    import pytest
    from sbom_sentinel.benchmark import run_benchmark

    (tmp_path / "app.json").write_text(json.dumps(sbom("example")))
    manifest = tmp_path / "benchmark.json"
    manifest.write_text(json.dumps([{"sbom": "app.json", "expected": [],
                                     "expected_absent": [{"purl": "pkg:pypi/example@1.0", "advisory_id": "TEST"}]}]))
    with pytest.raises(ValueError, match="without advisory snapshot coverage"):
        run_benchmark(manifest, tmp_path)
