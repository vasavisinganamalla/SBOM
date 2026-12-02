from datetime import UTC, datetime
from urllib.error import HTTPError

import pytest

from sbom_sentinel import registry_health

DATE = datetime(2025, 1, 10, tzinfo=UTC)


def test_public_snapshot_keeps_release_time_and_sources(monkeypatch):
    def fetch(url):
        if "registry.npmjs.org" in url:
            assert url.endswith("%40scope%2Fpackage")
            return {"time": {"modified": "2025-01-10T00:00:00Z", "1.0.0": "2025-01-02T00:00:00Z"}}
        if "api.github.com" in url:
            return {"archived": False, "updated_at": "2025-01-09T00:00:00Z"}
        assert url == "https://api.scorecard.dev/projects/github.com/example/package"
        return {"score": 7.5, "date": "2025-01-03"}

    monkeypatch.setattr(registry_health, "read_json", fetch)
    key = "pkg:npm/%40scope/package@1.0.0"
    record = registry_health.snapshot_registry(key, "example/package", observed_at=DATE)[key]
    assert record["registry_version_present"] and record["days_since_last_release"] == 8
    assert record["releases_last_year"] == 1 and record["repository_archived"] is False
    assert record["scorecard_score"] == 7.5
    assert [entry["provider"] for entry in record["evidence"]] == ["npm", "GitHub", "OpenSSF Scorecard"]


def test_missing_scorecard_does_not_replace_unknown_with_zero(monkeypatch):
    def fetch(url):
        if "scorecard" in url:
            raise HTTPError(url, 404, "No public result", {}, None)
        return {}

    monkeypatch.setattr(registry_health, "read_json", fetch)
    key = "pkg:pypi/example@1.0"
    record = registry_health.snapshot_registry(key, "example/package", observed_at=DATE)[key]
    assert record["days_since_last_release"] is None
    assert record.get("scorecard_score") is None
    with pytest.raises(ValueError, match="owner/name"):
        registry_health.snapshot_registry(key, "example/../token", observed_at=DATE)
