from sbom_sentinel.analysis import rank
from sbom_sentinel.features import normalize_features
from sbom_sentinel.ranking.baseline import baseline_contributions


def test_baseline_uses_all_observed_contributions():
    features = normalize_features({
        "cvss": 10, "epss": 1, "known_exploited": True, "dependency_depth": 1,
        "reachability_verified_reachable": True, "repository_archived": True,
        "remediation_difficulty": 1,
    })
    assert sum(baseline_contributions(features).values()) == 100
    assert features["package_health_risk"] == 1


def test_kev_review_precedes_higher_numeric_score():
    def finding(identifier, features):
        normalized = normalize_features(features)
        return {"advisory_id": identifier, "component": {"ref": identifier},
                "known_exploited": normalized["known_exploited"], "features": normalized}

    ordinary = finding("NON-KEV", {
        "cvss": 10, "epss": 1, "reachability_potentially_reachable": True,
        "scorecard_score": 1, "dependency_depth": 2, "known_exploited": False,
    })
    kev = finding("KEV", {"known_exploited": True})
    first, second = rank([ordinary, kev])
    assert first["advisory_id"] == "KEV" and first["urgent"]
    assert first["priority_score"] < second["priority_score"]
    assert second["explanation"]["Reachability"] == 10
    assert second["explanation"]["Remediation difficulty"] == 0
    assert second["features"]["remediation_difficulty_missing"]
