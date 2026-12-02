"""Explainable 100-point investigation policy."""
BASELINE_VERSION = "0.2.0"
URGENT_THRESHOLD = 70


def baseline_contributions(features):
    depth = features["dependency_depth"]
    reachability = 0
    if features.get("reachability_verified_reachable") is True:
        reachability = 20
    elif features.get("reachability_potentially_reachable") is True:
        reachability = 10
    return {
        "CVSS severity": 2.5 * (features["cvss"] or 0),
        "EPSS probability": 20 * (features["epss"] or 0),
        "CISA KEV": 20 * bool(features["known_exploited"]),
        "Reachability": reachability,
        "Dependency exposure": 5 / max(depth, 1) if depth is not None else 0,
        "Package health risk": 5 * (features.get("package_health_risk") or 0),
        "Remediation difficulty": 5 * (features.get("remediation_difficulty") or 0),
    }
