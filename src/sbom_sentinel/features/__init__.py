"""Versioned normalization shared by scans and ranking experiments."""
from math import isfinite

FEATURE_SCHEMA_VERSION = 2
LEGACY_FEATURES = (
    "cvss", "epss", "epss_percentile", "known_exploited", "dependency_depth",
    "is_direct_dependency", "fix_available", "contributors", "days_since_last_commit",
    "commits_last_90_days", "repository_archived", "lines_of_code", "scorecard_score",
)
REACHABILITY_STATES = ("verified_reachable", "potentially_reachable", "not_detected", "unknown")
REACHABILITY_FEATURES = tuple(f"reachability_{state}" for state in REACHABILITY_STATES)
CVSS_CATEGORIES = {
    "AV": {"N": "network", "A": "adjacent", "L": "local", "P": "physical"},
    "AC": {"L": "low", "M": "medium", "H": "high"},
}
CVSS_FEATURES = tuple(f"cvss_{metric.lower()}_{label}" for metric, values in CVSS_CATEGORIES.items()
                      for label in values.values())
SOURCE_FIELDS = {
    "security": ("cvss", "epss", "epss_percentile", "known_exploited", "evidence_confidence"),
    "dependency": ("dependency_depth", "is_direct_dependency", "dependency_path_count",
                   "dependency_path_count_capped"),
    "health": ("contributors", "days_since_last_commit", "commits_last_90_days",
               "repository_archived", "lines_of_code", "scorecard_score",
               "days_since_last_release", "releases_last_year", "package_health_risk", "remediation_difficulty"),
}
NUMERIC_FEATURES_V1 = (*LEGACY_FEATURES, "evidence_confidence", "dependency_path_count",
                       "dependency_path_count_capped", "days_since_last_release",
                       "releases_last_year", "code_per_contributor", "reachability_confidence")
FEATURES_V1 = (*NUMERIC_FEATURES_V1, *REACHABILITY_FEATURES, *CVSS_FEATURES,
               *(f"{name}_missing" for name in NUMERIC_FEATURES_V1))
POLICY_FEATURES = ("package_health_risk", "remediation_difficulty")
NUMERIC_FEATURES = (*NUMERIC_FEATURES_V1, *POLICY_FEATURES)
FEATURES = (*FEATURES_V1, *POLICY_FEATURES, *(f"{name}_missing" for name in POLICY_FEATURES))
FLAGS = {"known_exploited", "is_direct_dependency", "fix_available",
         "repository_archived", "dependency_path_count_capped"}
BOUNDED = {"cvss": 10, "epss": 1, "epss_percentile": 1, "scorecard_score": 10,
           "evidence_confidence": 1, "reachability_confidence": 1,
           "package_health_risk": 1, "remediation_difficulty": 1}


def normalize_feature(name, value):
    if name in FLAGS or name in REACHABILITY_FEATURES or name in CVSS_FEATURES:
        return bool(value) if type(value) in (bool, int, float) and value in (0, 1) else None
    # Limit magnitudes to integers that can safely round-trip through a JSON frontend.
    if type(value) in (int, float) and 0 <= value <= BOUNDED.get(name, 2**53 - 1) and isfinite(value):
        return value
    return None


def normalize_features(values):
    row = {name: normalize_feature(name, values.get(name)) for name in NUMERIC_FEATURES}
    row.update((name, normalize_feature(name, values.get(name))) for name in REACHABILITY_FEATURES)
    row.update((name, normalize_feature(name, values.get(name))) for name in CVSS_FEATURES)
    if row["package_health_risk"] is None:
        observed = []
        if row["repository_archived"] is True:
            observed.append(1.0)
        if row["scorecard_score"] is not None:
            observed.append(1 - row["scorecard_score"] / 10)
        if row["days_since_last_commit"] is not None:
            observed.append(min(1, row["days_since_last_commit"] / 365))
        row["package_health_risk"] = max(observed, default=None)
    row.update((f"{name}_missing", row[name] is None) for name in NUMERIC_FEATURES)
    return {name: row[name] for name in FEATURES}


def build_features(finding):
    sources = {"security": finding, "dependency": finding["component"],
               "health": finding["package_health"]}
    values = {name: sources[source].get(name) for source, fields in SOURCE_FIELDS.items() for name in fields}
    reachability = finding["reachability"]
    values["fix_available"] = True if finding["fixed_versions"] else None
    values["reachability_confidence"] = reachability.get("confidence")
    values.update((f"reachability_{state}", state == reachability["status"])
                  for state in REACHABILITY_STATES)
    vector = finding.get("cvss_vector") or ""
    metrics = dict(part.split(":", 1) for part in vector.strip("()").split("/") if ":" in part)
    for metric, categories in CVSS_CATEGORIES.items():
        observed = metrics.get(metric)
        for code, label in categories.items():
            values[f"cvss_{metric.lower()}_{label}"] = observed == code if observed in categories else None
    contributors = normalize_feature("contributors", values["contributors"])
    lines = normalize_feature("lines_of_code", values["lines_of_code"])
    values["code_per_contributor"] = lines / contributors if contributors and lines is not None else None
    return normalize_features(values)
