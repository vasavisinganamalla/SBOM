"""Assemble evidence, modeling features, and the investigation queue."""
from hashlib import sha256
from uuid import uuid4

from .context import javascript_imports, python_imports
from .features import FEATURE_SCHEMA_VERSION, build_features, normalize_features
from .ingestion import ingest
from .intelligence import match
from .ranking.baseline import BASELINE_VERSION, URGENT_THRESHOLD, baseline_contributions
from .reachability import javascript_calls, python_calls
from .source_scan import RULES

METHODS = ("baseline", "cvss", "rank_sum", "ml")
RANKING_VERSIONS = dict.fromkeys(METHODS, "0.1.0") | {"baseline": BASELINE_VERSION}


def rank(findings, method="baseline", model_path=None):
    if method not in METHODS:
        raise ValueError("Unknown ranking method")
    if method == "ml":
        from .ml import predict

        predictions = predict(findings, model_path)
    else:
        predictions = []
    if method == "rank_sum":
        # Percentile ranks within this scan; mean tied positions share a rank.
        fields = {"contributors": -1, "days_since_last_commit": 1, "commits_last_90_days": -1,
                  "repository_archived": 1, "lines_of_code": 1}
        distributions = {key: sorted(direction * f["features"][key] for f in findings
                                     if f["features"][key] is not None)
                         for key, direction in fields.items()}
    for index, item in enumerate(findings):
        f = item["features"]
        contributions = {}
        bias = None
        if method == "baseline":
            contributions = baseline_contributions(f)
        elif method == "cvss":
            contributions = {"CVSS severity": f["cvss"] or 0}
        elif method == "rank_sum":
            contributions = {}
            for key, direction in fields.items():
                if f[key] is None:
                    continue
                values = distributions[key]
                value = direction * f[key]
                contributions[key] = 100 * (sum(v < value for v in values)
                                            + sum(v == value for v in values) / 2) / len(values)
        elif method == "ml":
            contributions, bias = predictions[index]
        score = sum(contributions.values()) + (bias or 0)
        if method == "rank_sum" and contributions:
            score /= len(contributions)
            contributions = {key: value / len(contributions) for key, value in contributions.items()}
        urgent = f["known_exploited"] is True or (method == "baseline" and score >= URGENT_THRESHOLD)
        item.update(priority_score=round(score, 4), urgent=urgent, requires_human_review=True,
                    explanation=contributions, explanation_base_value=bias,
                    recommended_action=("Investigate now" if urgent else "Verify exposure"))
    findings.sort(key=lambda f: (-int(f["known_exploited"] is True), -f["priority_score"],
                                 f["advisory_id"], f["component"]["ref"]))
    for position, item in enumerate(findings, 1):
        item["rank"] = position
    return findings


def compare_rankings(findings, model_path):
    """Compare methods on the evidence persisted with a completed scan."""
    comparison = {item["id"]: {} for item in findings}
    dependencies = [{**item, "features": normalize_features(item.get("features") or {})}
                    for item in findings if item.get("finding_type") != "source"]
    model_error = None
    for method in METHODS:
        for item in findings:
            if item.get("finding_type") == "source":
                comparison[item["id"]][method] = (
                    {"score": item["priority_score"], "explanation": item["explanation"]}
                    if method == "baseline" else {"reason": "Source rule only"})
        if not dependencies:
            continue
        try:
            rows = rank([item.copy() for item in dependencies], method, model_path)
        except (ValueError, ImportError, OSError, RuntimeError) as error:
            if method != "ml":
                raise
            model_error = str(error) if isinstance(error, ValueError) else "XGBoost could not load locally"
            for item in dependencies:
                comparison[item["id"]][method] = {"reason": model_error}
            continue
        for item in rows:
            if method == "cvss" and item["features"]["cvss"] is None:
                score = {"reason": "No CVSS rating recorded"}
            elif method == "rank_sum" and not item["explanation"]:
                score = {"reason": "No repository maintenance evidence recorded"}
            else:
                score = {"score": item["priority_score"], "explanation": item["explanation"],
                         "base_value": item["explanation_base_value"]}
            comparison[item["id"]][method] = score
    return comparison, model_error


def collect_findings(document, directory, health=None, source=None):
    if health is not None and not isinstance(health, dict):
        raise ValueError("Package health must be a JSON object keyed by package URL")
    format_, inventory, graph = ingest(document)
    findings, coverage = match(directory, inventory)
    python_evidence = python_imports(source) if source else {}
    npm_evidence = javascript_imports(source) if source else {}
    scan_id = uuid4().hex
    symbols = {"PyPI": set(), "npm": set()}
    mapped_symbols = []
    for item in findings:
        row = item["component"]
        item["id"] = sha256(f'{scan_id}:{row["ref"]}:{item["advisory_id"]}'.encode()).hexdigest()[:24]
        item["reachability"] = {"status": "unknown", "confidence": None}
        health_record = (health or {}).get(row["purl"], {})
        if not isinstance(health_record, dict):
            raise ValueError("Each package health entry must be a JSON object")
        item["package_health"] = health_record
        health_evidence = health_record.get("evidence")
        if isinstance(health_evidence, dict):
            item["evidence"].append(health_evidence)
        elif isinstance(health_evidence, list):
            item["evidence"].extend(entry for entry in health_evidence if isinstance(entry, dict))
        module = health_record.get("python_import_name")
        references = []
        if row["ecosystem"] == "PyPI" and isinstance(module, str):
            references = python_evidence.get(module, [])
        elif row["ecosystem"] == "npm":
            references = npm_evidence.get(row["package"].lower(), [])
        if references:
            item["reachability"] = {"status": "potentially_reachable", "confidence": None,
                                    "evidence": references}
        symbol_map = health_record.get("advisory_symbols", {})
        matched_symbols = set()
        if isinstance(symbol_map, dict):
            for advisory in item["aliases"]:
                configured = symbol_map.get(advisory)
                if isinstance(configured, list):
                    matched_symbols.update(symbol for symbol in configured if isinstance(symbol, str))
        mapped_symbols.append(matched_symbols)
        symbols[row["ecosystem"]].update(matched_symbols)
    calls = {
        "PyPI": python_calls(source, symbols["PyPI"]) if source else {},
        "npm": javascript_calls(source, symbols["npm"]) if source else {},
    }
    for item, matched_symbols in zip(findings, mapped_symbols, strict=True):
        ecosystem = item["component"]["ecosystem"]
        call_sites = [site for symbol in sorted(matched_symbols) for site in calls[ecosystem].get(symbol, [])]
        if call_sites:
            item["reachability"].update(status="potentially_reachable", symbol_evidence=call_sites)
        item["features"] = build_features(item)
        score = item["cvss"]
        item["severity"] = ("UNKNOWN" if score is None else "CRITICAL" if score >= 9 else
                            "HIGH" if score >= 7 else "MEDIUM" if score >= 4 else
                            "LOW" if score else "NONE")
    return scan_id, format_, inventory, graph, findings, coverage


def analyze(document, directory, project="Local project", method="baseline", model_path=None,
            health=None, source=None):
    scan_id, format_, inventory, graph, findings, coverage = collect_findings(document, directory, health, source)
    rank(findings, method, model_path)
    source_scan = document.get("_sentinel_source_scan", {})
    for site in source_scan.get("findings", []):
        title, reason, severity, score = RULES[site["rule"]]
        location = f'{site["file"]}:{site["line"]}:{site["column"]}'
        identifier = sha256(f'{scan_id}:{location}:{site["rule"]}'.encode()).hexdigest()[:24]
        findings.append({
            "id": identifier, "advisory_id": site["rule"], "aliases": [], "finding_type": "source",
            "reason": reason, "severity": severity, "priority_score": score, "urgent": True,
            "known_exploited": None, "reachability": {"status": "unknown", "confidence": None},
            "component": {"ref": location, "name": title, "version": None, "purl": None,
                          "dependency_depth": None, "dependency_path": [], "dependency_locations": [location]},
            "recommended_action": "Review source", "requires_human_review": True,
            "explanation": {"Static rule priority": score}, "explanation_base_value": None,
            "evidence": [{"provider": "Local static source scan", "id": site["rule"]}],
            "fixed_versions": [], "package_health": {}, "features": {},
        })
    if method == "baseline":
        findings.sort(key=lambda finding: (finding["known_exploited"] is not True, -finding["priority_score"]))
    for position, finding in enumerate(findings, 1):
        finding["rank"] = position
    checked = sum(bool(c["version"]) and f'{c["ecosystem"]}.zip' in coverage for c in inventory)
    parse_errors = source_scan.get("parse_errors", [])
    scope = "complete_for_inventory" if inventory and checked == len(inventory) and not parse_errors else "partial"
    if not inventory and not source_scan.get("files_scanned"):
        scope = "no_coverage"
    return {"project": project, "scan_id": scan_id, "demo_mode": False, "sbom_format": format_,
            "ranking_method": method, "ranking_version": RANKING_VERSIONS[method], "sources": coverage,
            "feature_schema_version": FEATURE_SCHEMA_VERSION,
            "coverage_status": scope,
            "source_scan": {"files_scanned": source_scan.get("files_scanned", 0),
                            "parse_errors": source_scan.get("parse_errors", [])},
            "summary": {"total_components": len(inventory), "total_findings": len(findings),
                        "urgent_findings": sum(f["urgent"] for f in findings),
                        "components_with_osv_coverage": checked},
            "components": inventory, "graph": graph, "investigation_queue": findings}
