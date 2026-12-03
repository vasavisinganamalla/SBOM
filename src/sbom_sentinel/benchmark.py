"""Measure advisory recall against explicit expected findings."""
import json
from pathlib import Path

from .analysis import analyze
from .verification import read_document


def run_benchmark(manifest, cache):
    cases = json.loads(manifest.read_bytes())
    if not isinstance(cases, list) or not cases:
        raise ValueError("Provide a nonempty list of benchmark cases")
    results = []
    for case in cases:
        expected = {(item["purl"], item["advisory_id"]) for item in case["expected"]}
        absent = {(item["purl"], item["advisory_id"]) for item in case.get("expected_absent", [])}
        if not (expected or absent) or expected & absent:
            raise ValueError("Each case needs distinct expected or expected-absent findings")
        path = Path(case["sbom"])
        report = analyze(read_document(manifest.parent / path), cache)
        covered = {item["purl"] for item in report["components"]
                   if item["version"] and f'{item["ecosystem"]}.zip' in report["sources"]}
        if any(purl not in covered for purl, _ in expected | absent):
            raise ValueError(f"{path} has expected packages without advisory snapshot coverage")
        actual = {}
        for finding in report["investigation_queue"]:
            if finding.get("finding_type") != "source":
                key = finding["component"]["purl"], finding["advisory_id"]
                actual[key] = set(finding["aliases"]) | {finding["advisory_id"]}
        hits = {(purl, advisory) for purl, advisory in expected
                if any(purl == target and advisory in aliases for (target, _), aliases in actual.items())}
        false_positives = {(purl, advisory) for purl, advisory in absent
                           if any(purl == target and advisory in aliases for (target, _), aliases in actual.items())}
        additional = [(purl, advisory) for (purl, advisory), aliases in actual.items()
                      if not any((purl, alias) in expected for alias in aliases)]
        results.append({
            "sbom": str(path), "expected": len(expected), "detected": len(hits),
            "missing": sorted(expected - hits), "additional_findings_to_review": sorted(additional),
            "known_false_positives": sorted(false_positives),
            "components_with_osv_coverage": report["summary"]["components_with_osv_coverage"],
        })
    expected_total = sum(result["expected"] for result in results)
    detected_total = sum(result["detected"] for result in results)
    return {"expected": expected_total, "detected": detected_total,
            "recall": detected_total / expected_total if expected_total else None,
            "known_false_positives": sum(len(result["known_false_positives"]) for result in results),
            "cases": results}
