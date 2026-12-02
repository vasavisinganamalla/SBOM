"""Exports for completed investigation queues."""
import csv
import io
import json


def spreadsheet_cell(value):
    if isinstance(value, str) and (
        value.startswith(("\t", "\r", "\n"))
        or value.lstrip().startswith(("=", "+", "-", "@", "＝", "＋", "－", "＠"))
    ):
        return "'" + value
    return value


def investigation_csv(report):
    output = io.StringIO(newline="")
    writer = csv.writer(output)
    writer.writerow((
        "scan_id", "project", "ranking_method", "rank", "package", "version", "purl",
        "advisory_id", "severity", "priority_score", "known_exploited", "reachability",
        "dependency_depth", "dependency_path", "fixed_versions", "action", "evidence",
        "dependency_locations", "affected_symbol_call_sites", "finding_type", "reason",
    ))
    for finding in report["investigation_queue"]:
        component = finding["component"]
        cells = (
            report["scan_id"], report["project"], report["ranking_method"], finding["rank"],
            component["name"], component["version"], component["purl"], finding["advisory_id"],
            finding["severity"], finding["priority_score"], finding["known_exploited"],
            finding["reachability"]["status"], component["dependency_depth"],
            json.dumps(component["dependency_path"], ensure_ascii=False),
            json.dumps(finding["fixed_versions"], ensure_ascii=False),
            finding["recommended_action"], json.dumps(finding["evidence"], ensure_ascii=False),
            json.dumps(component.get("dependency_locations", []), ensure_ascii=False),
            json.dumps(finding["reachability"].get("symbol_evidence", []), ensure_ascii=False),
            finding.get("finding_type", "dependency"), finding.get("reason"),
        )
        writer.writerow(map(spreadsheet_cell, cells))
    return output.getvalue()
