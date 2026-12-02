"""Standalone, escaped HTML reports for offline review."""
from html import escape


def display(value):
    return escape("Unknown" if value is None else str(value))


def investigation_html(report, reviews):
    project = display(report["project"])
    summary = report["summary"]
    sections = [
        '<!doctype html><html lang="en"><meta charset="utf-8">',
        f"<title>{project} | SBOM Sentinel</title>",
        "<style>body{font:1rem/1.6 system-ui;max-width:60rem;margin:2rem auto;padding:0 1rem;color:#162c42}"
        "article{border-top:1px solid #bccbd0;padding:.5rem 0}h2{font-size:1.15rem}</style>",
        f"<main><h1>{project} investigation report</h1>",
        f'<p>Scan {display(report["scan_id"])} · Ranker {display(report["ranking_method"])}</p>',
        f'<p>{summary["total_components"]} components · {summary["total_findings"]} findings · '
        f'{summary["urgent_findings"]} urgent</p>',
    ]
    for finding in report["investigation_queue"]:
        component = finding["component"]
        path = " → ".join(component["dependency_path"]) or None
        priority = reviews.get(finding["id"])
        review = "Awaiting review" if priority is None else f"Reviewed priority {priority}"
        sections.extend([
            f'<article><h2>#{finding["rank"]} {display(component["name"])} {display(component["version"])}</h2>',
            f'<p>{display(finding["advisory_id"])} · {display(finding["severity"])} · {display(review)}</p>',
            f'<p>{display(finding["recommended_action"])}</p><p>Dependency path · {display(path)}</p>',
            f'<p>Reachability · {display(finding["reachability"]["status"])}</p><h3>Evidence</h3><ul>',
        ])
        for item in finding["evidence"]:
            observed = (item.get("updated_at") or item.get("snapshot_downloaded_at")
                        or item.get("snapshot_imported_at") or item.get("snapshot_collected_at"))
            source = item.get("url") or item.get("source")
            sections.append(f'<li>{display(item.get("provider"))} · {display(observed)} · '
                            f'{display(source)}</li>')
        sections.append("</ul>")
        if finding.get("reason"):
            sections.append(f'<p>{display(finding["reason"])}</p>')
        for location in component.get("dependency_locations", []):
            sections.append(f"<p>Dependency location · <code>{display(location)}</code></p>")
        for site in finding["reachability"].get("symbol_evidence", []):
            sections.append(f'<p>Affected-symbol call site · <code>{display(site["file"])}:{display(site["line"])}</code></p>')
        sections.append("</article>")
    return "\n".join([*sections, "</main></html>"])
