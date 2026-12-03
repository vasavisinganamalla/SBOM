"""Read reviewed findings and prepare project-separated temporal datasets."""
import json
from collections import defaultdict
from datetime import date
from hashlib import file_digest
from pathlib import Path


def iso_day(value):
    parsed = date.fromisoformat(value)
    if parsed.isoformat() != value:
        raise ValueError("Expected a date in YYYY-MM-DD format")
    return parsed


def groups(path, label_source="human_review"):
    result = defaultdict(list)
    seen = set()
    with Path(path).open(encoding="utf-8") as stream:
        for line_number, line in enumerate(stream, 1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
                if not isinstance(row, dict):
                    raise ValueError("Expected a reviewed finding object")
                label = row.get("priority_label")
                if row.get("label_source") != label_source or type(label) is not int or not 0 <= label <= 3:
                    raise ValueError(f"Each row requires a {label_source} label from 0 through 3")
                project, scan, finding = (row[field] for field in ("project_id", "scan_id", "finding_id"))
                if any(not isinstance(value, str) or not value.strip() for value in (project, scan, finding)):
                    raise ValueError("Project, scan, and finding IDs must be nonempty strings")
                snapshot = row["snapshot_date"]
                iso_day(snapshot)
                if not isinstance(row["features"], dict):
                    raise ValueError("Expected a feature object")
                identity = project, scan, finding
                if identity in seen:
                    raise ValueError("Duplicate finding ID within a scan")
                seen.add(identity)
                result[project, scan, snapshot].append(row)
            except (ValueError, KeyError, TypeError) as error:
                raise ValueError(f"{path}:{line_number}: {error}") from error
    dates_by_scan = {(project, scan) for project, scan, _ in result}
    if len(dates_by_scan) != len(result):
        raise ValueError("Inconsistent snapshot dates for the same scan")
    if not result:
        raise ValueError("No reviewed findings supplied")
    return result


def split_labels(labels, output_dir, cutoff, evaluation_projects):
    iso_day(cutoff)
    data = groups(labels)
    held_out = set(evaluation_projects)
    unknown = held_out - {key[0] for key in data}
    if unknown:
        raise ValueError("Unknown held-out project IDs: " + ", ".join(sorted(unknown)))
    training, evaluation = [], []
    excluded = 0
    for (project, scan, snapshot), rows in sorted(data.items()):
        if project in held_out and snapshot > cutoff:
            evaluation.append(rows)
        elif project not in held_out and snapshot <= cutoff:
            training.append(rows)
        else:
            excluded += len(rows)
    if not training or not evaluation:
        raise ValueError("The split requires training and evaluation findings")
    if not any(len({row["priority_label"] for row in scan}) > 1 for scan in training):
        raise ValueError("At least one training scan needs two different review priorities")
    if not any(len({row["priority_label"] for row in scan}) > 1 for scan in evaluation):
        raise ValueError("At least one evaluation scan needs two different review priorities")

    output_dir.mkdir(parents=True, exist_ok=False)
    manifest = {
        "cutoff": cutoff, "evaluation_projects": sorted(held_out),
        "excluded_rows": excluded,
        "training": {"rows": sum(map(len, training)), "scan_groups": len(training)},
        "evaluation": {"rows": sum(map(len, evaluation)), "scan_groups": len(evaluation)},
    }
    for name, scans in (("training", training), ("evaluation", evaluation)):
        path = output_dir / f"{name}.jsonl"
        with path.open("w", encoding="utf-8", newline="\n") as stream:
            for rows in scans:
                for row in sorted(rows, key=lambda entry: entry["finding_id"]):
                    stream.write(json.dumps(row) + "\n")
        with path.open("rb") as stream:
            manifest[name]["sha256"] = file_digest(stream, "sha256").hexdigest()
    (output_dir / "split.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest
