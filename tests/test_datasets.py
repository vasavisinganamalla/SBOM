import json

import pytest

from sbom_sentinel.datasets import groups, split_labels


def write_labels(path, scans):
    rows = []
    for project, scan, snapshot in scans:
        for label in (0, 3):
            rows.append({
                "project_id": project, "scan_id": scan, "snapshot_date": snapshot,
                "finding_id": str(label), "priority_label": label, "label_source": "human_review",
                "features": {"cvss": label},
            })
    path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")


def test_split_keeps_complete_scans_and_excludes_leakage(tmp_path):
    labels = tmp_path / "labels.jsonl"
    write_labels(labels, [
        ("one", "train", "2025-01-01"), ("one", "future", "2025-03-01"),
        ("two", "past", "2025-01-01"), ("two", "eval", "2025-03-01"),
    ])
    output = tmp_path / "split"
    result = split_labels(labels, output, "2025-02-01", ["two"])
    training = groups(output / "training.jsonl")
    evaluation = groups(output / "evaluation.jsonl")
    assert list(training) == [("one", "train", "2025-01-01")]
    assert list(evaluation) == [("two", "eval", "2025-03-01")]
    assert result["excluded_rows"] == 4
    assert len(result["training"]["sha256"]) == 64
    assert json.loads((output / "split.json").read_text()) == result


def test_split_rejects_unknown_projects_before_writing(tmp_path):
    labels = tmp_path / "labels.jsonl"
    write_labels(labels, [("one", "train", "2025-01-01")])
    with pytest.raises(ValueError, match="Unknown held-out project IDs"):
        split_labels(labels, tmp_path / "split", "2025-02-01", ["missing"])
    assert not (tmp_path / "split").exists()
