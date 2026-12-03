"""Exercise model plumbing with synthetic fixtures, without claiming research accuracy."""
import json

import pytest

from sbom_sentinel.datasets import split_labels
from sbom_sentinel.ml import evaluate, predict, train


def test_training_evaluation_and_leakage_guard(tmp_path):
    pytest.importorskip("xgboost")
    pytest.importorskip("scipy")
    rows = []
    for project, day in (("training", "2025-01-01"), ("holdout", "2025-03-01")):
        for label in range(4):
            rows.append(dict(project_id=project, scan_id=project, finding_id=str(label), snapshot_date=day,
                             priority_label=label, label_source="human_review", features={"cvss": 2.5 * label}))
    labels = tmp_path / "fixture.jsonl"
    labels.write_text("".join(json.dumps(row) + "\n" for row in rows))
    output = tmp_path / "split"
    split_labels(labels, output, "2025-02-01", ["holdout"])
    model = tmp_path / "ranker.json"
    train(output / "training.jsonl", model)
    assert predict(rows[-2:], model)
    report = evaluate(output / "evaluation.jsonl", model)
    assert set(report["metrics"]) == {"cvss", "baseline", "rank_sum", "ml"}
    assert len(report["training_data_sha256"]) == len(report["evaluation_data_sha256"]) == 64
    with pytest.raises(ValueError, match="unseen projects"):
        evaluate(output / "training.jsonl", model)
