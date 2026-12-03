"""Train a local XGBoost workflow demonstration with fictional labels."""
import json
from pathlib import Path
from random import Random
from tempfile import TemporaryDirectory

from .config import DEMO_EVALUATION, DEMO_MODEL
from .ml import evaluate, train


def main():
    random = Random(42)
    with TemporaryDirectory() as directory:
        def write_labels(name, group_count, snapshot):
            path = Path(directory) / f"{name}.jsonl"
            with path.open("w", encoding="utf-8") as stream:
                for group in range(group_count):
                    project = f"demo-{name}-{group}"
                    for index in range(12):
                        cvss = random.uniform(1, 10)
                        epss = random.random()
                        exploited = random.random() < 0.12
                        depth = random.randint(1, 5)
                        label = (3 if exploited else 2 if cvss > 7 and depth <= 2
                                 else 1 if cvss > 5 or epss > 0.65 else 0)
                        row = {"project_id": project, "scan_id": project, "finding_id": str(index),
                               "snapshot_date": snapshot, "priority_label": label,
                               "label_source": "synthetic_demo",
                               "features": {"cvss": cvss, "epss": epss,
                                            "known_exploited": exploited, "dependency_depth": depth}}
                        stream.write(json.dumps(row) + "\n")
            return path

        training = write_labels("training", 24, "2025-01-01")
        evaluation = write_labels("evaluation", 6, "2025-02-01")
        train(training, DEMO_MODEL, label_source="synthetic_demo")
        report = evaluate(evaluation, DEMO_MODEL, label_source="synthetic_demo")
        DEMO_EVALUATION.parent.mkdir(parents=True, exist_ok=True)
        DEMO_EVALUATION.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"Saved demo model to {DEMO_MODEL} and evaluation to {DEMO_EVALUATION}")


if __name__ == "__main__":
    main()
