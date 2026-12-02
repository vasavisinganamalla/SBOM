"""Train on reviewed finding rows and evaluate within contiguous scan groups."""
import json
from collections import defaultdict
from datetime import date
from pathlib import Path

from .analysis import rank
from .features import FEATURES, LEGACY_FEATURES, normalize_features


def groups(path):
    result = defaultdict(list)
    for line in Path(path).read_text().splitlines():
        if not line.strip():
            continue
        row = json.loads(line)
        if row.get("label_source") != "human_review" or type(row.get("priority_label")) is not int or not 0 <= row["priority_label"] <= 3:
            raise ValueError("Each row requires a human_review label from 0 through 3")
        date.fromisoformat(row["snapshot_date"])
        result[row["project_id"], row["scan_id"], row["snapshot_date"]].append(row)
    seen = set()
    for (project, scan, _), rows in result.items():
        if (project, scan) in seen or len({row["finding_id"] for row in rows}) != len(rows):
            raise ValueError("Duplicate finding ID or inconsistent scan dates")
        seen.add((project, scan))
    if not result:
        raise ValueError("No reviewed findings supplied")
    return result


def matrix(rows, features=FEATURES):
    import numpy as np

    normalized = [normalize_features(row["features"]) for row in rows]
    return np.asarray([[row[key] for key in features] for row in normalized],
                      dtype=np.float32).reshape(-1, len(features))


def train(labels, model):
    from xgboost import XGBRanker

    data = groups(labels)
    if not any(len({row["priority_label"] for row in group}) > 1 for group in data.values()):
        raise ValueError("At least one scan needs two different relevance labels")
    rows = [row for group in data.values() for row in group]
    ranker = XGBRanker(objective="rank:ndcg", n_estimators=150, learning_rate=0.05,
                       max_depth=4, random_state=42, tree_method="hist", n_jobs=2)
    ranker.fit(matrix(rows), [row["priority_label"] for row in rows],
               group=[len(group) for group in data.values()])
    booster = ranker.get_booster()
    booster.feature_names = list(FEATURES)
    booster.set_attr(training_projects=json.dumps(sorted({key[0] for key in data})),
                     last_training_date=max(key[2] for key in data))
    model.parent.mkdir(parents=True, exist_ok=True)
    booster.save_model(model)


def load(model):
    from xgboost import Booster

    if model is None or not model.is_file():
        raise ValueError("A trained XGBoost model is required")
    booster = Booster()
    booster.load_model(model)
    if booster.feature_names not in (list(FEATURES), list(LEGACY_FEATURES)):
        raise ValueError("Model features do not match the application schema")
    return booster


def predict(rows, model):
    from xgboost import DMatrix

    booster = load(model)
    if not rows:
        return []
    # Native TreeSHAP returns one additive contribution per feature plus the bias.
    features = booster.feature_names
    values = booster.predict(DMatrix(matrix(rows, features), feature_names=features), pred_contribs=True)
    return [(dict(zip(features, map(float, row[:-1]))), float(row[-1])) for row in values]


def evaluate(labels, model):
    from math import log2
    from statistics import mean
    from time import perf_counter

    from scipy.stats import kendalltau

    data = groups(labels)
    booster = load(model)
    training = set(json.loads(booster.attr("training_projects")))
    last_date = date.fromisoformat(booster.attr("last_training_date"))
    if any(key[0] in training or date.fromisoformat(key[2]) <= last_date for key in data):
        raise ValueError("Evaluation requires unseen projects and snapshots later than training")

    def dcg(values):
        return sum((2 ** label - 1) / log2(index + 2) for index, label in enumerate(values))

    results = {}
    for method in ("cvss", "baseline", "rank_sum", "ml"):
        started = perf_counter()
        scores = defaultdict(list)
        for group in data.values():
            rows = [{**row, "features": normalize_features(row["features"]),
                     "advisory_id": row["finding_id"], "component": {"ref": row["finding_id"]},
                     "known_exploited": row["features"].get("known_exploited")} for row in group]
            ordered = [row["priority_label"] for row in rank(rows, method, model)]
            ideal = sorted(ordered, reverse=True)
            relevant = [i for i, value in enumerate(ordered, 1) if value >= 2]
            if len(set(ordered)) > 1:
                agreement = kendalltau(range(len(ordered)), [-label for label in ordered])
                scores["kendall_tau_b"].append(float(agreement.statistic))
            scores["mrr"].append(1 / relevant[0] if relevant else 0)
            scores["map"].append(mean(j / i for j, i in enumerate(relevant, 1)) if relevant else 0)
            for k in (5, 10):
                hits = sum(i <= k for i in relevant)
                scores[f"ndcg@{k}"].append(dcg(ordered[:k]) / (dcg(ideal[:k]) or 1))
                scores[f"precision@{k}"].append(hits / min(k, len(ordered)))
                scores[f"recall@{k}"].append(hits / (len(relevant) or 1))
        results[method] = {key: mean(values) for key, values in scores.items()}
        results[method]["kendall_tau_b"] = results[method].get("kendall_tau_b")
        results[method]["kendall_tau_scan_groups"] = len(scores["kendall_tau_b"])
        results[method]["milliseconds_per_scan"] = 1000 * (perf_counter() - started) / len(data)
    return {"scan_groups": len(data), "metrics": results}
