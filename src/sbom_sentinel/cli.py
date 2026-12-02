import argparse
import json
from pathlib import Path

from .analysis import METHODS, analyze
from .context import repository_sbom
from .intelligence import sync

DEFAULT_DATA = Path("data/cache")
DEFAULT_MODEL = Path("artifacts/models/ranker.json")


def main():
    parser = argparse.ArgumentParser(prog="sbom-sentinel")
    sub = parser.add_subparsers(dest="command", required=True)
    sync_args = sub.add_parser("sync-data")
    sync_args.add_argument("--data-dir", type=Path, default=DEFAULT_DATA)
    health_args = sub.add_parser("snapshot-health", help="Collect package health from local Git history")
    health_args.add_argument("--repository", type=Path, required=True)
    health_args.add_argument("--purl", required=True)
    analyze_args = sub.add_parser("analyze")
    inputs = analyze_args.add_mutually_exclusive_group(required=True)
    inputs.add_argument("--sbom", type=Path)
    inputs.add_argument("--repository", type=Path)
    analyze_args.add_argument("--source", type=Path)
    analyze_args.add_argument("--health", type=Path)
    analyze_args.add_argument("--project", default="Local project")
    analyze_args.add_argument("--data-dir", type=Path, default=DEFAULT_DATA)
    analyze_args.add_argument("--ranker", choices=METHODS, default="baseline")
    analyze_args.add_argument("--offline", action="store_true", help="Analysis always uses local snapshots")
    analyze_args.add_argument("--model", type=Path, default=DEFAULT_MODEL)
    for command in ("train", "evaluate"):
        model_args = sub.add_parser(command)
        model_args.add_argument("--labels", type=Path, required=True)
        model_args.add_argument("--model", type=Path, default=DEFAULT_MODEL)
    args = parser.parse_args()
    try:
        if args.command == "sync-data":
            sync(args.data_dir)
        elif args.command == "snapshot-health":
            from .package_health import snapshot

            print(json.dumps(snapshot(args.repository, args.purl), indent=2))
        elif args.command == "analyze":
            document = json.loads(args.sbom.read_bytes()) if args.sbom else repository_sbom(args.repository)
            health = json.loads(args.health.read_bytes()) if args.health else None
            report = analyze(document, args.data_dir, args.project, args.ranker, args.model, health,
                             args.source or args.repository)
            print(json.dumps(report, indent=2))
        else:
            from .ml import evaluate, train

            if args.command == "train":
                train(args.labels, args.model)
            else:
                print(json.dumps(evaluate(args.labels, args.model), indent=2))
    except (ValueError, OSError, RuntimeError) as error:
        parser.exit(1, f"{error}\n")
