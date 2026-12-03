import argparse
import json
from datetime import UTC, datetime
from pathlib import Path

from .analysis import METHODS, analyze, collect_findings
from .config import DEFAULT_DATA, DEFAULT_MODEL
from .context import repository_sbom
from .features import FEATURE_SCHEMA_VERSION
from .intelligence import sync
from .nvd import import_feed

def add_scan_inputs(command):
    inputs = command.add_mutually_exclusive_group(required=True)
    inputs.add_argument("--sbom", type=Path)
    inputs.add_argument("--repository", type=Path)
    command.add_argument("--source", type=Path)
    command.add_argument("--health", type=Path)
    command.add_argument("--project", default="Local project")
    command.add_argument("--data-dir", type=Path, default=DEFAULT_DATA)
    command.add_argument("--offline", action="store_true", help="Analysis always uses local snapshots")


def main():
    parser = argparse.ArgumentParser(prog="sbom-sentinel")
    sub = parser.add_subparsers(dest="command", required=True)
    worker_args = sub.add_parser("worker", help="Process queued dashboard scans")
    worker_args.add_argument("--once", action="store_true", help="Process at most one job and exit")
    sync_args = sub.add_parser("sync-data")
    sync_args.add_argument("--data-dir", type=Path, default=DEFAULT_DATA)
    compare_args = sub.add_parser("compare-sboms", help="Compare Syft and Trivy package inventories")
    compare_args.add_argument("--repository", type=Path, help="Run both generators on this local directory")
    compare_args.add_argument("--syft", type=Path, help="Previously generated Syft SBOM")
    compare_args.add_argument("--trivy", type=Path, help="Previously generated Trivy SBOM")
    compare_args.add_argument("--evidence", type=Path, help="Independent evidence in CycloneDX or SPDX JSON")
    inventory_args = sub.add_parser("project-inventory", help="Convert a ZIP or lockfile into a dependency SBOM")
    inventory_args.add_argument("--file", type=Path, required=True)
    benchmark_args = sub.add_parser("benchmark", help="Check detection against known expected findings")
    benchmark_args.add_argument("--manifest", type=Path, required=True)
    benchmark_args.add_argument("--data-dir", type=Path, default=DEFAULT_DATA)
    index_args = sub.add_parser("index-osv", help="Index local OSV ZIP snapshots for faster repeated scans")
    index_args.add_argument("--data-dir", type=Path, default=DEFAULT_DATA)
    nvd_args = sub.add_parser("import-nvd", help="Index a downloaded NVD CVE 2.0 feed")
    nvd_args.add_argument("--feed", type=Path, required=True)
    nvd_args.add_argument("--data-dir", type=Path, default=DEFAULT_DATA)
    health_args = sub.add_parser("snapshot-health", help="Collect package health from local Git history")
    health_args.add_argument("--repository", type=Path, required=True)
    health_args.add_argument("--purl", required=True)
    registry_args = sub.add_parser("snapshot-registry", help="Collect public package-health metadata")
    registry_args.add_argument("--purl", required=True)
    registry_args.add_argument("--github", help="Verified public repository as owner/name")
    registry_args.add_argument("--local-repository", type=Path)
    analyze_args = sub.add_parser("analyze")
    add_scan_inputs(analyze_args)
    analyze_args.add_argument("--ranker", choices=METHODS, default="baseline")
    analyze_args.add_argument("--model", type=Path, default=DEFAULT_MODEL)
    feature_args = sub.add_parser("extract-features", help="Write unranked, unlabeled JSONL feature rows")
    add_scan_inputs(feature_args)
    split_args = sub.add_parser("split-labels", help="Prepare project-separated training and evaluation files")
    split_args.add_argument("--labels", type=Path, required=True)
    split_args.add_argument("--output-dir", type=Path, required=True)
    split_args.add_argument("--cutoff", required=True, help="Last accepted training date (YYYY-MM-DD)")
    split_args.add_argument("--evaluation-project", action="append", required=True, help="Held-out project ID")
    for command in ("train", "evaluate"):
        model_args = sub.add_parser(command)
        model_args.add_argument("--labels", type=Path, required=True)
        model_args.add_argument("--model", type=Path, default=DEFAULT_MODEL)
    args = parser.parse_args()
    try:
        if args.command == "worker":
            from .workers.scan_worker import run

            run(args.once)
        elif args.command == "sync-data":
            sync(args.data_dir)
        elif args.command == "compare-sboms":
            from .verification import compare, compare_project, read_document

            if args.repository and (args.syft or args.trivy):
                raise ValueError("Use a repository or saved generator SBOMs")
            evidence = read_document(args.evidence) if args.evidence else None
            result = (compare_project(args.repository, evidence) if args.repository else
                      compare(read_document(args.syft) if args.syft else None,
                              read_document(args.trivy) if args.trivy else None, evidence))
            print(json.dumps(result, indent=2))
        elif args.command == "project-inventory":
            from .ingestion import MAX_UPLOAD
            from .project_upload import project_document

            with args.file.open("rb") as stream:
                raw = stream.read(MAX_UPLOAD + 1)
            if len(raw) > MAX_UPLOAD:
                raise ValueError("Project upload exceeds 20 MiB")
            _, document = project_document(raw, args.file.name)
            document.pop("_sentinel_source_scan", None)
            print(json.dumps(document, indent=2))
        elif args.command == "benchmark":
            from .benchmark import run_benchmark

            outcome = run_benchmark(args.manifest, args.data_dir)
            print(json.dumps(outcome, indent=2))
            if outcome["detected"] < outcome["expected"] or outcome["known_false_positives"]:
                parser.exit(1, "The benchmark found missed findings or known false positives.\n")
        elif args.command == "index-osv":
            from .osv_index import build_index

            print(json.dumps(build_index(args.data_dir), indent=2))
        elif args.command == "import-nvd":
            print(f"Read {import_feed(args.data_dir, args.feed)} CVE records")
        elif args.command == "snapshot-health":
            from .package_health import snapshot

            print(json.dumps(snapshot(args.repository, args.purl), indent=2))
        elif args.command == "snapshot-registry":
            from .registry_health import snapshot_registry

            print(json.dumps(snapshot_registry(args.purl, args.github, args.local_repository), indent=2))
        elif args.command in {"analyze", "extract-features"}:
            document = json.loads(args.sbom.read_bytes()) if args.sbom else repository_sbom(args.repository)
            health = json.loads(args.health.read_bytes()) if args.health else None
            source = args.source or args.repository
            if args.command == "analyze":
                report = analyze(document, args.data_dir, args.project, args.ranker, args.model, health, source)
                print(json.dumps(report, indent=2))
            else:
                scan_id, _, _, _, findings, snapshots = collect_findings(document, args.data_dir, health, source)
                if not any(name.endswith(".zip") for name in snapshots):
                    parser.exit(1, "No local OSV snapshots. Run sync-data before extracting features.\n")
                date = datetime.now(UTC).date().isoformat()
                for finding in findings:
                    component = finding["component"]
                    print(json.dumps({
                        "project_id": args.project, "scan_id": scan_id, "finding_id": finding["id"],
                        "snapshot_date": date, "advisory_id": finding["advisory_id"],
                        "package": component["package"], "version": component["version"],
                        "purl": component["purl"], "ecosystem": component["ecosystem"],
                        "feature_schema_version": FEATURE_SCHEMA_VERSION, "features": finding["features"],
                    }, allow_nan=False))
        elif args.command == "split-labels":
            from .datasets import split_labels

            print(json.dumps(split_labels(args.labels, args.output_dir, args.cutoff, args.evaluation_project), indent=2))
        else:
            from .ml import evaluate, train

            if args.command == "train":
                train(args.labels, args.model)
            else:
                print(json.dumps(evaluate(args.labels, args.model), indent=2))
    except (ValueError, OSError, RuntimeError) as error:
        parser.exit(1, f"{error}\n")
