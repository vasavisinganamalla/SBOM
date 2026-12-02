# SBOM Sentinel

**Know what to fix first.**

SBOM Sentinel is a local-first vulnerability prioritization tool. It joins CycloneDX or SPDX inventories with publisher advisory snapshots and project dependency paths, then presents an explainable investigation queue. Analysis and model inference run on your machine.

## Run locally

Use Python 3.12 and Node 22 or newer with pnpm 11. Syft is optional for scanning a local repository.

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[dev]'
python -m sbom_sentinel sync-data
uvicorn sbom_sentinel.api.main:app --host 127.0.0.1 --port 8000
```

In a second terminal:

```sh
cd frontend
pnpm install --frozen-lockfile
pnpm dev
```

Open [the dashboard](http://127.0.0.1:5173) or [the API reference](http://127.0.0.1:8000/docs). Create a project and upload [the example inventory](data/samples/cyclonedx-python-sample.json) or your own JSON SBOM. The example lists real historical package versions. Findings depend on your local snapshots.

```sh
python -m sbom_sentinel analyze --offline --sbom data/samples/cyclonedx-python-sample.json
python -m sbom_sentinel analyze --offline --repository /path/to/local/repo
pytest
```

`sync-data` downloads OSV snapshots for npm and PyPI, CISA KEV, and FIRST EPSS. Subsequent scans work offline. Check the coverage count before interpreting an empty queue. It counts inventory entries with an ecosystem snapshot and a version, and does not guarantee advisory completeness.

For additional severity evidence, download an [NVD CVE JSON 2.0 feed](https://nvd.nist.gov/vuln/data-feeds) and index the JSON or gzip file once.

```sh
python -m sbom_sentinel import-nvd --feed /path/to/nvdcve-2.0-recent.json.gz
```

OSV still determines affected package versions. NVD enriches those matched findings through CVE aliases, fills missing CVSS scores, and preserves its source and timestamp. Import the annual feeds for historical coverage.

The API is intended for a trusted local user on loopback. `SENTINEL_DB`, `SENTINEL_DATA`, `SENTINEL_HEALTH`, `SENTINEL_MODEL`, and `SENTINEL_EVALUATION` configure local paths. The optional health JSON maps normalized package URLs to curated metadata and may include a verified package-to-module mapping in `python_import_name`. Use `--source` or `--repository` to collect Python and JavaScript package import evidence through the CLI.

## Feature engineering

Export one unlabeled row per matched finding for inspection or later review. This command uses local intelligence and requires no trained model.

```sh
python -m sbom_sentinel extract-features --offline \
  --sbom data/samples/cyclonedx-python-sample.json --project checkout-api > features.jsonl
```

[Feature schema and missing-value rules](docs/feature_engineering.md).

## Reviewed ranking experiments

To collect maintenance signals, check out the source revision for the package version listed in your SBOM. The snapshot records the Git revision and observation time. Shallow checkouts leave history-derived metrics unknown.

```sh
python -m sbom_sentinel snapshot-health --repository /path/to/package --purl 'pkg:pypi/urllib3@1.24.1' > health.json
python -m sbom_sentinel analyze --offline --sbom data/samples/cyclonedx-python-sample.json --health health.json
```

Install the optional CPU ML dependencies with `python -m pip install -e '.[ml]'`. Prepare separate training and evaluation JSONL datasets with one human-reviewed finding per row. Required keys are `project_id`, `scan_id`, `finding_id`, `snapshot_date` (YYYY-MM-DD), `label_source` (`human_review`), `priority_label` (0–3), and `features` using the versioned schema. Use **Export reviewed labels** to download each finding’s latest review with the features saved at scan time. On macOS, XGBoost requires OpenMP (available as `brew install libomp`). Evaluation requires projects absent from training and snapshot dates later than the final training date.

```sh
python -m sbom_sentinel train --labels training.jsonl
mkdir -p artifacts/metrics
python -m sbom_sentinel evaluate --labels evaluation.jsonl > artifacts/metrics/evaluation.json
python -m sbom_sentinel analyze --offline --sbom my-sbom.json --ranker ml
```

Evaluation reports NDCG, precision and recall at 5 and 10, MAP, MRR, Kendall's tau-b, and elapsed time per scan. Tau-b averages agreement with reviewer priorities across scans containing at least two distinct labels. The report includes the number of scans used for that metric.

The repository ships without reviewed labels, a trained model, or claimed model performance. [Architecture and engineering roadmap](docs/architecture.md).
