# SBOM Sentinel

**Know what to fix first.**

SBOM Sentinel turns a software bill of materials (SBOM) into an investigation queue. It matches installed npm and PyPI package versions against published security advisories, shows how each affected dependency enters your application, and explains which findings deserve review first. The CLI, dashboard, database, and optional model run locally with free, open-source tools.

[Quick start](#quick-start) · [How it works](#how-it-works) · [Tools and requirements](#tools-and-requirements) · [CLI commands](#cli-commands) · [Git workflow](#git-workflow)

## Quick start

Follow these steps in order. Everything runs on your computer.

### Step 1 · Install the tools

Install [Git](https://git-scm.com/downloads), [Python 3.12](https://www.python.org/downloads/), [Node.js 24](https://nodejs.org/), and [Visual Studio Code](https://code.visualstudio.com/). Open VS Code, then choose **Terminal → New Terminal**. Type one command at a time and press Enter.

Check your installation:

```sh
git --version
python --version
node --version
npm --version
```

If `python` is unavailable, try `python3` on macOS or Linux, or `py -3` on Windows.

### Step 2 · Download the repository and open its folder

```sh
git clone https://github.com/vasavisinganamalla/SBOM.git
cd SBOM
```

In VS Code, choose **File → Open Folder**, select the downloaded **SBOM** folder, and open a fresh terminal there. Open **Extensions** and install **Python** and **Pylance** from **Recommended**. The list is saved in `.vscode/extensions.json`. If the `code` command is available in your terminal, the same setup is:

```sh
code --install-extension ms-python.python
code --install-extension ms-python.vscode-pylance
```

### Step 3 · Install the project

A virtual environment keeps this project's Python packages in one folder.

**macOS or Linux**

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

**Windows PowerShell**

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

If PowerShell blocks activation, replace `python` with `.\.venv\Scripts\python.exe` for each Python command below.

Install pnpm once, then install the dashboard's dependencies:

```sh
npm install --global pnpm@11
cd frontend
pnpm install --frozen-lockfile
cd ..
```

### Step 4 · Download vulnerability data

In the project terminal, run:

```sh
python -m sbom_sentinel sync-data
```

Allow several hundred megabytes of downloads on the first run. The data stays in `data/cache/` for future offline scans. If a feed fails, rerun the command when connected. Successfully downloaded feeds remain available.

### Step 5 · Start the app in three terminals

Keep all three terminals open. In each new terminal, start in the **SBOM** folder. Activate your virtual environment again in the first two terminals using the activation command from Step 3.

**Terminal 1 · API**

```sh
python -m uvicorn sbom_sentinel.api.main:app --host 127.0.0.1 --port 8000
```

**Terminal 2 · Scan worker**

```sh
python -m sbom_sentinel worker
```

**Terminal 3 · Dashboard**

```sh
cd frontend
pnpm dev
```

Open the [local dashboard](http://127.0.0.1:5173). The [API health endpoint](http://127.0.0.1:8000/api/v1/health) should display `{"status":"ok"}`.

### Step 6 · Choose a project file and scan

1. To try it immediately, use [the included sample](data/samples/cyclonedx-python-sample.json). For your own project, ZIP its folder with its dependency files and leave out `node_modules`, `.venv`, build output and secrets. For a single project, you can upload its dependency file directly.
2. Click **New scan**. Use the single **Project upload** area beside it. Drop a folder, ZIP, or file there, or click to choose a ZIP or file. If folder drop is unavailable in your browser, ZIP the folder first. Click **Scan project**.
3. In **Investigation queue**, select a finding. Read **Why this ranks here**, open **Score breakdown**, and check **File locations in your project**.
4. Open **Reports** to download JSON, CSV, HTML, or OpenVEX. Save a **Human review** first if you need reviewed labels.
5. Press **Ctrl+C** in each terminal when you are finished. Next time, start again at Step 5. Refresh the data from Step 4 when you want newer advisories.

| Upload | What Sentinel reads | Location shown |
| --- | --- | --- |
| Project ZIP | Supported dependency files inside the archive | Full path inside the ZIP plus a line or entry pointer |
| npm `package-lock.json` | Lockfile version 2 or 3 with resolved package versions | JSON Pointer to the installed package entry |
| `pnpm-lock.yaml` | pnpm lockfile version 9 with resolved package versions | File and line number in the lockfile |
| Python `requirements.txt` | Unconditional exact pins such as `urllib3==1.24.1` | File and line number |
| CycloneDX or SPDX 2.x JSON | Existing SBOM components and relationships | Location evidence when available |

Folders and ZIPs also get a static source scan for Python and JavaScript. It identifies a limited set of patterns, including dynamic evaluation, Python pickle deserialization, and shell-enabled subprocess calls. Each result includes its rule, explanation, and file, line, and column. These are candidates for review. The scanner reads supported files without executing the project and skips installed dependencies and build outputs. Check **Overview** for advisory coverage, source-file counts, and parse errors. Dependency advisory matching still needs resolved package versions.

## Run with Docker Compose

With Docker Engine and the Compose plugin installed, run these commands from the repository root:

```sh
docker compose up --build -d
docker compose exec api python -m sbom_sentinel sync-data
```

Open the [container dashboard](http://127.0.0.1:8080). API, worker, and frontend run as separate processes with one SQLite database and shared advisory storage. `docker compose down` stops the app and preserves its local volumes.

## How it works

```mermaid
flowchart LR
    A["Project ZIP, lockfile, SBOM JSON, or local Syft scan"] --> B["Normalize inventory"]
    B --> C["Match OSV advisories and enrich with KEV, EPSS and optional NVD"]
    B --> D["Calculate dependency paths and collect optional source and Git evidence"]
    C --> E["Build versioned features"]
    D --> E
    E --> F["Rank findings"]
    E --> G["Export unlabeled JSONL"]
    F --> H["CLI report or FastAPI + SQLite + React dashboard"]
```

- **Inventory.** CycloneDX and SPDX 2.x JSON are supported. A versioned package URL (PURL) identifies an npm or PyPI package for advisory matching.
- **Evidence.** OSV determines affected package versions. CISA KEV supplies known-exploitation evidence, FIRST EPSS supplies exploitation estimates, and optional NVD data fills missing CVSS values.
- **Application context.** Dependency depth and shortest paths come from the SBOM. Local Python and JavaScript imports can support potential reachability. Findings without sufficient code evidence retain an unknown reachability status.
- **Ranking.** Use the weighted baseline for day-to-day review, CVSS for a severity comparison, or maintenance rank sum to compare repository health signals. KEV-listed findings stay at the front of the queue. XGBoost is available for reviewed ranking experiments.
- **Outputs.** The dashboard saves scans and reviews in SQLite. The CLI writes JSON reports or unlabeled feature rows to standard output.

An empty queue means the scan found no matching advisories in the available snapshots. Compare **OSV snapshot coverage** with the component total before drawing conclusions.

## Tools and requirements

| Use | Tools |
| --- | --- |
| Clone and contribute | Git and a GitHub account for opening pull requests |
| Run the CLI or API | Python 3.11+, pip, FastAPI, Uvicorn, and Python's built-in SQLite |
| Run the dashboard | Node.js 24, pnpm 11, React, TypeScript, Vite, and Cytoscape.js |
| Parse SBOMs and build features | NetworkX, Package URL, packaging, semver, cvss, ijson, Python AST, and Tree-sitter |
| Generate an SBOM from a local checkout | Optional Syft executable on `PATH`. Git history is used separately for health snapshots. |
| Run tests | pytest and HTTPX via the Python `dev` extra |
| Train or evaluate a model | Optional Python `ml` extra with XGBoost, NumPy, scikit-learn, and SciPy. XGBoost provides TreeSHAP explanations. |

The default workflow uses your own machine. A paid API, hosted database, and GPU are unnecessary. Internet access is needed to install dependencies and refresh the advisory snapshots. Reserve additional disk space if you import multiple annual NVD feeds.

## CLI commands

Run these from the repository root. Use `python -m sbom_sentinel --help` to list commands or append `--help` to see a command's options.

| Command | Purpose |
| --- | --- |
| `python -m sbom_sentinel sync-data` | Refresh OSV, CISA KEV, and FIRST EPSS snapshots. |
| `python -m sbom_sentinel index-osv` | Build an optional local lookup index for faster repeated scans. Rebuild after refreshing OSV. |
| `python -m sbom_sentinel worker` | Process queued dashboard scans. Use `--once` to process at most one job. |
| `python -m sbom_sentinel analyze --offline --sbom my-sbom.json` | Analyze a JSON SBOM and print a report. |
| `python -m sbom_sentinel analyze --offline --repository /path/to/checkout` | Generate a CycloneDX SBOM with Syft and analyze the local checkout. |
| `python -m sbom_sentinel import-nvd --feed /path/to/feed.json.gz` | Index a downloaded NVD CVE 2.0 payload in the local data directory. Accepts JSON or gzip. |
| `python -m sbom_sentinel snapshot-health --repository /path/to/package --purl 'pkg:pypi/urllib3@1.24.1'` | Print maintenance metadata from the selected package checkout. Use the revision that corresponds to the SBOM version. |
| `python -m sbom_sentinel snapshot-registry --purl 'pkg:pypi/urllib3@1.24.1'` | Collect public release metadata. Add `--github owner/name` for archived status and OpenSSF Scorecard data, or `--local-repository` to include Git history. |
| `python -m sbom_sentinel extract-features --offline --sbom my-sbom.json --project checkout-api` | Print one unlabeled JSONL row per matched finding. |
| `python -m sbom_sentinel split-labels --help` | Prepare project-separated training and evaluation files and a split manifest. |
| `python -m sbom_sentinel train --labels training.jsonl` | Train an XGBoost ranker from reviewed findings. |
| `python -m sbom_sentinel evaluate --labels evaluation.jsonl` | Compare a trained model and the baselines on held-out findings. |

For source evidence with an existing SBOM, add `--source /path/to/checkout` to `analyze` or `extract-features`. Save the output of `snapshot-health` to `health.json` and add `--health health.json` to include it. For Python import matching, set `python_import_name` in the package's health entry when the package-to-module mapping is known.

`snapshot-registry` makes explicit requests to public providers. Use package and repository identifiers you intend to share. Save its JSON output and pass it as `--health` or set `SENTINEL_HEALTH` for both the API and worker to reuse it offline. Verify the package-to-repository association before supplying `--github`.

To import NVD data, download a gzip feed from the [NVD CVE data feeds](https://nvd.nist.gov/vuln/data-feeds) and pass its path to `import-nvd`. Use annual feeds for historical coverage. The `sync-data` command refreshes the four OSV, KEV, and EPSS files independently. A failed refresh preserves the previous copy of that feed.

### Local configuration

Set these environment variables **before** starting the API. Paths are relative to the directory where you launch it unless you use absolute paths.

| Variable | Default | Used for |
| --- | --- | --- |
| `SENTINEL_DB` | `data/sentinel.sqlite` | Projects, scans, findings, and reviews |
| `SENTINEL_DATA` | `data/cache` | Advisory snapshots and optional NVD index. For CLI commands, use `--data-dir` to select a different directory. |
| `SENTINEL_HEALTH` | Unset | Optional package-health JSON |
| `SENTINEL_SOURCE_MAP` | Unset | Optional operator-controlled JSON mapping project IDs to absolute local source directories. Set it on the worker for dashboard scans. |
| `SENTINEL_MODEL` | `artifacts/models/ranker.json` | Model used by the dashboard's XGBoost ranker. The CLI accepts `--model`. |
| `SENTINEL_EVALUATION` | `artifacts/metrics/evaluation.json` | Report shown in **Model evaluation** |

The dashboard targets the API on port 8000. Keep the API and worker pointed at the same SQLite database. The app is intended for a trusted local user on loopback.

### Repository map

| Path | Contents |
| --- | --- |
| `src/sbom_sentinel/` | CLI, SBOM ingestion, intelligence feeds, source and Git evidence, features, and ranking |
| `src/sbom_sentinel/api/` | FastAPI routes and SQLite persistence |
| `frontend/` | React dashboard and its Vite configuration |
| `data/samples/` | Tracked sample SBOMs |
| `tests/` | Backend pipeline, API, and feature tests |
| `docs/` | Architecture, roadmap, and feature schema |

## Feature engineering and model research

The [feature schema](docs/feature_engineering.md) documents the 55 fields, their scales, and how missing values are represented. The [scoring methodology](docs/scoring_methodology.md) explains the weighted baseline. `extract-features` works without the optional ML dependencies and exports observations for later review.

To train a model, install the ML extra and obtain two reviewed JSONL datasets. The dashboard's **Export reviewed labels** action exports the latest priority and saved scan features for each reviewed finding. Training and evaluation each use reviewed priorities from 0 to 3. Evaluation requires different projects and scan dates later than the training set.

To split a combined reviewed file, choose a cutoff and the project IDs to hold out. The output directory must be new. Add another `--evaluation-project` for each extra project.

```sh
python -m sbom_sentinel split-labels --labels reviewed.jsonl --output-dir artifacts/split --cutoff 2025-12-31 --evaluation-project HELD_OUT_PROJECT_ID
```

The split manifest records dates, excluded rows, group counts, and hashes for both datasets. Use the generated files in the training commands below.

```sh
python -m pip install -e ".[ml]"
python -m sbom_sentinel train --labels artifacts/split/training.jsonl
python -c "from pathlib import Path; Path('artifacts/metrics').mkdir(parents=True, exist_ok=True)"
python -m sbom_sentinel evaluate --labels artifacts/split/evaluation.jsonl > artifacts/metrics/evaluation.json
python -m sbom_sentinel analyze --offline --sbom my-sbom.json --ranker ml
```

The report includes NDCG, precision and recall at 5 and 10, MAP, MRR, Kendall's tau-b, and time per scan. The repository ships without reviewed datasets or model weights. On macOS, an XGBoost OpenMP loading error can be resolved by installing `libomp` with Homebrew.

## Git workflow

`main` is the integration branch. Use one numbered branch per change with the format `feat/NN-short-work-name`. Use the same number in the pull request title, such as **#17 Document API responses**. Pick the next available number.

| Feature | Branch | Work |
| --- | --- | --- |
| #01 | `feat/01-dependency-context` | Direct and transitive dependency paths |
| #02 | `feat/02-source-evidence` | Python and JavaScript package import evidence |
| #03 | `feat/03-feature-engineering` | Versioned features and JSONL export |
| #04 | `feat/04-nvd-enrichment` | Offline NVD severity index |
| #05 | `feat/05-readme` | Setup, usage, and contributor documentation |
| #06 | `feat/06-scan-worker` | Durable scan queue, background worker, and dashboard progress |
| #07 | `feat/07-report-exports` | Standalone HTML reports and OpenVEX exports |
| #08 | `feat/08-local-deployment` | Docker Compose, continuous integration, and a browser workflow test |
| #09 | `feat/09-package-health` | Public release, GitHub, and OpenSSF metadata snapshots |
| #10 | `feat/10-research-datasets` | Reviewed dataset validation, temporal splitting, and reproducibility manifest |
| #11 | `feat/11-symbol-evidence` | Curated Python and JavaScript affected-symbol call sites |
| #12 | `feat/12-hardening` | Streaming request limits and long-scan lease renewal |
| #13 | `feat/13-offline-index` | Offline OSV package lookup and snapshot checksums |
| #14 | `feat/14-baseline-ranking` | Versioned 100-point baseline with reachability, maintenance, and remediation contributions |
| #15 | `feat/15-dashboard-redesign` | Project navigation, searchable investigations, evidence panel, and example workspace |
| #16 | `feat/16-project-upload` | One-file project scanning, dependency locations, and beginner VS Code setup |
| #17 | `feat/17-pnpm-uploads` | pnpm lockfile uploads and clearer errors about missing resolved versions |
| #18 | `feat/18-folder-scanning` | Folder and source scanning with an upload menu beside New scan |

If you have write access, branch from an up-to-date `main` and push the feature branch:

```sh
git switch main
git pull --ff-only origin main
git switch -c feat/17-api-docs

git status
git diff
git add README.md
git commit -m "#17 Document API responses"
git push -u origin feat/17-api-docs
```

Change the branch name and staged files to match your work. Open a pull request against `main`, describe the change and checks, and merge after review. Then update your local copy with `git switch main` followed by `git pull --ff-only origin main`.

If you lack write access, fork [the repository](https://github.com/vasavisinganamalla/SBOM) on GitHub and clone your fork. Add the canonical repository as `upstream` once, then branch from its current `main` and push to your fork:

```sh
git remote add upstream https://github.com/vasavisinganamalla/SBOM.git
git fetch upstream
git switch -c feat/17-api-docs upstream/main
git add README.md
git commit -m "#17 Document API responses"
git push -u origin feat/17-api-docs
```

Make your edits before staging. Open the pull request from your fork's feature branch to `vasavisinganamalla/SBOM:main`.

### Checks before a pull request

```sh
python -m pip install -e ".[dev]"
python -m pytest
cd frontend
pnpm install --frozen-lockfile
pnpm build
```

Stage only files needed for the change. Keep generated reports, scratch datasets, caches, model outputs, and local SQLite files out of commits.

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| Dashboard cannot load projects | Confirm the API health endpoint responds and the backend runs on port 8000. |
| Scan stays queued | Start `python -m sbom_sentinel worker` with the same database as the API. |
| The scan finds zero advisories | Check the listed snapshots, coverage count, and versioned PURLs in the SBOM. Sync the relevant ecosystem and retry. |
| The upload is rejected | Use CycloneDX or SPDX 2.x JSON under the 20 MiB upload limit. |
| The dashboard's XGBoost ranker or evaluation fails | Install the ML extra and create the model or evaluation file listed in local configuration. |
| A sync only partly succeeds | Read the failed feed names in the terminal, then rerun `sync-data` when the connection is available. |

See the [architecture and roadmap](docs/architecture.md) for module boundaries and remaining work. The project is available under the [MIT License](LICENSE).
