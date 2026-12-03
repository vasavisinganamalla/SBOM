"""Default local storage paths shared by the CLI and API."""
from pathlib import Path

DEFAULT_DATA = Path("data/cache")
DEFAULT_MODEL = Path("artifacts/models/ranker.json")
DEMO_MODEL = Path("artifacts/models/demo-ranker.json")
DEMO_EVALUATION = Path("artifacts/metrics/demo-evaluation.json")
