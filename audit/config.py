"""Filesystem configuration for the reproducible audit pipeline."""

from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = PROJECT_ROOT / "data"
DELIVERABLES_DIR = PROJECT_ROOT / "deliverables"
REFERENCE_RESULTS_PATH = DELIVERABLES_DIR / "audit_results.json"
