import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
LEGACY_MVP_DIR = REPO_ROOT / "legacy" / "phase1_mvp"
LEGACY_ARTIFACTS_DIR = REPO_ROOT / "legacy" / "artifacts"

if str(LEGACY_MVP_DIR) not in sys.path:
    sys.path.insert(0, str(LEGACY_MVP_DIR))


@pytest.fixture(autouse=True)
def _legacy_cwd(monkeypatch):
    """Run legacy MVP tests with CWD in legacy/phase1_mvp so static/ paths resolve."""
    monkeypatch.chdir(LEGACY_MVP_DIR)
