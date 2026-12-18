import datetime as dt
import shutil
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
EXAMPLE = ROOT / "examples" / "components.yaml"
# The example's review dates are judged as at this day in the tests.
TODAY = dt.date(2026, 12, 18)


@pytest.fixture
def manifest() -> dict:
    return yaml.safe_load(EXAMPLE.read_text(encoding="utf-8"))


@pytest.fixture
def example_copy(tmp_path) -> Path:
    path = tmp_path / "components.yaml"
    shutil.copyfile(EXAMPLE, path)
    return path
