"""
The shared M9 scenarios (shared-test-fixtures/m9_enabled_scenarios.json), run
against the backend with the H6 runner.

python-sdk/tests/test_m9_shared_scenarios.py and
typescript-sdk/src/__tests__/m9SharedScenarios.test.ts run the same file
against the clients' state-replay rules, so a disabled user or tool is
treated identically by all three.
"""
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))

from filesystem_blob_store import FilesystemBlobStore

from test_h6_shared_scenarios import admin, run_scenario  # noqa: F401 (admin is a fixture)

FIXTURE = Path(__file__).resolve().parents[2] / "shared-test-fixtures" / "m9_enabled_scenarios.json"
SCENARIOS = json.loads(FIXTURE.read_text())["scenarios"]


@pytest.mark.parametrize("scenario", SCENARIOS, ids=[s["name"] for s in SCENARIOS])
def test_m9_shared_scenario(unique_space, admin, scenario, temp_blob_dir):  # noqa: F811
    run_scenario(unique_space, admin, scenario, FilesystemBlobStore(temp_blob_dir))
