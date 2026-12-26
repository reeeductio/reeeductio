"""
The shared M9 scenarios (shared-test-fixtures/m9_enabled_scenarios.json), run
against the client-side authorization rules with the H6 runner.

The backend (backend/tests/test_m9_shared_scenarios.py) and the TS SDK
(src/__tests__/m9SharedScenarios.test.ts) run the same file, so a disabled
user or tool is treated identically by all three.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from .test_h6_shared_scenarios import run_scenario

FIXTURE = Path(__file__).resolve().parents[2] / "shared-test-fixtures" / "m9_enabled_scenarios.json"
SCENARIOS = json.loads(FIXTURE.read_text())["scenarios"]


@pytest.mark.parametrize("scenario", SCENARIOS, ids=[s["name"] for s in SCENARIOS])
def test_m9_shared_scenario(scenario):
    run_scenario(scenario)
