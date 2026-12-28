"""Run the shared M4 tool-usage transitions against the real backend."""
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))

import conftest
from filesystem_blob_store import FilesystemBlobStore
from test_h6_shared_scenarios import Runner as H6Runner, substitute

FIXTURE = Path(__file__).resolve().parents[2] / "shared-test-fixtures" / "m4_tool_usage_scenarios.json"
SCENARIOS = json.loads(FIXTURE.read_text())["scenarios"]


class Runner(H6Runner):
    def run_step(self, step):
        step = substitute(step, self.ids)
        do = step["do"]
        if do == "tool":
            by = step["by"]
            member = self.ids[step["name"]]
            definition = {"tool_id": member, "enabled": True, **step.get("definition", {})}
            self.set_state(by, f"auth/tools/{member}", definition)
            for cap_id, cap in step["rights"].items():
                self.set_state(by, f"auth/tools/{member}/rights/{cap_id}", cap)
            return None
        if do == "count":
            usage = self.space.message_store.get_tool_usage(self.space.space_id, self.ids[step["who"]])
            return usage["use_count"] if usage else 0
        return super().run_step(step)


def run_scenario(space, admin, scenario, blob_store):
    admin_kp, admin_token = admin
    runner = Runner(space, admin_kp, admin_token, scenario["principals"], blob_store)
    for i, step in enumerate(scenario["steps"]):
        outcome = runner.run_step(step)
        if "expect" in step:
            assert outcome == step["expect"], f"{scenario['name']} step {i}: {step} gave {outcome}"


@pytest.fixture
def admin(unique_space, unique_admin_keypair):
    token = conftest.authenticate_with_challenge(
        unique_space, unique_admin_keypair["user_id"], unique_admin_keypair["private"]
    )
    return unique_admin_keypair, token


@pytest.mark.parametrize("scenario", SCENARIOS, ids=[s["name"] for s in SCENARIOS])
def test_m4_shared_scenario(unique_space, admin, scenario, temp_blob_dir):
    run_scenario(unique_space, admin, scenario, FilesystemBlobStore(temp_blob_dir))
