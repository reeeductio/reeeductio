"""Run the shared M4 tool-usage transitions through Python StateReplay."""
import json
from pathlib import Path

import pytest

from reeeductio import UnauthorizedWriteError
from reeeductio.crypto import generate_keypair
from reeeductio.replay import StateReplay

from .test_h6_shared_scenarios import substitute
from .test_message_verification import make_msg

FIXTURE = Path(__file__).resolve().parents[2] / "shared-test-fixtures" / "m4_tool_usage_scenarios.json"
SCENARIOS = json.loads(FIXTURE.read_text())["scenarios"]


class Runner:
    def __init__(self, principals: dict[str, str]):
        owner = generate_keypair()
        self.space_id = owner.to_space_id()
        self.keys = {"owner": owner}
        self.kinds = {"owner": "user"}
        self.ids = {"owner": owner.to_user_id()}
        for name, kind in principals.items():
            kp = generate_keypair()
            self.keys[name] = kp
            self.kinds[name] = kind
            self.ids[name] = kp.to_tool_id() if kind == "tool" else kp.to_user_id()
        self.replay = StateReplay(self.space_id)

    def write(self, by: str, path: str, value) -> str:
        prev = self.replay.head
        ts = self.replay.head_timestamp + 1 if self.replay.head_timestamp is not None else 100
        data = b"" if value is None else json.dumps(value).encode()
        msg = make_msg(
            self.space_id,
            "state",
            path,
            prev,
            data,
            self.keys[by],
            ts=ts,
            as_tool=self.kinds[by] == "tool",
            state_head=prev,
        )
        candidate = self.replay.copy()
        try:
            candidate.apply(msg)
        except UnauthorizedWriteError:
            return "reject"
        self.replay = candidate
        return "accept"

    def run_step(self, step):
        step = substitute(step, self.ids)
        do = step["do"]
        if do == "tool":
            by = step["by"]
            member = self.ids[step["name"]]
            definition = {"tool_id": member, "enabled": True, **step.get("definition", {})}
            assert self.write(by, f"auth/tools/{member}", definition) == "accept"
            for cap_id, cap in step["rights"].items():
                assert self.write(by, f"auth/tools/{member}/rights/{cap_id}", cap) == "accept", cap_id
            return None
        if do == "state":
            return self.write(step["by"], step["path"], step["value"])
        if do == "count":
            return len(self.replay._tool_state_write_positions.get(self.ids[step["who"]], []))
        raise AssertionError(f"unknown step {do}")


def run_scenario(scenario):
    runner = Runner(scenario["principals"])
    for i, step in enumerate(scenario["steps"]):
        outcome = runner.run_step(step)
        if "expect" in step:
            assert outcome == step["expect"], f"{scenario['name']} step {i}: {step} gave {outcome}"


@pytest.mark.parametrize("scenario", SCENARIOS, ids=[s["name"] for s in SCENARIOS])
def test_m4_shared_scenario(scenario):
    run_scenario(scenario)
