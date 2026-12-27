"""
The shared H6 scenarios (shared-test-fixtures/h6_tool_scenarios.json), run
against the client-side authorization rules that the state replay uses.

The backend (backend/tests/test_h6_shared_scenarios.py) and the TS SDK
(src/__tests__/h6SharedScenarios.test.ts) run the same file, so all three
must reach the same accept/reject decision on every step. The M9 scenarios
(test_m9_shared_scenarios.py) use the same runner.
"""

from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest

from reeeductio import authz
from reeeductio.crypto import generate_keypair
from reeeductio.models import Message

FIXTURE = Path(__file__).resolve().parents[2] / "shared-test-fixtures" / "h6_tool_scenarios.json"
SCENARIOS = json.loads(FIXTURE.read_text())["scenarios"]
BLOB_ID = "blob-under-test"


class DictView:
    """Current state: path -> latest message. Deleted paths are absent."""

    def __init__(self):
        self.entries: dict[str, Message] = {}

    def get(self, path: str) -> Message | None:
        return self.entries.get(path)

    def list(self, prefix: str) -> list[Message]:
        return [self.entries[p] for p in sorted(self.entries) if p.startswith(prefix)]


def substitute(value, ids):
    if isinstance(value, str):
        for name, member_id in ids.items():
            value = value.replace(f"<{name}>", member_id)
        return value
    if isinstance(value, list):
        return [substitute(v, ids) for v in value]
    if isinstance(value, dict):
        return {k: substitute(v, ids) for k, v in value.items()}
    return value


class Runner:
    def __init__(self, principals: dict[str, str]):
        owner = generate_keypair()
        self.space_id = owner.to_space_id()
        self.ids = {"owner": owner.to_user_id()}
        for name, kind in principals.items():
            kp = generate_keypair()
            self.ids[name] = kp.to_tool_id() if kind == "tool" else kp.to_user_id()
        self.view = DictView()
        self.ts = 1000

    def _msg(self, topic: str, path: str, sender: str, value) -> Message:
        self.ts += 1
        data = "" if value is None else base64.b64encode(json.dumps(value).encode()).decode()
        return Message(
            message_hash=f"M{self.ts}",
            topic_id=topic,
            type=path,
            sender=sender,
            signature="",
            data=data,
            prev_hash=None,
            state_head=None,
            server_timestamp=self.ts,
        )

    def _apply(self, msg: Message) -> None:
        if msg.data == "":
            self.view.entries.pop(msg.type, None)
        else:
            self.view.entries[msg.type] = msg

    def write(self, by: str, path: str, value) -> str:
        msg = self._msg("state", path, self.ids[by], value)
        reason = authz.state_write_rejection(self.view, self.space_id, msg)
        if reason is not None:
            return "reject"
        self._apply(msg)
        return "accept"

    def run_step(self, step):
        step = substitute(step, self.ids)
        do = step["do"]
        if do in ("user", "tool"):
            by = "owner" if do == "user" else step["by"]
            member = self.ids[step["name"]]
            kind, key = ("users", "user_id") if do == "user" else ("tools", "tool_id")
            assert self.write(by, f"auth/{kind}/{member}", {key: member, "enabled": True}) == "accept"
            for cap_id, cap in step["rights"].items():
                assert self.write(by, f"auth/{kind}/{member}/rights/{cap_id}", cap) == "accept", cap_id
            return None
        if do == "insert":
            self._apply(self._msg("state", step["path"], self.ids[step["by"]], step["value"]))
            return None
        if do == "check":
            return authz.check_permission(
                self.view, self.space_id, self.ids[step["who"]], step["op"], step["resource"], self.ts
            )
        if do == "active":
            return authz.is_active_member(self.view, self.space_id, self.ids[step["who"]])
        sender = self.ids[step["by"]]
        if do == "state":
            return self.write(step["by"], step["path"], step["value"])
        if do == "delete":
            return self.write(step["by"], step["path"], None)
        if do == "message":
            msg = self._msg(step["topic"], "chat.text", sender, "hi")
            return "accept" if authz.message_allowed(self.view, self.space_id, msg) else "reject"
        if do == "data":
            self.ts += 1
            ok = authz.data_write_allowed(self.view, self.space_id, step["path"], sender, self.ts)
            return "accept" if ok else "reject"
        if do == "blob":
            # Blobs aren't in the state chain; the rule is create on blobs/{id}
            ok = authz.check_permission(self.view, self.space_id, sender, "create", f"blobs/{BLOB_ID}", self.ts)
            return "accept" if ok else "reject"
        raise AssertionError(f"unknown step {do}")


def run_scenario(scenario):
    runner = Runner(scenario["principals"])
    for i, step in enumerate(scenario["steps"]):
        outcome = runner.run_step(step)
        if "expect" in step:
            assert outcome == step["expect"], f"{scenario['name']} step {i}: {step} gave {outcome}"


@pytest.mark.parametrize("scenario", SCENARIOS, ids=[s["name"] for s in SCENARIOS])
def test_h6_shared_scenario(scenario):
    run_scenario(scenario)
