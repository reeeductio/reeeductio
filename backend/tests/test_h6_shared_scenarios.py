"""
The shared H6 scenarios (shared-test-fixtures/h6_tool_scenarios.json), run
against the backend.

The same file is run by python-sdk/tests/test_h6_shared_scenarios.py and
typescript-sdk/src/__tests__/h6SharedScenarios.test.ts against the clients'
state-replay rules, so the backend and both SDKs must reach the same
accept/reject decision on every step. The M9 scenarios
(test_m9_shared_scenarios.py) use the same runner.
"""
import json
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))

import conftest
import signatures
from crypto import CryptoUtils
from filesystem_blob_store import FilesystemBlobStore

from test_audit_2026_11 import make_keypair, post_topic_message, write_data

FIXTURE = Path(__file__).resolve().parents[2] / "shared-test-fixtures" / "h6_tool_scenarios.json"
SCENARIOS = json.loads(FIXTURE.read_text())["scenarios"]


def substitute(value, ids):
    """Replace <name> with that principal's id, everywhere in a JSON value."""
    if isinstance(value, str):
        for name, member_id in ids.items():
            value = value.replace(f"<{name}>", member_id)
        return value
    if isinstance(value, list):
        return [substitute(v, ids) for v in value]
    if isinstance(value, dict):
        return {k: substitute(v, ids) for k, v in value.items()}
    return value


def insert_state(space, path, value, keypair):
    """Append a correctly signed state message straight to the store, skipping every check."""
    store, space_id = space.message_store, space.space_id
    crypto = CryptoUtils()
    data = CryptoUtils.base64_encode_object(value)
    head = store.get_chain_head(space_id, "state")
    prev_hash = head["message_hash"] if head else None
    last = store.get_message_by_hash(space_id, "state", prev_hash) if prev_hash else None
    ts = max(int(time.time() * 1000), last["server_timestamp"] + 1 if last else 0)
    message_hash = crypto.compute_message_hash(space_id, "state", path, prev_hash, data, keypair["id"], state_head=prev_hash)
    signature = crypto.base64_encode(keypair["private"].sign(signatures.message_signing_input(message_hash)))
    store.add_message(space_id, "state", message_hash, path, prev_hash, data, keypair["id"], signature, ts, state_head=prev_hash)


class Runner:
    def __init__(self, space, admin_kp, admin_token, principals, blob_store):
        self.space = space
        self.keys = {"owner": admin_kp}
        self.tokens = {"owner": admin_token}
        for name, kind in principals.items():
            self.keys[name] = make_keypair(tool=(kind == "tool"))
        self.ids = {name: kp["id"] for name, kp in self.keys.items()}
        self.blob_counter = 0
        space.blob_store = blob_store
        space.authz.blob_store = blob_store

    def token(self, name):
        if name not in self.tokens:
            kp = self.keys[name]
            self.tokens[name] = conftest.authenticate_with_challenge(self.space, kp["id"], kp["private"])
        return self.tokens[name]

    def attempt(self, fn) -> str:
        try:
            fn()
            return "accept"
        except ValueError as e:
            print(f"rejected: {e}")
            return "reject"

    def set_state(self, by, path, value):
        conftest.set_space_state(self.space, path, value, self.token(by), self.keys[by])

    def run_step(self, step):
        step = substitute(step, self.ids)
        do = step["do"]
        if do in ("user", "tool"):
            # Setup macros: every write must succeed
            by = "owner" if do == "user" else step["by"]
            member = self.ids[step["name"]]
            kind = "users" if do == "user" else "tools"
            key = "user_id" if do == "user" else "tool_id"
            self.set_state(by, f"auth/{kind}/{member}", {key: member, "enabled": True})
            for cap_id, cap in step["rights"].items():
                self.set_state(by, f"auth/{kind}/{member}/rights/{cap_id}", cap)
            return None
        if do == "insert":
            insert_state(self.space, step["path"], step["value"], self.keys[step["by"]])
            return None
        if do == "check":
            return self.space.check_permission(self.ids[step["who"]], step["op"], step["resource"])
        if do == "active":
            # M9: one membership rule for login, the stream and everything else
            who = step["who"]
            member = self.ids[who]
            active = self.space.is_active_member(member)
            assert self.space._stream_member_present(member) == active, step
            login = self.attempt(
                lambda: conftest.authenticate_with_challenge(self.space, member, self.keys[who]["private"]))
            assert login == ("accept" if active else "reject"), step
            return active
        by = step["by"]
        kp = self.keys[by]
        if do == "state":
            return self.attempt(lambda: self.set_state(by, step["path"], step["value"]))
        if do == "delete":
            return self.attempt(lambda: conftest.delete_space_state(self.space, step["path"], self.token(by), kp))
        if do == "message":
            return self.attempt(lambda: post_topic_message(self.space, step["topic"], "hi", self.token(by), kp))
        if do == "data":
            return self.attempt(lambda: write_data(self.space, step["path"], {"v": 1}, self.token(by), kp))
        if do == "blob":
            self.blob_counter += 1
            content = f"blob {self.blob_counter} {time.time()}".encode()
            blob_id = CryptoUtils.compute_blob_id(content)
            return self.attempt(lambda: self.space.upload_blob(kp["id"], self.token(by), blob_id, content))
        raise AssertionError(f"unknown step {do}")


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
        unique_space, unique_admin_keypair["user_id"], unique_admin_keypair["private"])
    return unique_admin_keypair, token


@pytest.mark.parametrize("scenario", SCENARIOS, ids=[s["name"] for s in SCENARIOS])
def test_h6_shared_scenario(unique_space, admin, scenario, temp_blob_dir):
    run_scenario(unique_space, admin, scenario, FilesystemBlobStore(temp_blob_dir))
