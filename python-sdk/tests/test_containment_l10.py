"""Regression tests for audit finding L10 (space create credential output)."""

import json
import re
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from click.testing import CliRunner

import reeeductio.cli.commands.space as space_command
from reeeductio.cli.main import cli
from reeeductio.crypto import generate_keypair

ADMIN_PRIVATE_KEY_HEX = "01" * 32
ADMIN_SYMMETRIC_ROOT = b"\x02" * 32
NEW_SYMMETRIC_ROOT = b"\x03" * 32
NEW_SPACE_ID = "S" + "N" * 43
BASE_URL = "http://example.test"


@pytest.fixture
def mocked_space_create(monkeypatch):
    """Mock admin creation and random generation without a backend."""
    new_keypair = generate_keypair()
    admin_client = MagicMock()
    admin_client.__enter__.return_value = admin_client
    admin_client.__exit__.return_value = False
    admin_client.create_space.return_value = NEW_SPACE_ID
    admin_factory = MagicMock(return_value=admin_client)

    def fake_urandom(size):
        assert size == 32
        return NEW_SYMMETRIC_ROOT

    monkeypatch.setattr(space_command, "AdminSpace", admin_factory)
    monkeypatch.setattr(space_command, "generate_keypair", lambda: new_keypair)
    monkeypatch.setattr(space_command, "os", SimpleNamespace(urandom=fake_urandom))

    return SimpleNamespace(
        new_keypair=new_keypair,
        admin_client=admin_client,
        admin_factory=admin_factory,
    )


def _invoke_space_create(output_format):
    return CliRunner().invoke(
        cli,
        [
            "--base-url",
            BASE_URL,
            "space",
            "create",
            "-k",
            ADMIN_PRIVATE_KEY_HEX,
            "-s",
            ADMIN_SYMMETRIC_ROOT.hex(),
            "--output-format",
            output_format,
        ],
    )


def test_space_create_json_outputs_new_space_symmetric_root(mocked_space_create):
    result = _invoke_space_create("json")

    assert result.exit_code == 0, f"{result.output}\n{result.exception}"
    data = json.loads(result.output)
    assert data["symmetric_root_hex"] == NEW_SYMMETRIC_ROOT.hex()
    assert data["symmetric_root_hex"] != ADMIN_SYMMETRIC_ROOT.hex()
    assert data["private_key_hex"] == mocked_space_create.new_keypair.private_key.hex()
    assert data["public_key_hex"] == mocked_space_create.new_keypair.public_key.hex()

    # The admin root still authenticates the admin client; only the emitted
    # new-space credential changes.
    admin_kwargs = mocked_space_create.admin_factory.call_args.kwargs
    assert admin_kwargs["private_key"] == bytes.fromhex(ADMIN_PRIVATE_KEY_HEX)
    assert admin_kwargs["symmetric_root"] == ADMIN_SYMMETRIC_ROOT
    mocked_space_create.admin_client.authenticate.assert_called_once_with()
    mocked_space_create.admin_client.create_space.assert_called_once_with(
        mocked_space_create.new_keypair
    )


def test_space_create_text_and_json_output_same_new_root(mocked_space_create):
    json_result = _invoke_space_create("json")
    text_result = _invoke_space_create("text")

    assert json_result.exit_code == 0, f"{json_result.output}\n{json_result.exception}"
    assert text_result.exit_code == 0, f"{text_result.output}\n{text_result.exception}"
    json_data = json.loads(json_result.output)
    root_match = re.search(
        r"^Symmetric Root: +([0-9a-f]{64})$", text_result.output, re.MULTILINE
    )
    assert root_match is not None
    assert root_match.group(1) == json_data["symmetric_root_hex"]
    assert root_match.group(1) == NEW_SYMMETRIC_ROOT.hex()
    assert ADMIN_SYMMETRIC_ROOT.hex() not in text_result.output
    assert f"Space ID:        {json_data['space_id']}" in text_result.output
    assert f"Private Key:     {json_data['private_key_hex']}" in text_result.output


def test_space_create_help_identifies_admin_space_credentials():
    result = CliRunner().invoke(cli, ["space", "create", "--help"])

    assert result.exit_code == 0, f"{result.output}\n{result.exception}"
    help_text = " ".join(result.output.split())
    assert (
        "Private key for authenticating to the admin space (hex format). "
        "If not provided, loads it from the credentials file."
    ) in help_text
    assert (
        "Symmetric root key for the admin space (hex format). "
        "If not provided, loads it from the credentials file or generates one."
    ) in help_text
