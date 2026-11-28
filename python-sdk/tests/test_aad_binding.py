"""
Unit tests for binding ciphertexts to their context with AES-GCM associated data.

Signature checks alone can't stop a malicious server from moving a ciphertext:
it can re-sign the ciphertext with a keypair it made up. The server holds no
symmetric keys, though, so if every ciphertext is bound to its space, path or
topic, type and writer, a moved or re-signed ciphertext fails to decrypt.
"""

import base64

import pytest
from cryptography.exceptions import InvalidTag

from reeeductio import UnauthorizedWriteError
from reeeductio.crypto import data_aad, decrypt_aes_gcm, encrypt_aes_gcm, generate_keypair, message_aad

from .test_chain_writes import FakeChainServer
from .test_chain_writes import make_space as make_chain_space
from .test_data_verification import FakeDataServer
from .test_data_verification import _patch_clients  # noqa: F401  (autouse fixture)
from .test_data_verification import make_space as make_data_space
from .test_data_verification import add_members
from .test_message_verification import FakeServer, StateChain, make_msg
from .test_message_verification import make_space as make_msg_space
from .parity import both_classes, call


@pytest.fixture
def owner():
    return generate_keypair()


# ------------------------------------------------------------------
# Data
# ------------------------------------------------------------------


@both_classes
async def test_encrypted_data_is_bound_to_path_and_writer(owner, cls):
    server = FakeDataServer()
    space = make_data_space(server, owner, space_id=owner.to_space_id(), cls=cls)
    await call(space.set_encrypted_data("accounts/a", b"account A"))
    stored = base64.b64decode(server.entries[(space.space_id, "accounts/a")]["data"])

    sid, me = space.space_id, space.member_id
    assert decrypt_aes_gcm(stored, space.data_key, data_aad(sid, "accounts/a", me)) == b"account A"
    for aad in (
        None,
        data_aad(sid, "accounts/b", me),
        data_aad(sid, "accounts/a", generate_keypair().to_user_id()),
        data_aad(generate_keypair().to_space_id(), "accounts/a", me),
    ):
        with pytest.raises(InvalidTag):
            decrypt_aes_gcm(stored, space.data_key, aad)


@both_classes
async def test_swap_resigned_by_server_key_fails_to_decrypt(owner, cls):
    """The attack that signature checks alone missed.

    The server takes account B's ciphertext and signs it as a new entry at
    accounts/a with a keypair it made up. The signature is valid, so the
    signature check passes, but the ciphertext is bound to accounts/b and to
    the real writer, so decryption fails.
    """
    server = FakeDataServer()
    space = make_data_space(server, owner, space_id=owner.to_space_id(), cls=cls)
    await call(space.set_encrypted_data("accounts/a", b"account A"))
    await call(space.set_encrypted_data("accounts/b", b"account B"))
    b_ciphertext = base64.b64decode(server.entries[(space.space_id, "accounts/b")]["data"])

    server_key = make_data_space(server, generate_keypair(), space_id=space.space_id, cls=cls)
    await call(server_key.set_plaintext_data("accounts/a", b_ciphertext))

    # Caught twice over: the made-up key isn't a member (client-side authorization)...
    with pytest.raises(UnauthorizedWriteError):
        await call(space.get_encrypted_data("accounts/a"))
    # ...and the ciphertext doesn't decrypt as accounts/a from that key anyway
    with pytest.raises(InvalidTag):
        decrypt_aes_gcm(b_ciphertext, space.data_key, data_aad(space.space_id, "accounts/a", server_key.member_id))


@both_classes
async def test_user_private_data_round_trips_with_aad(owner, cls):
    server = FakeDataServer()
    alice_kp = generate_keypair()
    add_members(server, owner, alice_kp)
    alice = make_data_space(server, alice_kp, space_id=owner.to_space_id(), user_symmetric_key=b"\x02" * 32, cls=cls)
    await call(alice.set_encrypted_user_data("notes", b"notes"))
    assert await call(alice.get_encrypted_user_data("notes")) == b"notes"

    stored = base64.b64decode(server.entries[(alice.space_id, f"user/{alice.member_id}/notes")]["data"])
    with pytest.raises(InvalidTag):
        decrypt_aes_gcm(stored, alice.user_data_key)


# ------------------------------------------------------------------
# Messages and state, written through the SDK
# ------------------------------------------------------------------


@both_classes
async def test_encrypted_message_round_trip_and_binding(owner, cls):
    server = FakeChainServer()
    space = make_chain_space(server, owner, cls=cls)
    await call(space.post_encrypted_message("chat", "chat.text", b"hello"))

    [msg] = await call(space.get_messages("chat", use_cache=False))
    assert space.decrypt_message_data(msg, "chat") == b"hello"

    stored = base64.b64decode(msg.data)
    key = space.derive_topic_key("chat")
    sid, me = space.space_id, space.member_id
    assert decrypt_aes_gcm(stored, key, message_aad(sid, "chat", "chat.text", me)) == b"hello"
    for aad in (
        None,
        message_aad(sid, "chat", "chat.other", me),
        message_aad(sid, "chat", "chat.text", generate_keypair().to_user_id()),
    ):
        with pytest.raises(InvalidTag):
            decrypt_aes_gcm(stored, key, aad)


@both_classes
async def test_encrypted_state_written_with_state_aad(owner, cls):
    server = FakeChainServer()
    space = make_chain_space(server, owner, cls=cls)
    await call(space.set_encrypted_state("profiles/alice", "secret"))

    stored = base64.b64decode(server.topics["state"][-1]["data"])
    aad = message_aad(space.space_id, "state", "profiles/alice", space.member_id)
    assert decrypt_aes_gcm(stored, space.state_key, aad) == b"secret"
    with pytest.raises(InvalidTag):
        decrypt_aes_gcm(stored, space.state_key)


# ------------------------------------------------------------------
# Messages and state, moved by a malicious server
# ------------------------------------------------------------------


def _ciphertext(space, key, topic, msg_type, plaintext):
    return encrypt_aes_gcm(plaintext, key, message_aad(space.space_id, topic, msg_type, space.member_id))


@both_classes
async def test_encrypted_state_honest_read(owner, cls):
    server = FakeServer()
    space = make_msg_space(server, owner, cls=cls)
    state = StateChain(space.space_id)
    state.add("profiles/alice", _ciphertext(space, space.state_key, "state", "profiles/alice", b"alice"), owner)
    server.routes["topics/state/messages"] = state
    assert await call(space.get_encrypted_state("profiles/alice")) == "alice"


@pytest.mark.parametrize("target", ["profiles/bob", "profiles/alice"])
@both_classes
async def test_state_ciphertext_resent_by_server_key_is_caught(owner, target, cls):
    """Alice's ciphertext re-sent by a key the server made up, at another path or the same one.

    The replay rejects it (the key isn't a member), and the ciphertext wouldn't
    decrypt there anyway (the path and sender are bound into it).
    """
    server = FakeServer()
    space = make_msg_space(server, owner, cls=cls)
    ct = _ciphertext(space, space.state_key, "state", "profiles/alice", b"alice")
    made_up = generate_keypair()
    state = StateChain(space.space_id)
    state.add("profiles/alice", ct, owner)
    state.add(target, ct, made_up)
    server.routes["topics/state/messages"] = state

    with pytest.raises(UnauthorizedWriteError):
        await call(space.get_encrypted_state(target))
    with pytest.raises(InvalidTag):
        decrypt_aes_gcm(ct, space.state_key, message_aad(space.space_id, "state", target, made_up.to_user_id()))


@pytest.mark.parametrize(
    "topic,msg_type,resign",
    [
        ("chat", "chat.text", True),  # same place, server's key as sender
        ("chat", "chat.other", False),  # different type
    ],
)
@both_classes
async def test_message_moved_or_resigned_fails_to_decrypt(owner, topic, msg_type, resign, cls):
    server = FakeServer()
    space = make_msg_space(server, owner, cls=cls)
    ct = _ciphertext(space, space.derive_topic_key("chat"), "chat", "chat.text", b"hi")
    honest = make_msg(space.space_id, "chat", "chat.text", None, ct, owner)
    assert space.decrypt_message_data(honest, "chat") == b"hi"
    sender = generate_keypair() if resign else owner
    msg = make_msg(space.space_id, topic, msg_type, None, ct, sender)
    with pytest.raises(InvalidTag):
        space.decrypt_message_data(msg, topic)


@both_classes
async def test_message_from_another_topic_fails_to_decrypt_even_with_its_key(owner, cls):
    """Topic keys differ, but even with the right key the topic is in the AAD."""
    server = FakeServer()
    space = make_msg_space(server, owner, cls=cls)
    key = space.derive_topic_key("secret")
    ct = _ciphertext(space, key, "secret", "chat.text", b"hi")
    honest = make_msg(space.space_id, "secret", "chat.text", None, ct, owner)
    assert space.decrypt_message_data(honest, "secret") == b"hi"
    msg = make_msg(space.space_id, "chat", "chat.text", None, ct, owner)
    aad = message_aad(space.space_id, "chat", "chat.text", owner.to_user_id())
    with pytest.raises(InvalidTag):
        decrypt_aes_gcm(base64.b64decode(msg.data), key, aad)


# ------------------------------------------------------------------
# Format, shared with the TypeScript SDK (src/__tests__/aadBinding.test.ts)
# ------------------------------------------------------------------

VECTOR_SPACE = "S" + "A" * 43
VECTOR_USER = "U" + "B" * 43


def test_aad_format_matches_typescript_sdk():
    assert message_aad(VECTOR_SPACE, "chat", "chat.text", VECTOR_USER) == (
        f"reeeductio message v1|{VECTOR_SPACE}|chat|chat.text|{VECTOR_USER}".encode()
    )
    assert message_aad(VECTOR_SPACE, "state", "profiles/alice", VECTOR_USER) == (
        f"reeeductio message v1|{VECTOR_SPACE}|state|profiles/alice|{VECTOR_USER}".encode()
    )
    assert data_aad(VECTOR_SPACE, "accounts/a", VECTOR_USER) == (
        f"reeeductio data v1|{VECTOR_SPACE}|accounts/a|{VECTOR_USER}".encode()
    )
