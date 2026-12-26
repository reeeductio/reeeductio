"""Regression tests for revalidating cached space registrations (M10)."""

import threading
from types import SimpleNamespace

import pytest

import space_manager as space_manager_module
from exceptions import SpaceNotFoundError
from space_manager import SpaceManager


ADMIN_SPACE_ID = "admin-space"
SPACE_ID = "ordinary-space"


class FakeRegistry:
    """A registry shared by managers to simulate a common backend store."""

    def __init__(self):
        self.entries = {}
        self.get_calls = 0

    def get_state(self, space_id, path):
        assert space_id == ADMIN_SPACE_ID
        self.get_calls += 1
        return self.entries.get(path)

    def register(self, space_id):
        self.entries[f"spaces/{space_id}"] = {"space_id": space_id}

    def deregister(self, space_id):
        self.entries.pop(f"spaces/{space_id}", None)


@pytest.fixture
def manager_factory(monkeypatch):
    registry = FakeRegistry()
    regular_spaces = []
    admin_spaces = []

    class FakeSpace:
        instances = regular_spaces

        def __init__(self, space_id, **kwargs):
            self.space_id = space_id
            self.close_calls = 0
            type(self).instances.append(self)

        def close(self):
            self.close_calls += 1

    class FakeAdminSpace(FakeSpace):
        instances = admin_spaces
        state_store = registry

    monkeypatch.setattr(space_manager_module, "Space", FakeSpace)
    monkeypatch.setattr(space_manager_module, "AdminSpace", FakeAdminSpace)

    def create_manager(**overrides):
        options = {
            "admin_space_id": ADMIN_SPACE_ID,
            "auto_create_spaces": False,
            "data_store_factory": lambda: object(),
            "message_store_factory": lambda: object(),
        }
        options.update(overrides)
        return SpaceManager(**options)

    return SimpleNamespace(
        create=create_manager,
        registry=registry,
        regular_spaces=regular_spaces,
        admin_spaces=admin_spaces,
    )


def test_registered_cached_space_is_returned_without_recreation(manager_factory):
    manager_factory.registry.register(SPACE_ID)
    manager = manager_factory.create()

    first = manager.get_space(SPACE_ID)
    calls_after_first_lookup = manager_factory.registry.get_calls
    second = manager.get_space(SPACE_ID)

    assert second is first
    assert manager_factory.regular_spaces == [first]
    assert manager_factory.registry.get_calls == calls_after_first_lookup + 1
    assert first.close_calls == 0


def test_deregistered_cached_space_is_evicted_closed_and_rejected(manager_factory):
    manager_factory.registry.register(SPACE_ID)
    manager = manager_factory.create()
    other_manager = manager_factory.create()
    cached = manager.get_space(SPACE_ID)

    other_admin = other_manager.get_space(ADMIN_SPACE_ID)
    other_admin.state_store.deregister(SPACE_ID)

    with pytest.raises(SpaceNotFoundError, match="is not registered"):
        manager.get_space(SPACE_ID)

    assert cached.close_calls == 1
    assert SPACE_ID not in manager._spaces
    assert manager_factory.regular_spaces == [cached]

    with pytest.raises(SpaceNotFoundError, match="is not registered"):
        manager.get_space(SPACE_ID)

    assert cached.close_calls == 1
    assert manager_factory.regular_spaces == [cached]


def test_reregistered_space_is_recreated_and_cached(manager_factory):
    manager_factory.registry.register(SPACE_ID)
    manager = manager_factory.create()
    other_manager = manager_factory.create()
    cached = manager.get_space(SPACE_ID)
    other_admin = other_manager.get_space(ADMIN_SPACE_ID)

    other_admin.state_store.deregister(SPACE_ID)
    with pytest.raises(SpaceNotFoundError, match="is not registered"):
        manager.get_space(SPACE_ID)

    other_admin.state_store.register(SPACE_ID)
    replacement = manager.get_space(SPACE_ID)

    assert replacement is not cached
    assert cached.close_calls == 1
    assert replacement.close_calls == 0
    assert manager.get_space(SPACE_ID) is replacement
    assert manager_factory.regular_spaces == [cached, replacement]


def test_admin_space_still_bypasses_registration_checks(manager_factory):
    manager = manager_factory.create()

    admin = manager.get_space(ADMIN_SPACE_ID)

    assert manager.get_space(ADMIN_SPACE_ID) is admin
    assert manager_factory.admin_spaces == [admin]
    assert manager_factory.regular_spaces == []
    assert manager_factory.registry.get_calls == 0
    assert admin.close_calls == 0


@pytest.mark.parametrize("admin_space_id", [ADMIN_SPACE_ID, None])
def test_auto_create_still_bypasses_registration_checks(
    manager_factory, admin_space_id
):
    manager = manager_factory.create(
        admin_space_id=admin_space_id,
        auto_create_spaces=True,
    )

    space = manager.get_space(SPACE_ID)

    assert manager.get_space(SPACE_ID) is space
    assert manager_factory.regular_spaces == [space]
    assert manager_factory.registry.get_calls == 0
    assert space.close_calls == 0


def test_registration_read_does_not_block_other_spaces(manager_factory):
    """A slow registry read must not hold the instance-wide manager lock."""
    other_space_id = "other-space"
    registry = manager_factory.registry
    registry.register(SPACE_ID)
    registry.register(other_space_id)
    manager = manager_factory.create()
    manager.get_space(ADMIN_SPACE_ID)

    read_started = threading.Event()
    release_read = threading.Event()
    second_done = threading.Event()
    original_get_state = registry.get_state

    def blocking_get_state(space_id, path):
        if path == f"spaces/{SPACE_ID}":
            read_started.set()
            if not release_read.wait(timeout=5):
                raise TimeoutError("timed out waiting to release the registry read")
        return original_get_state(space_id, path)

    registry.get_state = blocking_get_state
    errors = []

    def get_space(space_id, done=None):
        try:
            manager.get_space(space_id)
        except Exception as e:
            errors.append(e)
        finally:
            if done is not None:
                done.set()

    first = threading.Thread(target=get_space, args=(SPACE_ID,))
    second = threading.Thread(target=get_space, args=(other_space_id, second_done))
    second_started = False
    first.start()
    try:
        assert read_started.wait(timeout=2)
        second.start()
        second_started = True
        assert second_done.wait(timeout=2), (
            "an unrelated space lookup was serialized behind the registry read"
        )
    finally:
        release_read.set()
        first.join(timeout=5)
        if second_started:
            second.join(timeout=5)

    assert not first.is_alive()
    assert not second.is_alive()
    assert errors == []
