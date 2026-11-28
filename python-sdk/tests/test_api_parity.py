"""
Space and AsyncSpace must offer the same methods, with the same parameters.

The behavior of each pair is tested with @both_classes (tests/parity.py); this
catches a method added to one class and forgotten in the other.
"""

import inspect

from reeeductio.client import AsyncSpace, Space

# Differences that come from sync vs async I/O, not from missing features
ONLY_SYNC = {"client"}
ONLY_ASYNC = {"get_client", "connect", "stream", "stream_messages", "_get_websocket_url"}


def _names(cls):
    return {n for n in dir(cls) if not n.startswith("__")}


def test_same_methods():
    assert _names(Space) - _names(AsyncSpace) == ONLY_SYNC
    assert _names(AsyncSpace) - _names(Space) == ONLY_ASYNC


def test_same_parameters():
    for name in sorted((_names(Space) & _names(AsyncSpace)) | {"__init__"}):
        sync, async_ = getattr(Space, name), getattr(AsyncSpace, name)
        if not callable(sync):
            continue
        params = [(p.name, p.kind, p.default) for p in inspect.signature(sync).parameters.values()]
        async_params = [(p.name, p.kind, p.default) for p in inspect.signature(async_).parameters.values()]
        assert params == async_params, name
