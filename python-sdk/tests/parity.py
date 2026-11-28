"""
Run a unit test against both Space and AsyncSpace.

The two classes duplicate most of their logic, so every security check is
written twice. Tests decorated with @both_classes take a ``cls`` argument and
run once with each class; SDK calls go through ``call`` so the same test body
works whether a method returns a value or a coroutine:

    @both_classes
    async def test_something(owner, cls):
        space = make_space(server, owner, cls=cls)
        with pytest.raises(UnauthorizedWriteError):
            await call(space.get_plaintext_data("x"))

Running the sync Space inside an async test is fine: the fakes use
httpx.MockTransport, which never touches the event loop.
"""

import inspect

import pytest

from reeeductio import AsyncSpace, Space


async def call(result):
    """Return result, awaiting it first if it's awaitable (as AsyncSpace methods return)."""
    if inspect.isawaitable(result):
        return await result
    return result


def both_classes(test):
    """Parametrize ``cls`` over Space and AsyncSpace, and mark the test asyncio."""
    test = pytest.mark.parametrize("cls", [Space, AsyncSpace], ids=["sync", "async"])(test)
    return pytest.mark.asyncio(test)
