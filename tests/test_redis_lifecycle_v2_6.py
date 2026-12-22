"""FastAPI Redis lifespan ownership tests."""
import asyncio

from fastapi import FastAPI

from app.config import settings
from app.main import lifespan


class FakeRedis:
    def __init__(self):
        self.closed = False

    async def aclose(self):
        self.closed = True


def test_lifespan_creates_and_closes_one_shared_redis_client(monkeypatch):
    client = FakeRedis()
    calls = []

    def from_url(*args, **kwargs):
        calls.append((args, kwargs))
        return client

    monkeypatch.setattr("app.main.Redis.from_url", from_url)
    monkeypatch.setattr(settings, "AXIS_REDIS_URL", "redis://shared")

    async def run():
        app = FastAPI()
        async with lifespan(app):
            assert app.state.axis_redis is client
            assert client.closed is False
        assert app.state.axis_redis is None

    asyncio.run(run())
    assert len(calls) == 1
    assert client.closed is True


def test_lifespan_without_redis_url_sets_none(monkeypatch):
    monkeypatch.setattr(settings, "AXIS_REDIS_URL", None)

    async def run():
        app = FastAPI()
        async with lifespan(app):
            assert app.state.axis_redis is None
        assert app.state.axis_redis is None

    asyncio.run(run())
