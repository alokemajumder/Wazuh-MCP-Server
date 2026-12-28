"""Outgoing Manager rate limiting is independent of incoming HTTP traffic (#220)."""

import asyncio
import json
import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from wazuh_mcp_server.api import wazuh_client
from wazuh_mcp_server.config import ConfigurationError, ServerConfig, WazuhConfig

SETTING = "WAZUH_API_MAX_REQUESTS_PER_MINUTE"


@pytest.fixture
def manager_env(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("AUTH_MODE", "none")
    monkeypatch.setenv("WAZUH_HOST", "localhost")
    monkeypatch.setenv("WAZUH_USER", "test")
    monkeypatch.setenv("WAZUH_PASS", "test")
    monkeypatch.delenv(SETTING, raising=False)


def test_default_limit(manager_env, monkeypatch):
    monkeypatch.setenv("RATE_LIMIT_REQUESTS", "600")
    assert ServerConfig.from_env().WAZUH_API_MAX_REQUESTS_PER_MINUTE == 100
    assert WazuhConfig.from_env().max_requests_per_minute == 100


@pytest.mark.parametrize("value", ["0", "-1", "1.5", "invalid", ""])
def test_invalid_limit_rejected(manager_env, monkeypatch, value):
    monkeypatch.setenv(SETTING, value)
    for config in (ServerConfig, WazuhConfig):
        with pytest.raises(ConfigurationError, match=SETTING):
            config.from_env()


def test_server_limits_are_independent(manager_env, monkeypatch, tmp_path):
    cluster = {"id": "other", "wazuh_host": "other.example.com", "wazuh_user": "test", "wazuh_pass": "test"}
    path = tmp_path / "clusters.json"
    path.write_text(json.dumps({"clusters": [cluster]}))
    monkeypatch.setenv("WAZUH_CLUSTERS_FILE", str(path))
    monkeypatch.setenv("RATE_LIMIT_REQUESTS", "600")
    monkeypatch.setenv("RATE_LIMIT_WINDOW", "30")
    monkeypatch.setenv(SETTING, "300")
    assert WazuhConfig.from_env().max_requests_per_minute == 300

    # The server constructs its clients and HTTP limiter at import time.
    code = """
from wazuh_mcp_server import server
print(server.rate_limiter.max_requests, server.rate_limiter.window_seconds,
      server.wazuh_client._max_requests_per_minute,
      server.cluster_registry.get("other")._max_requests_per_minute)
"""
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, check=True)
    assert out.stdout.splitlines()[-1] == b"600 30 300 300"


def _client(monkeypatch, limit):
    config = WazuhConfig(wazuh_host="localhost", wazuh_user="test", wazuh_pass="test", max_requests_per_minute=limit)
    client = wazuh_client.WazuhClient(config)
    clock = SimpleNamespace(now=0.0)

    async def sleep(delay):
        deadline = clock.now + delay
        await asyncio.sleep(0)  # Let concurrent waiters run before the deadline.
        clock.now = max(clock.now, deadline)

    # Replace only the client's clock and sleep, leaving the event loop's clock intact.
    monkeypatch.setattr(wazuh_client, "time", SimpleNamespace(monotonic=lambda: clock.now))
    monkeypatch.setattr(wazuh_client, "asyncio", SimpleNamespace(sleep=sleep))
    return client, clock


@pytest.mark.asyncio
async def test_limit_above_old_history_size(monkeypatch):
    client, clock = _client(monkeypatch, 300)
    for _ in range(300):
        await client._rate_limit_check()
    assert clock.now == 0
    await client._rate_limit_check()
    assert clock.now == 60


@pytest.mark.asyncio
async def test_concurrent_calls_take_distinct_slots(monkeypatch):
    client, clock = _client(monkeypatch, 2)
    await client._rate_limit_check()
    clock.now = 10
    await client._rate_limit_check()

    async def admit():
        await client._rate_limit_check()
        return clock.now

    admitted = await asyncio.gather(admit(), admit())
    assert admitted == [60, 70]


@pytest.mark.asyncio
async def test_cancelling_waiter_preserves_capacity(monkeypatch):
    client, clock = _client(monkeypatch, 1)
    send = AsyncMock(return_value={"data": {}})
    monkeypatch.setattr(client, "_request_with_resilience", send)
    await client._request("GET", "/agents")
    clock.now = 10
    waiting = asyncio.create_task(client._request("GET", "/agents"))
    await asyncio.sleep(0)
    waiting.cancel()
    with pytest.raises(asyncio.CancelledError):
        await waiting
    assert send.await_count == 1
    assert clock.now == 10

    await asyncio.wait_for(client._request("GET", "/agents"), timeout=1)
    assert send.await_count == 2
    assert clock.now == 60
