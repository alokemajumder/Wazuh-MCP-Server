"""
get_agent_services, get_agent_hotfixes and get_agent_os (#221): the Manager's syscollector
endpoints on 4.x and the inventory indices on 5.x, in one response shape.
"""

import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

os.environ.setdefault("AUTH_MODE", "none")

import httpx  # noqa: E402
import pytest  # noqa: E402

from wazuh_mcp_server import server as mcp_server  # noqa: E402
from wazuh_mcp_server.api import wcs  # noqa: E402
from wazuh_mcp_server.api.wazuh_client import WazuhClient  # noqa: E402
from wazuh_mcp_server.auth import AuthToken  # noqa: E402
from wazuh_mcp_server.clusters import ClusterRegistry  # noqa: E402
from wazuh_mcp_server.config import WazuhConfig  # noqa: E402
from wazuh_mcp_server.toolsets import TOOLSETS  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
import check_wazuh_api  # noqa: E402


class Backend:
    """A Manager and an Indexer behind httpx.MockTransport."""

    def __init__(self, version, items=(), total=None, hits=(), status=200):
        self.requests = []  # (path, params)
        self.searches = []  # (index, body)
        self.items, self.total, self.hits, self.status = list(items), total, list(hits), status
        self.client = WazuhClient(
            WazuhConfig(
                wazuh_host="localhost",
                wazuh_user="u",
                wazuh_pass="p",
                wazuh_indexer_host="localhost",
                verify_ssl=False,
                wazuh_api_version=version,
            )
        )
        transport = httpx.MockTransport(self._handle)
        self.client.client = httpx.AsyncClient(transport=transport)
        self.client.token = "t"
        self.client._indexer_client.client = httpx.AsyncClient(transport=transport)
        self.client._indexer_client._initialized = True

    def _handle(self, request):
        path = request.url.path
        if path.endswith("/_search"):
            self.searches.append((path[1 : -len("/_search")], json.loads(request.content)))
            hits = {"total": {"value": len(self.hits)}, "hits": [{"_source": h} for h in self.hits]}
            return httpx.Response(200, json={"_shards": {"total": 1, "failed": 0}, "hits": hits})
        self.requests.append((path, dict(request.url.params)))
        total = len(self.items) if self.total is None else self.total
        return httpx.Response(self.status, json={"data": {"affected_items": self.items, "total_affected_items": total}})


async def call(monkeypatch, backend, name, arguments):
    monkeypatch.setattr(mcp_server, "cluster_registry", ClusterRegistry({"default": backend.client}, "default", False))
    session = mcp_server.MCPSession("test", None)
    session._auth_token = AuthToken(
        token="t", api_key_id="tester", created_at=datetime.now(timezone.utc), scopes=["wazuh:read"]
    )
    result = await mcp_server.handle_tools_call({"name": name, "arguments": arguments}, session)
    text = result["content"][0]["text"]
    return result.get("isError", False), (json.loads(text.split("\n", 1)[1]) if not result.get("isError") else text)


AGENT = {"wazuh": {"agent": {"id": "002"}}, "state": {"modified_at": "2026-12-28T06:00:00Z"}}
SERVICE_V4 = {"service": {"name": "W3SVC", "state": "RUNNING", "start_type": "AUTO_START"}, "process": {"pid": 812}}
SERVICE_V5 = {
    **AGENT,
    "service": {
        "name": "W3SVC",
        "state": "RUNNING",
        "start_type": "AUTO_START",
        "starts": {"on_mount": False},
        "target": {"type": "x", "address": None},
    },
    "process": {"pid": 812, "executable": "C:\\Windows\\system32\\svchost.exe", "user": {"name": "LocalSystem"}},
    "file": {"path": "C:\\Windows\\system32\\svchost.exe"},
}


class TestServices:
    @pytest.mark.asyncio
    async def test_4x_filters_go_into_q(self, monkeypatch):
        backend = Backend("4", [SERVICE_V4], total=260)
        arguments = {
            "agent_id": "002",
            "name": "W3SVC",
            "name_contains": "w3",
            "state": "RUNNING",
            "limit": 1,
            "offset": 5,
            "select": ["service.name", "service.state"],
        }
        error, result = await call(monkeypatch, backend, "get_agent_services", arguments)
        assert not error
        assert backend.requests == [
            (
                "/syscollector/002/services",
                {
                    "limit": "1",
                    "offset": "5",
                    "q": "service.name=W3SVC;service.name~w3;service.state=RUNNING",
                    "select": "service.name,service.state",
                },
            )
        ]
        assert result["data"]["affected_items"] == [SERVICE_V4]
        assert result["page"] == {
            "total_matches": 260,
            "returned": 1,
            "offset": 5,
            "has_more": True,
            "next_offset": 6,
        }

    @pytest.mark.asyncio
    async def test_4x_plain_call(self, monkeypatch):
        backend = Backend("4", [SERVICE_V4])
        await call(monkeypatch, backend, "get_agent_services", {"agent_id": "002"})
        assert backend.requests[0][1] == {"limit": "100"}

    @pytest.mark.asyncio
    async def test_manager_older_than_4_14_is_explained(self, monkeypatch):
        backend = Backend("4", status=404)
        error, text = await call(monkeypatch, backend, "get_agent_services", {"agent_id": "002"})
        assert error and "exists from Wazuh 4.14.0" in text

    @pytest.mark.asyncio
    async def test_other_manager_errors_are_not_relabelled(self, monkeypatch):
        backend = Backend("4", status=403)
        error, text = await call(monkeypatch, backend, "get_agent_services", {"agent_id": "002"})
        assert error and "4.14.0" not in text

    @pytest.mark.asyncio
    async def test_5x(self, monkeypatch):
        backend = Backend("5", hits=[SERVICE_V5])
        arguments = {"agent_id": "002", "name": "W3SVC", "name_contains": "w3", "state": "RUNNING"}
        error, result = await call(monkeypatch, backend, "get_agent_services", arguments)
        assert not error and backend.requests == []
        index, body = backend.searches[0]
        assert index == "wazuh-states-inventory-services"
        assert body["query"]["bool"]["filter"] == [
            {"term": {"wazuh.agent.id": "002"}},
            {"term": {"service.name": "W3SVC"}},
            {"term": {"service.state": "RUNNING"}},
            {"wildcard": {"service.name": {"value": "*w3*", "case_insensitive": True}}},
        ]
        assert body["sort"][0] == {"service.name": {"order": "asc", "missing": "_last"}}
        assert result["data"]["affected_items"] == [
            {
                "agent_id": "002",
                "service": {
                    "name": "W3SVC",
                    "state": "RUNNING",
                    "start_type": "AUTO_START",
                    "starts_on_mount": False,
                    "target_type": "x",
                },
                "process": {
                    "pid": 812,
                    "executable": "C:\\Windows\\system32\\svchost.exe",
                    "user_name": "LocalSystem",
                },
                "file": {"path": "C:\\Windows\\system32\\svchost.exe"},
                "scan": {"time": "2026-12-28T06:00:00Z"},
            }
        ]
        assert result["page"]["total_matches"] == 1 and result["page"]["has_more"] is False

    @pytest.mark.asyncio
    async def test_5x_select_and_window(self, monkeypatch):
        backend = Backend("5", hits=[SERVICE_V5])
        arguments = {"agent_id": "002", "select": ["service.name", "process.pid"]}
        _, result = await call(monkeypatch, backend, "get_agent_services", arguments)
        assert result["data"]["affected_items"] == [{"service": {"name": "W3SVC"}, "process": {"pid": 812}}]
        error, text = await call(
            monkeypatch, backend, "get_agent_services", {"agent_id": "002", "limit": 1000, "offset": 9001}
        )
        assert error and "offset + limit may not exceed 10,000" in text


class TestHotfixes:
    @pytest.mark.asyncio
    async def test_4x(self, monkeypatch):
        backend = Backend("4", [{"hotfix": "KB5034441", "scan": {"id": 1, "time": "t"}}], total=1)
        arguments = {"agent_id": "002", "hotfix": "KB5034441", "offset": 0, "limit": 10}
        error, result = await call(monkeypatch, backend, "get_agent_hotfixes", arguments)
        assert not error
        assert backend.requests == [("/syscollector/002/hotfixes", {"limit": "10", "hotfix": "KB5034441"})]
        assert result["data"]["affected_items"][0]["hotfix"] == "KB5034441" and result["page"]["returned"] == 1

    @pytest.mark.asyncio
    async def test_5x(self, monkeypatch):
        backend = Backend("5", hits=[{**AGENT, "package": {"hotfix": {"name": "KB5034441"}}}])
        error, result = await call(
            monkeypatch, backend, "get_agent_hotfixes", {"agent_id": "002", "hotfix": "KB5034441"}
        )
        assert not error
        index, body = backend.searches[0]
        assert index == "wazuh-states-inventory-hotfixes"
        assert body["query"]["bool"]["filter"][1] == {"term": {"package.hotfix.name": "KB5034441"}}
        assert result["data"]["affected_items"] == [
            {"agent_id": "002", "hotfix": "KB5034441", "scan": {"time": "2026-12-28T06:00:00Z"}}
        ]

    @pytest.mark.asyncio
    async def test_agent_without_hotfixes_is_an_empty_page(self, monkeypatch):
        backend = Backend("4")
        error, result = await call(monkeypatch, backend, "get_agent_hotfixes", {"agent_id": "001"})
        assert not error and result["data"]["affected_items"] == []
        assert result["page"] == {
            "total_matches": 0,
            "returned": 0,
            "offset": 0,
            "has_more": False,
            "next_offset": None,
        }


class TestOs:
    @pytest.mark.asyncio
    async def test_4x(self, monkeypatch):
        item = {"hostname": "WIN-A", "os": {"name": "Microsoft Windows Server 2019", "build": "17763.5329"}}
        backend = Backend("4", [item])
        error, result = await call(monkeypatch, backend, "get_agent_os", {"agent_id": "002"})
        assert not error and backend.requests == [("/syscollector/002/os", {})]
        assert result["data"]["affected_items"] == [item] and "page" not in result
        await call(monkeypatch, backend, "get_agent_os", {"agent_id": "002", "select": ["os.name", "os.build"]})
        assert backend.requests[-1][1] == {"select": "os.name,os.build"}

    @pytest.mark.asyncio
    async def test_5x(self, monkeypatch):
        host = {
            "hostname": "WIN-A",
            "architecture": "x86_64",
            "os": {
                "name": "Microsoft Windows Server 2019",
                "version": "10.0.17763",
                "build": "17763.5329",
                "type": "windows",
            },
        }
        backend = Backend("5", hits=[{**AGENT, "host": host}])
        error, result = await call(monkeypatch, backend, "get_agent_os", {"agent_id": "002"})
        assert not error
        index, body = backend.searches[0]
        assert index == "wazuh-states-inventory-system" and body["size"] == 1 and "sort" not in body
        assert result["data"]["affected_items"] == [
            {
                "agent_id": "002",
                "hostname": "WIN-A",
                "architecture": "x86_64",
                "os": host["os"],
                "scan": {"time": "2026-12-28T06:00:00Z"},
            }
        ]
        _, result = await call(monkeypatch, backend, "get_agent_os", {"agent_id": "002", "select": ["os.build"]})
        assert result["data"]["affected_items"] == [{"os": {"build": "17763.5329"}}]


class TestRegistration:
    NEW = ("get_agent_services", "get_agent_hotfixes", "get_agent_os")

    def test_read_only_tools_in_the_agents_toolset(self):
        for name in self.NEW:
            assert name in mcp_server.READ_SCOPE_TOOLS and name not in mcp_server.WRITE_SCOPE_TOOLS
            assert name in TOOLSETS["agents"]

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "name,arguments",
        [
            ("get_agent_services", {}),
            ("get_agent_services", {"agent_id": "002", "name": "a;b"}),
            ("get_agent_services", {"agent_id": "002", "name": "user@1000.service"}),
            ("get_agent_services", {"agent_id": "002", "state": "RUNNING,STOPPED"}),
            ("get_agent_services", {"agent_id": "002", "limit": 1001}),
            ("get_agent_hotfixes", {"agent_id": "002", "hotfix": "KB1 OR 1=1"}),
            ("get_agent_hotfixes", {"agent_id": "002", "offset": -1}),
            ("get_agent_os", {"agent_id": "../2"}),
            ("get_agent_os", {"agent_id": "002", "select": ["os.name;x"]}),
        ],
    )
    async def test_bad_arguments_never_reach_wazuh(self, monkeypatch, name, arguments):
        backend = Backend("4")
        error, _ = await call(monkeypatch, backend, name, arguments)
        assert error and backend.requests == [] and backend.searches == []

    def test_inventory_indices(self):
        for kind in ("services", "hotfixes", "system"):
            assert wcs.INVENTORY_INDEX[kind] == f"wazuh-states-inventory-{kind}"


class TestDriftCheck:
    def test_services_is_only_expected_from_4_14(self):
        services = ("get", "/syscollector/{agent_id}/services")
        assert services not in check_wazuh_api.endpoints_for("4.13.1")
        assert services in check_wazuh_api.endpoints_for("4.14.0")
        assert ("get", "/syscollector/{agent_id}/hotfixes") in check_wazuh_api.endpoints_for("4.8.0")
        assert check_wazuh_api.endpoints_for("5.0.0") is check_wazuh_api.ENDPOINTS_V5
