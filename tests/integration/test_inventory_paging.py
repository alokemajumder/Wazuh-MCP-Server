"""
Paging, server-side filters and field selection on get_agent_processes, get_agent_ports and
get_wazuh_agents (#221): the filters reach the Manager (4.x) or the Indexer (5.x) so that they
apply before the page is cut, and every result says where the page sits in the whole.
"""

import json
import os
from datetime import datetime, timezone

os.environ.setdefault("AUTH_MODE", "none")

import httpx  # noqa: E402
import pytest  # noqa: E402

from wazuh_mcp_server import server as mcp_server  # noqa: E402
from wazuh_mcp_server.api.wazuh_client import WazuhClient  # noqa: E402
from wazuh_mcp_server.auth import AuthToken  # noqa: E402
from wazuh_mcp_server.clusters import ClusterRegistry  # noqa: E402
from wazuh_mcp_server.config import WazuhConfig  # noqa: E402


class Backend:
    """A Manager and an Indexer behind httpx.MockTransport."""

    def __init__(self, version, items=(), total=None, hits=(), hit_total=None):
        self.requests = []  # (path, params)
        self.searches = []  # (index, body)
        self.items, self.total = list(items), total
        self.hits, self.hit_total = list(hits), hit_total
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
            total = len(self.hits) if self.hit_total is None else self.hit_total
            hits = {"total": {"value": total}, "hits": [{"_source": h} for h in self.hits]}
            return httpx.Response(200, json={"_shards": {"total": 1, "failed": 0}, "hits": hits})
        self.requests.append((path, dict(request.url.params)))
        total = len(self.items) if self.total is None else self.total
        return httpx.Response(200, json={"data": {"affected_items": self.items, "total_affected_items": total}})


async def call(monkeypatch, backend, name, arguments):
    monkeypatch.setattr(mcp_server, "cluster_registry", ClusterRegistry({"default": backend.client}, "default", False))
    session = mcp_server.MCPSession("test", None)
    session._auth_token = AuthToken(
        token="t", api_key_id="tester", created_at=datetime.now(timezone.utc), scopes=["wazuh:read"]
    )
    result = await mcp_server.handle_tools_call({"name": name, "arguments": arguments}, session)
    text = result["content"][0]["text"]
    return result.get("isError", False), (json.loads(text.split("\n", 1)[1]) if not result.get("isError") else text)


W3WP = {"pid": "4120", "name": "w3wp.exe", "ppid": 812, "euser": "IIS APPPOOL", "scan": {"id": 0, "time": "t"}}
W3WP_V5 = {
    "wazuh": {"agent": {"id": "001"}},
    "process": {"pid": 4120, "name": "w3wp.exe", "parent": {"pid": 812}, "command_line": "w3wp -ap x"},
    "state": {"modified_at": "2026-12-28T06:00:00Z"},
}


class TestProcesses4x:
    @pytest.mark.asyncio
    async def test_default_call_is_unchanged_and_gains_a_page(self, monkeypatch):
        backend = Backend("4", [W3WP], total=1644)
        error, result = await call(monkeypatch, backend, "get_agent_processes", {"agent_id": "001", "limit": 1})
        assert not error
        assert backend.requests == [("/syscollector/001/processes", {"limit": "1"})]
        assert result["data"]["affected_items"] == [W3WP] and result["data"]["total_affected_items"] == 1644
        assert result["page"] == {
            "total_matches": 1644,
            "returned": 1,
            "offset": 0,
            "has_more": True,
            "next_offset": 1,
        }

    @pytest.mark.asyncio
    async def test_filters_offset_and_select_go_to_the_manager(self, monkeypatch):
        backend = Backend("4", [W3WP], total=1001)
        arguments = {
            "agent_id": "001",
            "limit": 500,
            "offset": 1000,
            "name": "w3wp.exe",
            "pid": 4120,
            "ppid": 812,
            "state": "S",
            "euser": "IIS APPPOOL",
            "select": ["name", "pid", "scan.time", "name"],
        }
        error, result = await call(monkeypatch, backend, "get_agent_processes", arguments)
        assert not error
        assert backend.requests[0][1] == {
            "limit": "500",
            "offset": "1000",
            "name": "w3wp.exe",
            "pid": "4120",
            "ppid": "812",
            "state": "S",
            "euser": "IIS APPPOOL",
            "select": "name,pid,scan.time",
        }
        assert result["page"] == {
            "total_matches": 1001,
            "returned": 1,
            "offset": 1000,
            "has_more": False,
            "next_offset": None,
        }

    @pytest.mark.asyncio
    async def test_partial_name_is_a_like_query(self, monkeypatch):
        backend = Backend("4", [W3WP])
        await call(monkeypatch, backend, "get_agent_processes", {"agent_id": "001", "name_contains": "w3wp"})
        assert backend.requests[0][1] == {"limit": "100", "q": "name~w3wp"}


class TestProcesses5x:
    @pytest.mark.asyncio
    async def test_filters_and_page_become_an_indexer_query(self, monkeypatch):
        backend = Backend("5", hits=[W3WP_V5], hit_total=1644)
        arguments = {
            "agent_id": "001",
            "limit": 500,
            "offset": 1000,
            "name": "w3wp.exe",
            "name_contains": "W3",
            "pid": 4120,
            "ppid": 812,
        }
        error, result = await call(monkeypatch, backend, "get_agent_processes", arguments)
        assert not error and backend.requests == []
        index, body = backend.searches[0]
        assert index == "wazuh-states-inventory-processes"
        assert body["query"]["bool"]["filter"] == [
            {"term": {"wazuh.agent.id": "001"}},
            {"term": {"process.name": "w3wp.exe"}},
            {"term": {"process.pid": 4120}},
            {"term": {"process.parent.pid": 812}},
            {"wildcard": {"process.name": {"value": "*W3*", "case_insensitive": True}}},
        ]
        assert (body["from"], body["size"]) == (1000, 500)
        assert body["sort"][0] == {"process.pid": {"order": "asc", "missing": "_last"}}
        assert result["page"] == {
            "total_matches": 1644,
            "returned": 1,
            "offset": 1000,
            "has_more": True,
            "next_offset": 1001,
        }
        assert result["data"]["affected_items"][0]["name"] == "w3wp.exe"

    @pytest.mark.asyncio
    async def test_select_is_applied_to_the_records(self, monkeypatch):
        backend = Backend("5", hits=[W3WP_V5])
        arguments = {"agent_id": "001", "select": ["name", "pid", "scan.time", "euser"]}
        _, result = await call(monkeypatch, backend, "get_agent_processes", arguments)
        assert result["data"]["affected_items"] == [
            {"name": "w3wp.exe", "pid": 4120, "scan": {"time": "2026-12-28T06:00:00Z"}}
        ]

    @pytest.mark.asyncio
    async def test_euser_is_refused_because_5x_does_not_record_it(self, monkeypatch):
        backend = Backend("5")
        error, text = await call(monkeypatch, backend, "get_agent_processes", {"agent_id": "001", "euser": "root"})
        assert error and "does not record euser" in text and backend.searches == []

    @pytest.mark.asyncio
    async def test_window_limit(self, monkeypatch):
        backend = Backend("5")
        arguments = {"agent_id": "001", "limit": 1000, "offset": 9500}
        error, text = await call(monkeypatch, backend, "get_agent_processes", arguments)
        assert error and "offset + limit may not exceed 10,000" in text and backend.searches == []

    @pytest.mark.asyncio
    async def test_first_page_sends_no_from(self, monkeypatch):
        backend = Backend("5", hits=[W3WP_V5])
        await call(monkeypatch, backend, "get_agent_processes", {"agent_id": "001"})
        assert "from" not in backend.searches[0][1]


class TestPorts:
    @pytest.mark.asyncio
    async def test_4x(self, monkeypatch):
        backend = Backend("4", [{"local": {"port": 443}, "protocol": "tcp"}], total=3)
        arguments = {
            "agent_id": "001",
            "protocol": "tcp",
            "local_port": 443,
            "state": "listening",
            "process": "nginx",
            "offset": 2,
            "select": ["local.port", "protocol"],
        }
        error, result = await call(monkeypatch, backend, "get_agent_ports", arguments)
        assert not error
        assert backend.requests == [
            (
                "/syscollector/001/ports",
                {
                    "limit": "100",
                    "offset": "2",
                    "protocol": "tcp",
                    "local.port": "443",
                    "state": "listening",
                    "process": "nginx",
                    "select": "local.port,protocol",
                },
            )
        ]
        assert result["page"]["total_matches"] == 3 and result["page"]["has_more"] is False

    @pytest.mark.asyncio
    async def test_5x(self, monkeypatch):
        hit = {
            "wazuh": {"agent": {"id": "001"}},
            "source": {"ip": "0.0.0.0", "port": 443},
            "network": {"transport": "tcp"},
            "process": {"name": "nginx", "pid": 77},
        }
        backend = Backend("5", hits=[hit])
        arguments = {"agent_id": "001", "protocol": "tcp", "local_port": 443, "process": "nginx"}
        error, result = await call(monkeypatch, backend, "get_agent_ports", arguments)
        assert not error
        index, body = backend.searches[0]
        assert index == "wazuh-states-inventory-ports"
        assert body["query"]["bool"]["filter"][1:] == [
            {"term": {"network.transport": "tcp"}},
            {"term": {"source.port": 443}},
            {"term": {"process.name": "nginx"}},
        ]
        assert result["data"]["affected_items"][0]["local"] == {"ip": "0.0.0.0", "port": 443}
        assert result["page"]["returned"] == 1 and result["page"]["has_more"] is False


class TestAgents:
    @pytest.mark.asyncio
    async def test_filters_offset_and_select(self, monkeypatch):
        backend = Backend("4", [{"id": "002", "name": "WIN-A"}], total=172)
        arguments = {
            "status": "active",
            "os_platform": "windows",
            "group": "web-servers",
            "name": "WIN-A",
            "limit": 1,
            "offset": 100,
            "select": ["id", "name", "os.name", "node_name"],
        }
        error, result = await call(monkeypatch, backend, "get_wazuh_agents", arguments)
        assert not error
        assert backend.requests[0] == (
            "/agents",
            {
                "status": "active",
                "limit": "1",
                "os.platform": "windows",
                "group": "web-servers",
                "name": "WIN-A",
                "offset": "100",
                "select": "id,name,os.name,node_name",
            },
        )
        assert result["page"] == {
            "total_matches": 172,
            "returned": 1,
            "offset": 100,
            "has_more": True,
            "next_offset": 101,
        }

    @pytest.mark.asyncio
    async def test_5x_drops_fields_the_manager_no_longer_has(self, monkeypatch):
        backend = Backend("5", [{"id": "002"}])
        await call(monkeypatch, backend, "get_wazuh_agents", {"select": ["id", "node_name"]})
        assert backend.requests[-1][1]["select"] == "id"

    @pytest.mark.asyncio
    async def test_plain_call_sends_only_the_limit(self, monkeypatch):
        backend = Backend("4", [{"id": "002"}])
        _, result = await call(monkeypatch, backend, "get_wazuh_agents", {})
        assert backend.requests[0][1] == {"limit": "100"} and result["page"]["has_more"] is False


class TestValidation:
    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "name,arguments",
        [
            ("get_agent_processes", {"name": "a;b"}),
            ("get_agent_processes", {"name": "Code Helper (GPU)"}),
            ("get_agent_processes", {"name_contains": "w3wp*"}),
            ("get_agent_processes", {"name_contains": "a,b"}),
            ("get_agent_processes", {"pid": -1}),
            ("get_agent_processes", {"pid": "abc"}),
            ("get_agent_processes", {"ppid": True}),
            ("get_agent_processes", {"state": "S\nR"}),
            ("get_agent_processes", {"offset": -1}),
            ("get_agent_processes", {"offset": 1_000_001}),
            ("get_agent_processes", {"select": "name"}),
            ("get_agent_processes", {"select": ["name;drop"]}),
            ("get_agent_processes", {"select": [f"f{n}" for n in range(21)]}),
            ("get_agent_ports", {"local_port": 65536}),
            ("get_agent_ports", {"protocol": "tcp udp"}),
            ("get_agent_ports", {"process": ["nginx"]}),
            ("get_wazuh_agents", {"os_platform": "windows,linux"}),
            ("get_wazuh_agents", {"group": "a/b"}),
            ("get_wazuh_agents", {"name": "x" * 257}),
        ],
    )
    async def test_bad_arguments_never_reach_wazuh(self, monkeypatch, name, arguments):
        backend = Backend("4")
        error, _ = await call(monkeypatch, backend, name, {"agent_id": "001", **arguments})
        assert error and backend.requests == [] and backend.searches == []

    def test_new_parameters_are_in_the_schemas(self):
        session = mcp_server.MCPSession("test", None)
        session._auth_token = AuthToken(
            token="t", api_key_id="tester", created_at=datetime.now(timezone.utc), scopes=["wazuh:read"]
        )
        import asyncio

        tools = {t["name"]: t for t in asyncio.run(mcp_server.handle_tools_list({}, session))["tools"]}
        for name, expected in (
            ("get_agent_processes", {"offset", "name", "name_contains", "pid", "ppid", "state", "euser", "select"}),
            ("get_agent_ports", {"offset", "protocol", "local_port", "state", "process", "select"}),
            ("get_wazuh_agents", {"offset", "os_platform", "group", "name", "select"}),
        ):
            schema = tools[name]["inputSchema"]
            assert expected <= set(schema["properties"]), name
            assert schema["additionalProperties"] is False
