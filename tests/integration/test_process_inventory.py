"""
search_process_inventory (#221): one Indexer query over the process inventory of every agent,
on the 4.13+ and 5.x layouts, sharing scope and coverage with the package search.
"""

import json
import os
from datetime import datetime, timezone

os.environ.setdefault("AUTH_MODE", "none")

import pytest  # noqa: E402

from wazuh_mcp_server import process_inventory as pi  # noqa: E402
from wazuh_mcp_server import server as mcp_server  # noqa: E402
from wazuh_mcp_server import software_inventory as si  # noqa: E402
from wazuh_mcp_server.api import wcs  # noqa: E402
from wazuh_mcp_server.api.wazuh_indexer import WazuhIndexerClient  # noqa: E402
from wazuh_mcp_server.auth import AuthToken  # noqa: E402
from wazuh_mcp_server.clusters import ClusterRegistry  # noqa: E402
from wazuh_mcp_server.toolsets import TOOLSETS  # noqa: E402

W3WP_V4 = {
    "agent": {"id": "002", "name": "WIN-A", "host": {"ip": "10.0.0.2"}},
    "process": {
        "name": "w3wp.exe",
        "pid": 4120,
        "parent": {"pid": 812},
        "command_line": 'w3wp.exe -ap "DefaultAppPool"',
        "start": "2026-12-27T08:00:00Z",
    },
}
W3WP_V5 = {
    "wazuh": {
        "agent": {
            "id": "002",
            "name": "WIN-A",
            "host": {"ip": "10.0.0.2", "os": {"name": "Microsoft Windows Server 2019", "version": "10.0.17763"}},
        }
    },
    "process": W3WP_V4["process"],
    "state": {"modified_at": "2026-12-28T06:00:00Z"},
}
AGENTS = [
    {"id": "002", "name": "WIN-A", "status": "active", "os": {"platform": "windows"}},
    {"id": "004", "name": "WIN-C", "status": "active", "os": {"platform": "windows", "name": "Windows 11"}},
]


def _response(sources=(), total=None, with_inventory=("002",), **aggs):
    return {
        "_shards": {"total": 1, "failed": 0},
        "hits": {
            "total": {"value": len(sources) if total is None else total},
            "hits": [{"_source": s} for s in sources],
        },
        "aggregations": {
            "agents": {"value": 1 if sources else 0},
            "scope": {"in_scope": {"agents": {"buckets": [{"key": a} for a in with_inventory]}}},
            **aggs,
        },
    }


class _Indexer:
    _total_hits = staticmethod(WazuhIndexerClient._total_hits)

    def __init__(self, answers, v5):
        self.answers, self.v5, self.calls = answers, v5, []

    async def _is_v5(self):
        return self.v5

    async def search_state_index(self, index, body):
        self.calls.append((index, body))
        return self.answers.get(index)


class _Client:
    def __init__(self, answers, v5=False, agents=AGENTS):
        self._indexer_client = _Indexer(answers, v5)
        self.agents = agents

    async def _agent_select(self, fields):
        return fields

    async def _request(self, method, endpoint, params=None):
        items = [a for a in self.agents if params.get("agents_list") in (None, a["id"])]
        return {"data": {"affected_items": items[params["offset"] :], "total_affected_items": len(items)}}


class TestQuery:
    @pytest.mark.asyncio
    async def test_4x(self):
        client = _Client({pi.V4_PROCESSES_INDEX: _response([W3WP_V4])})
        data = (await pi.search_processes(client, name="w3wp.exe", name_contains="W3", command_line_contains="-ap"))[
            "data"
        ]
        index, body = client._indexer_client.calls[0]
        assert index == "wazuh-states-inventory-processes-*" and data["wazuh_major_version"] == 4
        assert body["query"]["bool"]["filter"] == [
            {"term": {"process.name": "w3wp.exe"}},
            {"wildcard": {"process.name": {"value": "*W3*", "case_insensitive": True}}},
            {"wildcard": {"process.command_line": {"value": "*-ap*", "case_insensitive": True}}},
        ]
        assert body["sort"][1] == {"agent.id": "asc"} and (body["from"], body["size"]) == (0, 100)
        assert data["processes"] == [
            {
                "agent_id": "002",
                "agent_name": "WIN-A",
                "agent_ip": "10.0.0.2",
                "name": "w3wp.exe",
                "pid": 4120,
                "ppid": 812,
                "command_line": 'w3wp.exe -ap "DefaultAppPool"',
                "start_time": "2026-12-27T08:00:00Z",
            }
        ]
        assert data["total_matches"] == 1 and data["has_more"] is False

    @pytest.mark.asyncio
    async def test_5x(self):
        client = _Client({wcs.INVENTORY_INDEX["processes"]: _response([W3WP_V5])}, v5=True)
        data = (await pi.search_processes(client, name_contains="w3wp", agent_id="002", os_platform="windows"))["data"]
        index, body = client._indexer_client.calls[0]
        assert index == "wazuh-states-inventory-processes" and data["wazuh_major_version"] == 5
        assert body["query"]["bool"]["filter"][0] == {"term": {"wazuh.agent.id": "002"}}
        assert "wazuh.agent.host.os.platform" in json.dumps(body["query"]["bool"]["filter"][1])
        row = data["processes"][0]
        assert row["os"] == "Microsoft Windows Server 2019 10.0.17763"
        assert row["inventory_scan_time"] == "2026-12-28T06:00:00Z"

    @pytest.mark.asyncio
    async def test_4x_os_platform_goes_through_the_system_inventory(self):
        system = {"_shards": {"total": 1}, "aggregations": {"agents": {"buckets": [{"key": "002"}]}}}
        client = _Client({pi.V4_PROCESSES_INDEX: _response([W3WP_V4]), si.V4_SYSTEM_INDEX: system})
        await pi.search_processes(client, os_platform="windows")
        (first, _), (_, body) = client._indexer_client.calls
        assert first == si.V4_SYSTEM_INDEX and body["query"]["bool"]["filter"] == [{"terms": {"agent.id": ["002"]}}]

    @pytest.mark.asyncio
    async def test_long_command_line_is_cut(self):
        long = {**W3WP_V4, "process": {**W3WP_V4["process"], "command_line": "x" * 5000}}
        client = _Client({pi.V4_PROCESSES_INDEX: _response([long])})
        row = (await pi.search_processes(client))["data"]["processes"][0]
        assert row["command_line"] == "x" * 500 + "..."

    @pytest.mark.asyncio
    async def test_missing_index_points_to_the_per_agent_tool(self):
        with pytest.raises(ValueError, match="get_agent_processes reads it one agent at a time"):
            await pi.search_processes(_Client({}), name="w3wp.exe")


class TestGroups:
    @pytest.mark.asyncio
    async def test_by_process(self):
        buckets = [
            {
                "key": "w3wp.exe",
                "doc_count": 54,
                "agents": {"value": 7},
                "agent_names": {"buckets": [{"key": "WIN-A"}, {"key": "WIN-B"}], "sum_other_doc_count": 5},
            },
            {"key": "W3WP.EXE", "doc_count": 1, "agents": {"value": 1}, "agent_names": {"buckets": [{"key": "X"}]}},
        ]
        answer = _response(total=55, groups={"buckets": buckets}, group_count={"value": 2})
        client = _Client({pi.V4_PROCESSES_INDEX: answer})
        data = (await pi.search_processes(client, name_contains="w3wp", group_by="process", limit=1))["data"]
        body = client._indexer_client.calls[0][1]
        assert body["size"] == 0 and body["aggs"]["groups"]["terms"]["size"] == 2
        assert data["groups"] == [
            {
                "name": "w3wp.exe",
                "instances": 54,
                "agents": 7,
                "agent_names": ["WIN-A", "WIN-B"],
                "agent_names_not_listed": True,
            }
        ]
        assert data["has_more"] is True and data["total_groups"] == 2 and "processes" not in data

    @pytest.mark.asyncio
    async def test_by_agent(self):
        buckets = [{"key": "002", "doc_count": 8, "name": {"buckets": [{"key": "WIN-A"}]}}]
        client = _Client({wcs.INVENTORY_INDEX["processes"]: _response(total=8, groups={"buckets": buckets})}, v5=True)
        data = (await pi.search_processes(client, name="w3wp.exe", group_by="agent"))["data"]
        assert client._indexer_client.calls[0][1]["aggs"]["groups"]["terms"]["field"] == "wazuh.agent.id"
        assert data["groups"] == [{"agent_id": "002", "agent_name": "WIN-A", "matches": 8}]


class TestCoverage:
    @pytest.mark.asyncio
    async def test_agents_without_a_process_inventory(self):
        client = _Client({pi.V4_PROCESSES_INDEX: _response([W3WP_V4])})
        data = (await pi.search_processes(client, name="w3wp.exe"))["data"]
        assert data["coverage"]["agents_in_scope"] == 2 and data["coverage"]["without_inventory"][0]["id"] == "004"
        assert "have no process inventory" in data["interpretation"]
        assert "not found is not the same as not running" in data["interpretation"]

    @pytest.mark.asyncio
    async def test_nothing_found_with_full_coverage(self):
        client = _Client({pi.V4_PROCESSES_INDEX: _response()}, agents=AGENTS[:1])
        data = (await pi.search_processes(client, name="mimikatz.exe"))["data"]
        assert data["interpretation"] == (
            "Every agent in scope has a process inventory, and none of them has a matching process."
        )

    @pytest.mark.asyncio
    async def test_package_wording_is_unchanged(self):
        client = _Client({si.V4_PACKAGES_INDEX: _response()}, agents=AGENTS[:1])
        data = (await si.search_software(client, name_contains="nothing"))["data"]
        assert data["interpretation"] == (
            "Every agent in scope has a package inventory, and none of them has a matching package."
        )


async def _call(monkeypatch, client, arguments):
    monkeypatch.setattr(mcp_server, "cluster_registry", ClusterRegistry({"default": client}, "default", False))
    session = mcp_server.MCPSession("t", None)
    session._auth_token = AuthToken(
        token="t", api_key_id="x", created_at=datetime.now(timezone.utc), scopes=["wazuh:read"]
    )
    result = await mcp_server.handle_tools_call({"name": "search_process_inventory", "arguments": arguments}, session)
    return result["isError"], result["content"][0]["text"]


class TestTool:
    @pytest.mark.asyncio
    async def test_call(self, monkeypatch):
        client = _Client({pi.V4_PROCESSES_INDEX: _response([W3WP_V4], with_inventory=("002", "004"))})
        error, text = await _call(monkeypatch, client, {"name": "w3wp.exe", "os_platform": "windows"})
        assert error and "os_platform needs the system inventory index" in text  # no system index in this fake
        error, text = await _call(monkeypatch, client, {"name": "w3wp.exe"})
        assert not error and text.startswith("Process Inventory:\n")
        data = json.loads(text.split("\n", 1)[1])["data"]
        assert data["processes"][0]["pid"] == 4120 and data["coverage"]["agents_without_inventory"] == 0

    @pytest.mark.asyncio
    async def test_without_indexer_is_an_error(self, monkeypatch):
        client = _Client({})
        client._indexer_client = None
        error, text = await _call(monkeypatch, client, {"name": "w3wp.exe"})
        assert error and "WAZUH_INDEXER_HOST" in text

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "arguments",
        [
            {"name": "a\nb"},
            {"name_contains": "x" * 257},
            {"command_line_contains": ["-enc"]},
            {"os_platform": "windows*"},
            {"group_by": "version"},
            {"limit": 501},
            {"limit": 500, "offset": 9501},
            {"agent_id": "../1"},
            {"coverage": "maybe"},
        ],
    )
    async def test_bad_arguments_are_refused_before_any_query(self, monkeypatch, arguments):
        client = _Client({pi.V4_PROCESSES_INDEX: _response()})
        error, _ = await _call(monkeypatch, client, arguments)
        assert error and client._indexer_client.calls == []

    def test_registered_read_only_in_the_agents_toolset(self):
        assert "search_process_inventory" in mcp_server.READ_SCOPE_TOOLS
        assert "search_process_inventory" not in mcp_server.WRITE_SCOPE_TOOLS
        assert "search_process_inventory" in TOOLSETS["agents"]
