"""
search_installed_software (#173): one Indexer query over the package inventory of every agent,
on the 4.13+ and 5.x layouts, with the agents that have no inventory reported beside the matches.
"""

import json
import os
from datetime import datetime, timezone

os.environ.setdefault("AUTH_MODE", "none")

import httpx  # noqa: E402
import pytest  # noqa: E402

from wazuh_mcp_server import completeness  # noqa: E402
from wazuh_mcp_server import server as mcp_server  # noqa: E402
from wazuh_mcp_server import software_inventory as si  # noqa: E402
from wazuh_mcp_server.api import wcs  # noqa: E402
from wazuh_mcp_server.api.wazuh_indexer import WazuhIndexerClient  # noqa: E402
from wazuh_mcp_server.auth import AuthToken  # noqa: E402
from wazuh_mcp_server.clusters import ClusterRegistry  # noqa: E402
from wazuh_mcp_server.toolsets import TOOLSETS  # noqa: E402

OFFICE_V4 = {
    "agent": {"id": "002", "name": "WIN-A", "host": {"ip": "10.0.0.2"}},
    "package": {
        "name": "Microsoft Office Professional Plus 2016",
        "version": "16.0.4266.1001",
        "architecture": "x86_64",
        "vendor": "Microsoft Corporation",
        "type": "win",
    },
}
OFFICE_V5 = {
    "wazuh": {
        "agent": {
            "id": "002",
            "name": "WIN-A",
            "host": {"ip": "10.0.0.2", "os": {"name": "Microsoft Windows 10 Pro", "version": "10.0.19045"}},
        }
    },
    "package": OFFICE_V4["package"],
    "state": {"modified_at": "2026-12-27T10:00:00Z"},
}
AGENTS = [
    {"id": "002", "name": "WIN-A", "status": "active", "os": {"platform": "windows", "name": "Windows 10"}},
    {"id": "003", "name": "WIN-B", "status": "disconnected", "os": {"platform": "windows", "name": "Windows 11"}},
    {"id": "005", "name": "WIN-C", "status": "active", "version": "Wazuh v4.14.12", "os": {"platform": "windows"}},
    {"id": "006", "name": "new", "status": "never_connected"},
    {"id": "007", "name": "web-01", "status": "active", "os": {"platform": "ubuntu"}},
]


def _response(sources=(), total=None, with_inventory=("002", "003"), **aggs):
    return {
        "_shards": {"total": 1, "failed": 0},
        "hits": {
            "total": {"value": len(sources) if total is None else total},
            "hits": [{"_source": s} for s in sources],
        },
        "aggregations": {
            "agents": {"value": len({json.dumps(s.get("agent") or s.get("wazuh")) for s in sources})},
            "scope": {"in_scope": {"agents": {"buckets": [{"key": a} for a in with_inventory]}}},
            **aggs,
        },
    }


class _Indexer:
    _total_hits = staticmethod(WazuhIndexerClient._total_hits)

    def __init__(self, answers, v5=False):
        self.answers = answers
        self.v5 = v5
        self.calls = []

    async def _is_v5(self):
        return self.v5

    async def search_state_index(self, index, body):
        self.calls.append((index, body))
        return self.answers.get(index)


class _Client:
    def __init__(self, answers, v5=False, agents=AGENTS, manager_error=None):
        self._indexer_client = _Indexer(answers, v5)
        self.agents = agents
        self.manager_error = manager_error
        self.requests = []

    async def _agent_select(self, fields):
        return fields

    async def _request(self, method, endpoint, params=None):
        self.requests.append((endpoint, params))
        if self.manager_error:
            raise self.manager_error
        items = [a for a in self.agents if params.get("agents_list") in (None, a["id"])]
        page = items[params["offset"] : params["offset"] + params["limit"]]
        return {"data": {"affected_items": page, "total_affected_items": len(items)}}


def _filters(body):
    return body["query"]["bool"]["filter"]


class TestQuery:
    @pytest.mark.asyncio
    async def test_4x_reads_the_cluster_indices_with_agent_fields(self):
        client = _Client({si.V4_PACKAGES_INDEX: _response([OFFICE_V4])})
        data = (await si.search_software(client, name_contains="Office", vendor="microsoft", architecture="x86_64"))[
            "data"
        ]
        index, body = client._indexer_client.calls[0]
        assert index == "wazuh-states-inventory-packages-*" and data["wazuh_major_version"] == 4
        assert _filters(body) == [
            {"wildcard": {"package.name": {"value": "*Office*", "case_insensitive": True}}},
            {"wildcard": {"package.vendor": {"value": "*microsoft*", "case_insensitive": True}}},
            {"term": {"package.architecture": {"value": "x86_64", "case_insensitive": True}}},
        ]
        assert body["sort"][:2] == [{"package.name": "asc"}, {"agent.id": "asc"}]
        assert body["from"] == 0 and body["size"] == 100 and body["track_total_hits"] is True
        assert data["packages"] == [
            {
                "agent_id": "002",
                "agent_name": "WIN-A",
                "agent_ip": "10.0.0.2",
                "package_name": "Microsoft Office Professional Plus 2016",
                "version": "16.0.4266.1001",
                "architecture": "x86_64",
                "vendor": "Microsoft Corporation",
                "format": "win",
            }
        ]
        assert data["total_matches"] == 1 and data["returned"] == 1 and data["has_more"] is False
        assert data["filters"] == {"name_contains": "Office", "vendor": "microsoft", "architecture": "x86_64"}

    @pytest.mark.asyncio
    async def test_5x_reads_the_alias_with_wazuh_agent_fields(self):
        client = _Client({wcs.INVENTORY_INDEX["packages"]: _response([OFFICE_V5])}, v5=True)
        data = (await si.search_software(client, package_name="bash", agent_id="002", os_platform="Windows"))["data"]
        index, body = client._indexer_client.calls[0]
        assert index == "wazuh-states-inventory-packages" and data["wazuh_major_version"] == 5
        platform = {"value": "Windows", "case_insensitive": True}
        assert _filters(body) == [
            {"term": {"wazuh.agent.id": "002"}},
            {
                "bool": {
                    "should": [
                        {"term": {"wazuh.agent.host.os.platform": platform}},
                        {"term": {"wazuh.agent.host.os.type": platform}},
                    ],
                    "minimum_should_match": 1,
                }
            },
            {"term": {"package.name": "bash"}},
        ]
        row = data["packages"][0]
        assert row["os"] == "Microsoft Windows 10 Pro 10.0.19045"
        assert row["inventory_scan_time"] == "2026-12-27T10:00:00Z" and row["agent_id"] == "002"

    @pytest.mark.asyncio
    async def test_4x_os_platform_is_resolved_through_the_system_inventory(self):
        system = {"_shards": {"total": 1}, "aggregations": {"agents": {"buckets": [{"key": "002"}, {"key": "003"}]}}}
        client = _Client({si.V4_PACKAGES_INDEX: _response([OFFICE_V4]), si.V4_SYSTEM_INDEX: system})
        await si.search_software(client, os_platform="windows")
        (first, system_body), (_, body) = client._indexer_client.calls
        assert first == "wazuh-states-inventory-system-*"
        assert system_body["query"]["bool"]["should"][0] == {
            "term": {"host.os.platform": {"value": "windows", "case_insensitive": True}}
        }
        assert _filters(body) == [{"terms": {"agent.id": ["002", "003"]}}]

    @pytest.mark.asyncio
    async def test_4x_os_platform_without_the_system_index_is_an_error(self):
        client = _Client({si.V4_PACKAGES_INDEX: _response([OFFICE_V4])})
        with pytest.raises(ValueError, match="os_platform needs the system inventory index"):
            await si.search_software(client, os_platform="windows")

    @pytest.mark.parametrize("text,value", [("C++ *beta?", "*C++ \\*beta\\?*"), ("a\\b", "*a\\\\b*")])
    def test_wildcard_characters_in_a_name_are_literal(self, text, value):
        assert si._contains("package.name", text)["wildcard"]["package.name"]["value"] == value

    @pytest.mark.asyncio
    async def test_missing_index_says_which_versions_have_it(self):
        with pytest.raises(ValueError, match="Wazuh writes it from 4.13"):
            await si.search_software(_Client({}), name_contains="office")

    @pytest.mark.asyncio
    async def test_paging(self):
        client = _Client({si.V4_PACKAGES_INDEX: _response([OFFICE_V4], total=7)})
        data = (await si.search_software(client, limit=1, offset=3))["data"]
        body = client._indexer_client.calls[0][1]
        assert (body["from"], body["size"]) == (3, 1)
        assert data["total_matches"] == 7 and data["offset"] == 3 and data["has_more"] is True


class TestGroups:
    @pytest.mark.asyncio
    async def test_by_package(self):
        buckets = [
            {
                "key": "Microsoft Office Professional Plus 2016",
                "doc_count": 5,
                "agents": {"value": 4},
                "versions": {
                    "buckets": [{"key": "16.0.1", "doc_count": 3}, {"key": "16.0.2", "doc_count": 2}],
                    "sum_other_doc_count": 0,
                },
            },
            {"key": "Office 365", "doc_count": 1, "agents": {"value": 1}, "versions": {"buckets": []}},
        ]
        answer = _response(total=6, groups={"buckets": buckets}, group_count={"value": 9})
        client = _Client({si.V4_PACKAGES_INDEX: answer})
        data = (await si.search_software(client, name_contains="office", group_by="package", limit=1))["data"]
        body = client._indexer_client.calls[0][1]
        assert body["size"] == 0 and "sort" not in body
        assert body["aggs"]["groups"]["terms"] == {
            "field": "package.name",
            "size": 2,  # one more than the page
            "order": [{"_count": "desc"}, {"_key": "asc"}],
        }
        assert data["groups"] == [
            {
                "package_name": "Microsoft Office Professional Plus 2016",
                "installations": 5,
                "agents": 4,
                "versions": {"16.0.1": 3, "16.0.2": 2},
            }
        ]
        assert data["has_more"] is True and data["total_groups"] == 9 and "packages" not in data

    @pytest.mark.asyncio
    async def test_by_version_reports_matches_without_a_version(self):
        buckets = [{"key": ["openssl", "3.0.2"], "doc_count": 4, "agents": {"value": 4}}]
        answer = _response(total=6, groups={"buckets": buckets, "sum_other_doc_count": 0})
        client = _Client({si.V4_PACKAGES_INDEX: answer})
        data = (await si.search_software(client, group_by="version"))["data"]
        terms = client._indexer_client.calls[0][1]["aggs"]["groups"]["multi_terms"]["terms"]
        assert terms == [{"field": "package.name"}, {"field": "package.version"}]
        assert data["groups"] == [{"package_name": "openssl", "version": "3.0.2", "installations": 4, "agents": 4}]
        assert data["matches_without_version"] == 2 and data["has_more"] is False

    @pytest.mark.asyncio
    async def test_by_agent(self):
        buckets = [{"key": "002", "doc_count": 3, "name": {"buckets": [{"key": "WIN-A"}]}}]
        client = _Client({wcs.INVENTORY_INDEX["packages"]: _response(total=3, groups={"buckets": buckets})}, v5=True)
        data = (await si.search_software(client, vendor="microsoft", group_by="agent"))["data"]
        assert client._indexer_client.calls[0][1]["aggs"]["groups"]["terms"]["field"] == "wazuh.agent.id"
        assert data["groups"] == [{"agent_id": "002", "agent_name": "WIN-A", "matches": 3}]


class TestCoverage:
    @pytest.mark.asyncio
    async def test_agents_without_an_inventory_are_named(self):
        client = _Client({si.V4_PACKAGES_INDEX: _response([OFFICE_V4], with_inventory=("002", "003", "007"))})
        data = (await si.search_software(client, name_contains="office"))["data"]
        scope = client._indexer_client.calls[0][1]["aggs"]["scope"]
        assert scope["global"] == {} and scope["aggs"]["in_scope"]["filter"] == {"bool": {"filter": []}}
        assert data["coverage"] == {
            "agents_with_inventory": 3,
            "agents_in_scope": 4,  # 006 never connected, so no inventory is expected of it
            "agents_without_inventory": 1,
            "disconnected_agents_with_inventory": 1,
            "without_inventory": [
                {"id": "005", "name": "WIN-C", "status": "active", "version": "Wazuh v4.14.12", "os": "windows"}
            ],
        }
        assert "1 agent(s) in scope have no package inventory" in data["interpretation"]
        assert "1 agent(s) are disconnected" in data["interpretation"]

    @pytest.mark.asyncio
    async def test_scope_follows_os_platform_and_agent_id(self):
        system = {"_shards": {"total": 1}, "aggregations": {"agents": {"buckets": [{"key": "002"}, {"key": "003"}]}}}
        client = _Client({si.V4_PACKAGES_INDEX: _response(), si.V4_SYSTEM_INDEX: system})
        data = (await si.search_software(client, name_contains="office", os_platform="Windows"))["data"]
        body = client._indexer_client.calls[1][1]
        assert body["aggs"]["scope"]["aggs"]["in_scope"]["filter"] == {
            "bool": {"filter": [{"terms": {"agent.id": ["002", "003"]}}]}
        }
        coverage = data["coverage"]
        assert coverage["agents_in_scope"] == 3 and coverage["without_inventory"][0]["id"] == "005"  # not web-01

        client = _Client({si.V4_PACKAGES_INDEX: _response(with_inventory=())})
        data = (await si.search_software(client, agent_id="005"))["data"]
        assert client.requests[0][1]["agents_list"] == "005"
        assert data["coverage"]["agents_in_scope"] == 1 and data["coverage"]["agents_without_inventory"] == 1

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "os_platform,missing",
        [("ubuntu", ["008"]), ("linux", ["008"]), ("Linux", ["008"]), ("darwin", ["010"]), ("macos", ["010"])],
    )
    @pytest.mark.parametrize("v5", [False, True])
    async def test_an_os_type_scopes_coverage_like_the_search(self, os_platform, missing, v5):
        # 007 and 009 have packages; 008 (ubuntu) and 010 (darwin) have no inventory of any kind,
        # so only the Manager knows them
        agents = [
            {"id": "007", "name": "web-01", "status": "active", "os": {"platform": "ubuntu"}},
            {"id": "008", "name": "web-02", "status": "active", "os": {"platform": "ubuntu"}},
            {"id": "009", "name": "mac-01", "status": "active", "os": {"platform": "darwin"}},
            {"id": "010", "name": "mac-02", "status": "active", "os": {"platform": "darwin"}},
            {"id": "002", "name": "WIN-A", "status": "active", "os": {"platform": "windows"}},
        ]
        linux = os_platform.lower() in ("ubuntu", "linux")
        have = ("007",) if linux else ("009",)
        index = wcs.INVENTORY_INDEX["packages"] if v5 else si.V4_PACKAGES_INDEX
        system = {"_shards": {"total": 1}, "aggregations": {"agents": {"buckets": [{"key": a} for a in have]}}}
        client = _Client({index: _response(with_inventory=have), si.V4_SYSTEM_INDEX: system}, v5=v5, agents=agents)
        coverage = (await si.search_software(client, name_contains="x", os_platform=os_platform))["data"]["coverage"]
        assert [a["id"] for a in coverage["without_inventory"]] == missing
        assert coverage["agents_in_scope"] == 2 and coverage["agents_without_inventory"] == 1

    @pytest.mark.asyncio
    async def test_4x_agents_the_system_inventory_puts_on_the_platform_are_in_scope(self):
        # 011 has a system inventory saying linux but the Manager record has no OS yet
        agents = [{"id": "011", "name": "new-01", "status": "active"}]
        system = {"_shards": {"total": 1}, "aggregations": {"agents": {"buckets": [{"key": "011"}]}}}
        client = _Client(
            {si.V4_PACKAGES_INDEX: _response(with_inventory=()), si.V4_SYSTEM_INDEX: system}, agents=agents
        )
        coverage = (await si.search_software(client, os_platform="linux"))["data"]["coverage"]
        assert coverage["agents_in_scope"] == 1 and coverage["without_inventory"][0]["id"] == "011"

    @pytest.mark.parametrize(
        "platform,wanted,expected",
        [
            ("ubuntu", "linux", True),
            ("ubuntu", "unix", False),
            ("sunos", "unix", True),
            ("sunos", "linux", False),
            ("windows", "windows", True),
            ("darwin", "linux", False),
            ("", "linux", False),
        ],
    )
    def test_os_type_of_a_manager_agent(self, platform, wanted, expected):
        assert si._on_platform({"os": {"platform": platform}}, wanted) is expected

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "arguments,asked", [({"os_platform": "plan9"}, "os_platform=plan9"), ({"agent_id": "999"}, "agent_id=999")]
    )
    async def test_an_empty_scope_is_not_reported_as_full_coverage(self, arguments, asked):
        system = {"_shards": {"total": 1}, "aggregations": {"agents": {"buckets": []}}}
        client = _Client({si.V4_PACKAGES_INDEX: _response(with_inventory=()), si.V4_SYSTEM_INDEX: system})
        data = (await si.search_software(client, name_contains="office", **arguments))["data"]
        assert data["coverage"]["agents_in_scope"] == 0 and data["total_matches"] == 0
        assert data["interpretation"].startswith(f"No agent matches the requested scope ({asked})")
        assert "Every agent" not in data["interpretation"]

    @pytest.mark.asyncio
    async def test_nothing_found_with_full_coverage_says_so(self):
        agents = [a for a in AGENTS if a["id"] == "002"]
        client = _Client({si.V4_PACKAGES_INDEX: _response(with_inventory=("002",))}, agents=agents)
        data = (await si.search_software(client, name_contains="nothing"))["data"]
        assert data["total_matches"] == 0 and data["coverage"]["agents_without_inventory"] == 0
        assert data["interpretation"].startswith("Every agent in scope has a package inventory")

    @pytest.mark.asyncio
    async def test_manager_down_keeps_the_search_and_marks_coverage_partial(self):
        client = _Client({si.V4_PACKAGES_INDEX: _response([OFFICE_V4])}, manager_error=ConnectionError("down"))
        token = completeness.begin()
        try:
            data = (await si.search_software(client, name_contains="office"))["data"]
            issues = completeness.issues()
        finally:
            completeness.end(token)
        assert data["total_matches"] == 1 and data["coverage"] == {"agents_with_inventory": 2}
        assert "could not be determined" in data["interpretation"]
        assert issues[0]["source"] == "inventory coverage" and "could not list the agents" in issues[0]["reason"]

    @pytest.mark.asyncio
    async def test_coverage_can_be_left_out(self):
        client = _Client({si.V4_PACKAGES_INDEX: _response([OFFICE_V4])})
        data = (await si.search_software(client, coverage=False))["data"]
        assert "coverage" not in data and "interpretation" not in data and client.requests == []
        assert "scope" not in client._indexer_client.calls[0][1]["aggs"]

    @pytest.mark.asyncio
    async def test_more_missing_agents_than_listed(self):
        agents = [{"id": f"{n:03d}", "name": f"h{n}", "status": "active"} for n in range(1, 41)]
        client = _Client({si.V4_PACKAGES_INDEX: _response(with_inventory=())}, agents=agents)
        coverage = (await si.search_software(client))["data"]["coverage"]
        assert len(coverage["without_inventory"]) == 25 and coverage["without_inventory_not_listed"] == 15


def _http_indexer(handler):
    indexer = WazuhIndexerClient(host="indexer.test", use_ssl=False)
    indexer.client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    indexer._initialized = True
    return indexer


class TestSearchStateIndex:
    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "status,body",
        [(404, {"error": {"type": "index_not_found_exception"}}), (200, {"_shards": {"total": 0}, "hits": {}})],
    )
    async def test_no_index_is_none(self, status, body):
        seen = []

        def handler(request):
            seen.append(request)
            return httpx.Response(status, json=body)

        assert await _http_indexer(handler).search_state_index("wazuh-states-inventory-packages-*", {"size": 0}) is None
        assert seen[0].url.path == "/wazuh-states-inventory-packages-*/_search"
        assert dict(seen[0].url.params) == {"ignore_unavailable": "true", "allow_no_indices": "true"}

    @pytest.mark.asyncio
    async def test_refused_query_carries_the_indexer_reason(self):
        error = {"error": {"root_cause": [{"reason": "[wildcard] queries cannot be executed when ..."}]}}
        indexer = _http_indexer(lambda request: httpx.Response(400, json=error))
        with pytest.raises(ValueError, match=r"HTTP 400 \(\[wildcard\] queries cannot be executed"):
            await indexer.search_state_index("i", {})

    @pytest.mark.asyncio
    async def test_forbidden_names_the_account(self):
        indexer = _http_indexer(lambda request: httpx.Response(403, json={}))
        with pytest.raises(ValueError, match="may not read i"):
            await indexer.search_state_index("i", {})

    @pytest.mark.asyncio
    async def test_failed_shards_are_recorded(self):
        body = {"_shards": {"total": 2, "failed": 1}, "hits": {"total": {"value": 0}, "hits": []}}
        indexer = _http_indexer(lambda request: httpx.Response(200, json=body))
        token = completeness.begin()
        try:
            assert await indexer.search_state_index("i", {}) == body
            assert "1 of 2 shards failed" in completeness.issues()[0]["reason"]
        finally:
            completeness.end(token)


def _session(scopes=("wazuh:read",)):
    s = mcp_server.MCPSession("t", None)
    s._auth_token = AuthToken(token="t", api_key_id="x", created_at=datetime.now(timezone.utc), scopes=list(scopes))
    return s


async def _call(monkeypatch, client, arguments):
    monkeypatch.setattr(mcp_server, "cluster_registry", ClusterRegistry({"default": client}, "default", False))
    result = await mcp_server.handle_tools_call(
        {"name": "search_installed_software", "arguments": arguments}, _session()
    )
    return result["isError"], result["content"][0]["text"]


class TestTool:
    @pytest.mark.asyncio
    async def test_call(self, monkeypatch):
        client = _Client({si.V4_PACKAGES_INDEX: _response([OFFICE_V4], with_inventory=("002", "003", "005", "007"))})
        arguments = {"name_contains": "Office", "vendor": "Microsoft", "limit": 100, "offset": 0}
        error, text = await _call(monkeypatch, client, arguments)
        assert not error and text.startswith("Installed Software:\n")
        data = json.loads(text.split("\n", 1)[1].split("\n\n[Result completeness")[0])["data"]
        assert data["packages"][0]["agent_name"] == "WIN-A" and data["coverage"]["agents_without_inventory"] == 0

    @pytest.mark.asyncio
    async def test_without_indexer_is_an_error(self, monkeypatch):
        client = _Client({})
        client._indexer_client = None
        error, text = await _call(monkeypatch, client, {"name_contains": "office"})
        assert error and "WAZUH_INDEXER_HOST" in text

    @pytest.mark.asyncio
    async def test_missing_index_is_an_error_not_an_empty_result(self, monkeypatch):
        error, text = await _call(monkeypatch, _Client({}), {"name_contains": "office"})
        assert error and "get_agent_packages" in text

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "arguments",
        [
            {"name_contains": "a\nb"},
            {"vendor": "x" * 257},
            {"architecture": "x86 64"},
            {"os_platform": "windows*"},
            {"os_platform": ["windows"]},
            {"group_by": "vendor"},
            {"limit": 501},
            {"offset": -1},
            {"limit": 500, "offset": 9501},
            {"agent_id": "../1"},
            {"coverage": "maybe"},
        ],
    )
    async def test_bad_arguments_are_refused_before_any_query(self, monkeypatch, arguments):
        client = _Client({si.V4_PACKAGES_INDEX: _response()})
        error, _ = await _call(monkeypatch, client, arguments)
        assert error and client._indexer_client.calls == []

    @pytest.mark.asyncio
    async def test_largest_window_is_accepted(self, monkeypatch):
        client = _Client({si.V4_PACKAGES_INDEX: _response()})
        error, _ = await _call(monkeypatch, client, {"limit": 500, "offset": 9500, "coverage": False})
        assert not error and client._indexer_client.calls[0][1]["from"] == 9500

    def test_registered_read_only_in_the_agents_toolset(self):
        assert "search_installed_software" in mcp_server.READ_SCOPE_TOOLS
        assert "search_installed_software" not in mcp_server.WRITE_SCOPE_TOOLS
        assert "search_installed_software" in TOOLSETS["agents"]
