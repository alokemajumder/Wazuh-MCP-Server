"""
Vulnerability pipeline health: each stage on Wazuh 4.x and 5.x, the verdict, and the Indexer
queries behind it. Response shapes follow the Wazuh 4.14.11 and 5.0.0 API specifications.
"""

import json
import os
import time
from datetime import datetime, timedelta, timezone

os.environ.setdefault("AUTH_MODE", "none")

import httpx  # noqa: E402
import pytest  # noqa: E402

from wazuh_mcp_server import completeness  # noqa: E402
from wazuh_mcp_server import server as mcp_server  # noqa: E402
from wazuh_mcp_server import vuln_pipeline as vp  # noqa: E402
from wazuh_mcp_server.api.wazuh_indexer import WazuhIndexerClient  # noqa: E402
from wazuh_mcp_server.auth import AuthToken  # noqa: E402
from wazuh_mcp_server.clusters import ClusterRegistry  # noqa: E402

NOW = datetime.now(timezone.utc)


def _http_error(status):
    err = ValueError(f"Wazuh API request failed: returned HTTP {status}")
    err._http_status = status
    return err


def _items(*items):
    return {"data": {"affected_items": list(items), "total_affected_items": len(items)}}


class _Indexer:
    def __init__(self, findings=None, packages=None, index_found=True):
        self.findings = findings or {}
        self.packages = packages or {}
        self.index_found = index_found

    async def vulnerability_findings_by_agent(self):
        return {
            "index": "wazuh-states-vulnerabilities-*",
            "index_found": self.index_found,
            "total": sum(self.findings.values()),
            "agents": self.findings,
            "agents_truncated": False,
            "newest_detection": "2026-12-19T08:00:00.000Z",
        }

    async def package_inventory_by_agent(self):
        return {
            "index": "wazuh-states-inventory-packages",
            "index_found": True,
            "total": 0,
            "agents": self.packages,
            "agents_truncated": False,
        }


class _Client:
    """Fake WazuhClient answering the endpoints the pipeline check reads."""

    def __init__(
        self,
        v5=False,
        indexer=None,
        config=None,
        status=None,
        logs=None,
        agents=None,
        inventory=None,
        config_error=None,
    ):
        self.v5 = v5
        self._indexer_client = indexer
        self.config = config if config is not None else {"enabled": "yes", "index-status": "yes"}
        self.status = status
        self.logs = logs or []
        self.agents = agents or []
        self.inventory = inventory or {}
        self.config_error = config_error
        self.calls = []

    async def is_v5(self):
        return self.v5

    async def _cluster_node(self):
        return "master-node"

    async def _agent_select(self, fields):
        return fields

    async def _manager_logs(self, params):
        return _items(*[e for e in self.logs if e["level"] == params["level"]])

    async def _request(self, method, endpoint, params=None):
        self.calls.append((endpoint, params))
        if endpoint == "/manager/configuration":
            if params and params.get("section"):
                if self.config_error:
                    raise self.config_error
                return _items({"vulnerability-detection": self.config})
            return _items({"global": {}})  # full document without the section
        if endpoint == "/cluster/master-node/status":
            return _items(self.status)
        if endpoint == "/agents":
            offset = params.get("offset", 0)
            page = self.agents[offset : offset + params["limit"]]
            return {"data": {"affected_items": page, "total_affected_items": len(self.agents)}}
        if endpoint.startswith("/syscollector/"):
            agent_id = endpoint.split("/")[2]
            inv = self.inventory.get(agent_id, {"packages": 0})
            if endpoint.endswith("/packages"):
                return {"data": {"affected_items": [], "total_affected_items": inv["packages"]}}
            return _items({"scan": {"time": inv.get("scan_time")}})
        raise AssertionError(f"unexpected endpoint {endpoint}")


def _agent(aid, version="Wazuh v4.14.11", os_name="Ubuntu"):
    return {"id": aid, "name": f"host-{aid}", "version": version, "os": {"name": os_name}}


def _status(vd, modulesd_running=True):
    return {"wazuh-manager-modulesd": {"running": modulesd_running, "modules": {"vulnerability-detector": vd}}}


def _by_name(result):
    return {c["check"]: c for c in result["data"]["checks"]}


async def _run(client):
    token = completeness.begin()
    try:
        result = await vp.check_pipeline(client)
        return result, completeness.issues()
    finally:
        completeness.end(token)


class TestWazuh4:
    @pytest.mark.asyncio
    async def test_healthy(self):
        client = _Client(
            indexer=_Indexer(findings={"001": 40, "002": 12}),
            agents=[_agent("001"), _agent("002"), _agent("003")],
            inventory={"003": {"packages": 412, "scan_time": "2026-12-19T07:00:00+00:00"}},
        )
        result, issues = await _run(client)
        data = result["data"]
        assert data["verdict"] == "healthy" and data["total_findings"] == 52 and not issues
        assert data["coverage"]["agents_without_findings"] == 1
        row = data["coverage"]["agents"][0]
        assert row["id"] == "003" and row["packages"] == 412 and "no findings" in row["reason"]
        assert "reflect the scanned inventory" in data["interpretation"]

    @pytest.mark.asyncio
    async def test_index_status_no_is_broken(self):
        client = _Client(
            config={"enabled": "yes", "index-status": "no"},
            indexer=_Indexer(),
            agents=[_agent("001")],
            inventory={"001": {"packages": 300}},
        )
        result, _ = await _run(client)
        checks = _by_name(result)
        assert result["data"]["verdict"] == "broken"
        assert checks["indexing"]["status"] == "fail" and "does not write" in checks["indexing"]["detail"]
        assert checks["index"]["status"] == "warning"  # empty index
        assert "Do not read zero" in result["data"]["interpretation"]

    @pytest.mark.asyncio
    async def test_disabled_module(self):
        result, _ = await _run(
            _Client(config={"enabled": "no"}, indexer=_Indexer(findings={"001": 1}), agents=[_agent("001")])
        )
        assert _by_name(result)["module"]["status"] == "fail" and result["data"]["verdict"] == "broken"

    @pytest.mark.asyncio
    async def test_missing_section_is_confirmed_from_full_config(self):
        client = _Client(config_error=_http_error(400), indexer=_Indexer(findings={"001": 1}), agents=[_agent("001")])
        result, _ = await _run(client)
        assert "no <vulnerability-detection> section" in _by_name(result)["module"]["detail"]
        assert ("/manager/configuration", None) in client.calls

    @pytest.mark.asyncio
    async def test_permission_denied_is_unknown_not_ok(self):
        client = _Client(config_error=_http_error(403), indexer=_Indexer(findings={"001": 1}), agents=[_agent("001")])
        result, _ = await _run(client)
        assert _by_name(result)["module"]["status"] == "unknown" and result["data"]["verdict"] == "unknown"

    @pytest.mark.asyncio
    async def test_agent_without_inventory_means_not_scanned(self):
        client = _Client(indexer=_Indexer(findings={"001": 5}), agents=[_agent("001"), _agent("002")])
        result, _ = await _run(client)
        assert result["data"]["verdict"] == "degraded"
        assert _by_name(result)["coverage"]["status"] == "warning"
        assert "no package inventory" in result["data"]["coverage"]["agents"][0]["reason"]
        assert result["data"]["coverage"]["agents_without_inventory"] == 1

    @pytest.mark.asyncio
    async def test_inventory_probes_are_capped_and_reported(self, monkeypatch):
        monkeypatch.setattr(vp, "MAX_INVENTORY_PROBES", 2)
        agents = [_agent(f"{i:03d}") for i in range(1, 6)]
        client = _Client(
            indexer=_Indexer(findings={}), agents=agents, inventory={a["id"]: {"packages": 10} for a in agents}
        )
        result, issues = await _run(client)
        probed = {e.split("/")[2] for e, _ in client.calls if e.startswith("/syscollector/")}
        assert probed == {"001", "002"}
        assert any("checked 2 of 5" in i["reason"] for i in issues)
        assert sum(1 for r in result["data"]["coverage"]["agents"] if r["reason"] == "inventory not checked") == 3

    @pytest.mark.asyncio
    async def test_agents_are_paged(self, monkeypatch):
        monkeypatch.setattr(vp, "AGENT_PAGE", 2)
        agents = [_agent(f"{i:03d}") for i in range(1, 6)]
        client = _Client(indexer=_Indexer(findings={a["id"]: 1 for a in agents}), agents=agents)
        result, _ = await _run(client)
        assert result["data"]["coverage"]["agents_with_findings"] == 5
        assert [p["offset"] for e, p in client.calls if e == "/agents"] == [0, 2, 4]

    @pytest.mark.asyncio
    async def test_no_indexer_is_broken(self):
        result, _ = await _run(_Client(indexer=None, agents=[_agent("001")]))
        assert _by_name(result)["indexer"]["status"] == "fail" and result["data"]["verdict"] == "broken"
        assert result["data"]["total_findings"] is None

    @pytest.mark.asyncio
    async def test_missing_index_is_broken(self):
        result, _ = await _run(
            _Client(indexer=_Indexer(index_found=False), agents=[_agent("001")], inventory={"001": {"packages": 3}})
        )
        assert _by_name(result)["index"]["status"] == "fail"


class TestLogs:
    @pytest.mark.asyncio
    async def test_only_recent_pipeline_entries_count(self):
        recent = (NOW - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%S.000+00:00")
        old = (NOW - timedelta(days=3)).strftime("%Y-%m-%dT%H:%M:%S.000+00:00")
        logs = [
            {
                "timestamp": recent,
                "level": "error",
                "tag": "wazuh-modulesd:vulnerability-scanner",
                "description": "VulnerabilityScannerFacade::initEventDispatcher: Unable to retrieve OS data",
            },
            {"timestamp": recent, "level": "warning", "tag": "indexer-connector", "description": "No available server"},
            {"timestamp": old, "level": "error", "tag": "wazuh-modulesd:vulnerability-scanner", "description": "old"},
            {"timestamp": recent, "level": "error", "tag": "wazuh-remoted", "description": "unrelated"},
        ]
        client = _Client(indexer=_Indexer(findings={"001": 1}), agents=[_agent("001")], logs=logs)
        result, _ = await _run(client)
        check = _by_name(result)["logs"]
        assert check["status"] == "warning" and "1 error(s) and 1 warning(s)" in check["detail"]
        assert {e["tag"] for e in check["entries"]} == {"wazuh-modulesd:vulnerability-scanner", "indexer-connector"}
        assert result["data"]["verdict"] == "degraded"


class TestWazuh5:
    def _client(self, vd, **kw):
        kw.setdefault("indexer", _Indexer(findings={"001": 3}, packages={"002": 500}))
        kw.setdefault("agents", [_agent("001", "Wazuh v5.0.0"), _agent("002", "Wazuh v5.0.0")])
        return _Client(v5=True, status=_status(vd), **kw)

    @pytest.mark.asyncio
    async def test_ready_and_fresh_feed(self):
        vd = {
            "available": True,
            "status": "ready",
            "enabled": True,
            "offset": 9,
            "last_successful_update": time.time() - 600,
        }
        client = self._client(vd)
        result, _ = await _run(client)
        assert result["data"]["verdict"] == "healthy"
        assert _by_name(result)["feed"]["status"] == "ok"
        assert not any(e.startswith("/syscollector/") for e, _ in client.calls)  # 5.x reads inventory from the Indexer

    @pytest.mark.asyncio
    async def test_feed_never_loaded(self):
        vd = {"available": True, "status": "running", "enabled": True, "offset": 0, "last_successful_update": 0}
        result, _ = await _run(self._client(vd))
        checks = _by_name(result)
        assert checks["feed"]["status"] == "fail" and checks["module"]["status"] == "warning"
        assert result["data"]["verdict"] == "broken"

    @pytest.mark.asyncio
    async def test_stale_feed(self):
        vd = {"available": True, "status": "ready", "enabled": True, "last_successful_update": time.time() - 3 * 86400}
        result, _ = await _run(self._client(vd))
        assert _by_name(result)["feed"]["status"] == "warning"

    @pytest.mark.asyncio
    async def test_disabled_and_modulesd_down(self):
        result, _ = await _run(self._client({"available": True, "enabled": False}))
        assert _by_name(result)["module"]["status"] == "fail"
        client = _Client(v5=True, status=_status({}, modulesd_running=False), indexer=_Indexer(), agents=[])
        result, _ = await _run(client)
        assert "not running" in _by_name(result)["module"]["detail"]

    @pytest.mark.asyncio
    async def test_4x_agent_on_5x_manager_is_never_scanned(self):
        vd = {"available": True, "status": "ready", "enabled": True, "last_successful_update": time.time()}
        client = self._client(vd, agents=[_agent("001", "Wazuh v5.0.0"), _agent("003", "Wazuh v4.14.11")])
        result, _ = await _run(client)
        row = result["data"]["coverage"]["agents"][0]
        assert row["id"] == "003" and "older than 5.0" in row["reason"]
        assert result["data"]["verdict"] == "degraded"


# ---------------------------------------------------------------- Indexer queries


def _indexer(handler, major):
    indexer = WazuhIndexerClient(host="indexer.test", use_ssl=False)
    indexer.client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    indexer._initialized = True
    indexer.api_major_version = major
    return indexer


class TestIndexerQueries:
    @pytest.mark.asyncio
    async def test_findings_by_agent(self):
        seen = {}

        def handler(request):
            seen["url"], seen["body"] = str(request.url), json.loads(request.content)
            return httpx.Response(
                200,
                json={
                    "_shards": {"total": 2, "successful": 2, "failed": 0},
                    "hits": {"total": {"value": 7}},
                    "aggregations": {
                        "agents": {
                            "buckets": [{"key": "001", "doc_count": 5}, {"key": "002", "doc_count": 2}],
                            "sum_other_doc_count": 0,
                        },
                        "newest": {"value": 1.7e12, "value_as_string": "2026-12-19T08:00:00.000Z"},
                    },
                },
            )

        result = await _indexer(handler, 4).vulnerability_findings_by_agent()
        assert result["index_found"] and result["total"] == 7 and result["agents"] == {"001": 5, "002": 2}
        assert result["newest_detection"] == "2026-12-19T08:00:00.000Z"
        assert "ignore_unavailable=true" in seen["url"] and "wazuh-states-vulnerabilities-*" in seen["url"]
        assert seen["body"]["aggs"]["agents"]["terms"]["field"] == "agent.id"

    @pytest.mark.asyncio
    async def test_missing_v5_alias_is_not_an_error(self):
        indexer = _indexer(lambda r: httpx.Response(404, json={"error": {"type": "index_not_found_exception"}}), 5)
        result = await indexer.vulnerability_findings_by_agent()
        assert result["index_found"] is False and result["index"] == "wazuh-states-vulnerabilities"

    @pytest.mark.asyncio
    async def test_wildcard_matching_nothing_is_missing(self):
        body = {"_shards": {"total": 0}, "hits": {"total": {"value": 0}}, "aggregations": {"agents": {"buckets": []}}}
        result = await _indexer(lambda r: httpx.Response(200, json=body), 4).vulnerability_findings_by_agent()
        assert result["index_found"] is False

    @pytest.mark.asyncio
    async def test_package_inventory_uses_wcs_field(self):
        seen = {}

        def handler(request):
            seen["body"] = json.loads(request.content)
            return httpx.Response(
                200,
                json={
                    "_shards": {"total": 1},
                    "hits": {"total": {"value": 3}},
                    "aggregations": {"agents": {"buckets": [{"key": "002", "doc_count": 3}]}},
                },
            )

        result = await _indexer(handler, 5).package_inventory_by_agent()
        assert result["agents"] == {"002": 3}
        assert seen["body"]["aggs"]["agents"]["terms"]["field"] == "wazuh.agent.id"

    @pytest.mark.asyncio
    async def test_forbidden_raises(self):
        with pytest.raises(ValueError, match="HTTP 403"):
            await _indexer(lambda r: httpx.Response(403), 4).vulnerability_findings_by_agent()


class TestTool:
    @pytest.mark.asyncio
    async def test_tool_call(self, monkeypatch):
        client = _Client(indexer=_Indexer(findings={"001": 2}), agents=[_agent("001")])
        monkeypatch.setattr(mcp_server, "cluster_registry", ClusterRegistry({"default": client}, "default", False))
        session = mcp_server.MCPSession("t", None)
        session._auth_token = AuthToken(token="t", api_key_id="x", created_at=NOW, scopes=["wazuh:read"])
        result = await mcp_server.handle_tools_call({"name": "check_vulnerability_pipeline", "arguments": {}}, session)
        assert result["isError"] is False
        data = json.loads(result["content"][0]["text"].split("\n", 1)[1])["data"]
        assert data["verdict"] == "healthy"
