"""
Result completeness: a result that is missing parts must say so.

Each test reproduces a case where a tool used to return a partial result that read as complete:
failed Indexer shards, a timed-out search, Manager API failed_items, and composite tools that
caught a failed sub-query and reported it as "nothing found".
"""

import asyncio
import os
from datetime import datetime, timezone

os.environ.setdefault("AUTH_MODE", "none")

import httpx  # noqa: E402
import pytest  # noqa: E402

from wazuh_mcp_server import completeness  # noqa: E402
from wazuh_mcp_server import server as mcp_server  # noqa: E402
from wazuh_mcp_server.api.wazuh_client import WazuhClient  # noqa: E402
from wazuh_mcp_server.api.wazuh_indexer import WazuhIndexerClient  # noqa: E402
from wazuh_mcp_server.auth import AuthToken  # noqa: E402
from wazuh_mcp_server.clusters import ClusterRegistry  # noqa: E402
from wazuh_mcp_server.config import WazuhConfig  # noqa: E402

NOTICE = "[Result completeness: PARTIAL]"


def _session():
    s = mcp_server.MCPSession("t", None)
    s._auth_token = AuthToken(
        token="t", api_key_id="tester", created_at=datetime.now(timezone.utc), scopes=["wazuh:read"]
    )
    return s


def _client() -> WazuhClient:
    return WazuhClient(WazuhConfig(wazuh_host="10.9.9.9", wazuh_user="u", wazuh_pass="p", wazuh_api_version="4"))


def _alert(i: int) -> dict:
    return {
        "timestamp": f"2026-12-19T10:00:{i:02d}Z",
        "agent": {"id": "001", "name": "web-01"},
        "rule": {"id": "5710", "level": 5, "description": "sshd: attempt to login using a non-existent user"},
        "data": {"srcip": "203.0.113.7"},
    }


def _indexer(search_response: dict) -> WazuhIndexerClient:
    """A real Indexer client whose HTTP calls are answered by search_response."""
    indexer = WazuhIndexerClient(host="indexer.test", use_ssl=False)
    indexer.client = httpx.AsyncClient(
        transport=httpx.MockTransport(lambda r: httpx.Response(200, json=search_response))
    )
    indexer._initialized = True
    indexer.api_major_version = 4
    return indexer


def _search_response(shards: dict, timed_out: bool = False, n: int = 2) -> dict:
    return {
        "took": 5,
        "timed_out": timed_out,
        "_shards": shards,
        "hits": {"total": {"value": n, "relation": "eq"}, "hits": [{"_source": _alert(i)} for i in range(n)]},
    }


async def _call(monkeypatch, client, name, arguments=None):
    monkeypatch.setattr(mcp_server, "cluster_registry", ClusterRegistry({"default": client}, "default", False))
    result = await mcp_server.handle_tools_call({"name": name, "arguments": arguments or {}}, _session())
    return result, result["content"][0]["text"]


class TestRecord:
    def test_outside_a_tool_call_is_a_no_op(self):
        completeness.record("x", "y")
        assert completeness.issues() == []
        assert completeness.notice() == ""

    def test_duplicates_kept_once_and_list_bounded(self):
        token = completeness.begin()
        try:
            completeness.record("a", "same")
            completeness.record("a", "same")
            assert len(completeness.issues()) == 1
            for i in range(50):
                completeness.record(f"s{i}", "r")
            issues = completeness.issues()
            assert len(issues) == completeness.MAX_ISSUES + 1
            assert issues[-1]["source"] == "..."
        finally:
            completeness.end(token)

    def test_complete_result_has_no_notice(self):
        token = completeness.begin()
        try:
            assert completeness.notice() == ""
        finally:
            completeness.end(token)


class TestIndexerPartialResponses:
    @pytest.mark.asyncio
    async def test_failed_shards_are_reported(self, monkeypatch):
        client = _client()
        client._indexer_client = _indexer(
            _search_response(
                {
                    "total": 5,
                    "successful": 3,
                    "skipped": 0,
                    "failed": 2,
                    "failures": [
                        {
                            "shard": 1,
                            "index": "wazuh-alerts-4.x-2026.12.19",
                            "reason": {"type": "node_not_connected_exception", "reason": "[node-2] Node not connected"},
                        }
                    ],
                }
            )
        )
        result, text = await _call(monkeypatch, client, "get_wazuh_alerts", {"limit": 10})
        assert result["isError"] is False
        assert "203.0.113.7" in text  # the alerts that did come back are still returned
        assert NOTICE in text
        assert "2 of 5 shards failed ([node-2] Node not connected)" in text

    @pytest.mark.asyncio
    async def test_timed_out_search_is_reported(self, monkeypatch):
        client = _client()
        client._indexer_client = _indexer(
            _search_response({"total": 1, "successful": 1, "skipped": 0, "failed": 0}, timed_out=True)
        )
        _, text = await _call(monkeypatch, client, "get_wazuh_alerts", {"limit": 10})
        assert NOTICE in text and "timed out" in text

    @pytest.mark.asyncio
    async def test_complete_search_has_no_notice(self, monkeypatch):
        client = _client()
        client._indexer_client = _indexer(_search_response({"total": 5, "successful": 5, "skipped": 0, "failed": 0}))
        _, text = await _call(monkeypatch, client, "get_wazuh_alerts", {"limit": 10})
        assert "203.0.113.7" in text and NOTICE not in text

    @pytest.mark.asyncio
    async def test_concurrent_calls_do_not_share_records(self, monkeypatch):
        partial = _client()
        partial._indexer_client = _indexer(_search_response({"total": 2, "successful": 1, "skipped": 0, "failed": 1}))
        clean = _client()
        clean._indexer_client = _indexer(_search_response({"total": 2, "successful": 2, "skipped": 0, "failed": 0}))
        monkeypatch.setattr(
            mcp_server,
            "cluster_registry",
            ClusterRegistry({"partial": partial, "clean": clean}, "clean", False),
        )

        async def run(cluster):
            r = await mcp_server.handle_tools_call(
                {"name": "get_wazuh_alerts", "arguments": {"limit": 5, "cluster_id": cluster}}, _session()
            )
            return r["content"][0]["text"]

        texts = await asyncio.gather(*(run(c) for c in ["partial", "clean"] * 5))
        for cluster, text in zip(["partial", "clean"] * 5, texts):
            assert (NOTICE in text) is (cluster == "partial")


class TestManagerFailedItems:
    @pytest.mark.asyncio
    async def test_get_with_failed_items_is_reported_and_cache_hits_too(self):
        client = _client()
        calls = []

        async def fake(method, endpoint, **kwargs):
            calls.append(endpoint)
            return {
                "data": {
                    "affected_items": [{"id": "001"}],
                    "total_affected_items": 1,
                    "total_failed_items": 1,
                    "failed_items": [{"error": {"code": 3022, "message": "Node master-2 not connected"}, "id": ["n2"]}],
                }
            }

        client._request_with_resilience = fake
        for _ in range(2):  # second call is a cache hit; the record must not depend on a fresh fetch
            token = completeness.begin()
            try:
                await client.get_rules()
                issues = completeness.issues()
            finally:
                completeness.end(token)
            assert issues and "Node master-2 not connected (ids: n2)" in issues[0]["reason"]
        assert calls == ["/rules"]

    @pytest.mark.asyncio
    async def test_failed_write_items_are_not_double_reported(self):
        client = _client()

        async def fake(method, endpoint, **kwargs):
            return {"data": {"affected_items": [], "total_failed_items": 1, "failed_items": [{"error": {}}]}}

        client._request_no_retry = fake
        token = completeness.begin()
        try:
            await client._request("PUT", "/active-response")
            assert completeness.issues() == []
        finally:
            completeness.end(token)


class _FailingIndexer:
    """An Indexer whose every query fails, as during an outage or an auth error."""

    async def get_vulnerability_summary(self, **kwargs):
        raise ConnectionError("Cannot connect to Wazuh Indexer at idx:9200")

    async def get_alerts(self, **kwargs):
        raise ConnectionError("Cannot connect to Wazuh Indexer at idx:9200")

    async def get_vulnerabilities(self, **kwargs):
        raise ConnectionError("Cannot connect to Wazuh Indexer at idx:9200")


def _manager(client, sca_fails=False):
    async def fake_request(method, endpoint, **kwargs):
        if endpoint == "/agents":
            items = [{"id": "001", "name": "web-01", "status": "active"}]
            return {"data": {"affected_items": items, "total_affected_items": 1}}
        if endpoint.startswith("/sca/"):
            if sca_fails:
                raise ValueError("Wazuh API error for /sca/001: 404")
            return {"data": {"affected_items": [{"policy_id": "cis", "score": 80}]}}
        if endpoint == "/":
            return {"data": {"api_version": "4.14.1", "hostname": "mgr", "type": "server"}}
        raise AssertionError(endpoint)

    client._request = fake_request
    return client


class TestRiskAssessment:
    @pytest.mark.asyncio
    async def test_failed_queries_are_listed_not_scored_as_zero_risk(self, monkeypatch):
        client = _manager(_client(), sca_fails=True)
        client._indexer_client = _FailingIndexer()
        result, text = await _call(monkeypatch, client, "perform_risk_assessment")
        assert result["isError"] is False
        assert NOTICE in text
        for factor in ("risk_assessment.vulnerabilities", "risk_assessment.alerts", "risk_assessment.sca_compliance"):
            assert factor in text
        data = (await client.perform_risk_assessment())["data"]
        assert {f["factor"] for f in data["factors_not_assessed"]} == {"vulnerabilities", "alerts", "sca_compliance"}

    @pytest.mark.asyncio
    async def test_no_indexer_is_listed(self, monkeypatch):
        client = _manager(_client())
        client._indexer_client = None
        data = (await client.perform_risk_assessment())["data"]
        assert {f["factor"] for f in data["factors_not_assessed"]} == {"vulnerabilities", "alerts"}
        assert data["sca_average_score"] == 80

    @pytest.mark.asyncio
    async def test_everything_read_lists_nothing(self, monkeypatch):
        client = _manager(_client())

        class Indexer:
            async def get_vulnerability_summary(self, **kwargs):
                return {"data": {"critical": 0, "high": 0}}

            async def get_alerts(self, **kwargs):
                return {"data": {"affected_items": [], "total_affected_items": 0}}

        client._indexer_client = Indexer()
        result, text = await _call(monkeypatch, client, "perform_risk_assessment")
        assert NOTICE not in text
        assert (await client.perform_risk_assessment())["data"]["factors_not_assessed"] == []


class TestSecurityReport:
    @pytest.mark.asyncio
    async def test_failed_sections_are_not_an_all_clear(self):
        client = _manager(_client())
        client._indexer_client = _FailingIndexer()

        async def failing_threats(**kwargs):
            raise ConnectionError("indexer down")

        client.get_top_security_threats = failing_threats
        token = completeness.begin()
        try:
            report = (await client.generate_security_report("daily", True))["data"]
            sources = {i["source"] for i in completeness.issues()}
        finally:
            completeness.end(token)
        assert report["sections"]["top_threats"] == {"error": "indexer down"}
        assert {"security_report.alerts", "security_report.vulnerabilities", "security_report.top_threats"} <= sources
        actions = " ".join(r["action"] for r in report["sections"]["recommendations"])
        assert "not an all-clear" in actions and "No critical issues detected" not in actions

    @pytest.mark.asyncio
    async def test_agent_status_counts_say_when_they_cover_a_page(self):
        client = _client()

        async def fake_request(method, endpoint, **kwargs):
            if endpoint == "/agents":
                items = [{"id": f"{i:03d}", "status": "active"} for i in range(500)]
                return {"data": {"affected_items": items, "total_affected_items": 1200}}
            return {"data": {}}

        client._request = fake_request
        client._indexer_client = None
        token = completeness.begin()
        try:
            report = (await client.generate_security_report("incident", False))["data"]
            issues = completeness.issues()
        finally:
            completeness.end(token)
        agents = report["sections"]["agents"]
        assert agents["total"] == 1200 and agents["status_counted_for"] == 500
        assert any("500 of 1200 agents" in i["reason"] for i in issues)

    @pytest.mark.asyncio
    @pytest.mark.parametrize("total,all_clear", [(5000, False), (1, True)])
    async def test_sampled_alerts_are_not_an_all_clear(self, total, all_clear):
        class Indexer:
            async def get_alerts(self, **kwargs):
                return {"data": {"affected_items": [{"rule": {"level": 3}}], "total_affected_items": total}}

            async def get_vulnerability_summary(self):
                return {"data": {"critical": 0}}

        client = _client()

        async def fake_request(method, endpoint, **kwargs):
            return {"data": {"affected_items": [], "total_affected_items": 0}}

        async def no_threats(**kwargs):
            return {"data": {"threats": []}}

        client._request = fake_request
        client._indexer_client = Indexer()
        client.get_top_security_threats = no_threats
        token = completeness.begin()
        try:
            report = (await client.generate_security_report("daily", True))["data"]
            issues = completeness.issues()
        finally:
            completeness.end(token)
        actions = " ".join(r["action"] for r in report["sections"]["recommendations"])
        assert ("No critical issues detected" in actions) is all_clear
        assert any("newest 1 of 5000 alerts" in i["reason"] for i in issues) is not all_clear


class TestStatusChecks:
    @pytest.mark.asyncio
    async def test_isolation_unknown_when_alerts_cannot_be_read(self):
        client = _manager(_client())
        client._indexer_client = _FailingIndexer()
        token = completeness.begin()
        try:
            data = (await client.check_agent_isolation("001"))["data"]
            assert data["isolation_confirmed"] is None
            assert completeness.issues()[0]["source"] == "isolation evidence"
        finally:
            completeness.end(token)

    @pytest.mark.asyncio
    async def test_user_status_unknown_without_indexer(self):
        client = _manager(_client())
        client._indexer_client = None
        token = completeness.begin()
        try:
            data = (await client.check_user_status("001", "alice"))["data"]
            assert data["likely_disabled"] is None
            assert "not configured" in completeness.issues()[0]["reason"]
        finally:
            completeness.end(token)

    @pytest.mark.asyncio
    async def test_isolation_false_only_when_checked(self):
        client = _manager(_client())

        class Indexer:
            async def get_alerts(self, **kwargs):
                return {"data": {"affected_items": [], "total_affected_items": 0}}

        client._indexer_client = Indexer()
        data = (await client.check_agent_isolation("001"))["data"]
        assert data["isolation_confirmed"] is False


class TestIso27001:
    @pytest.mark.asyncio
    async def test_dashboard_reports_sampled_alerts_and_unreadable_sources(self):
        client = _manager(_client())

        class Indexer:
            async def get_alerts(self, **kwargs):
                return {"data": {"affected_items": [_alert(i) for i in range(4)], "total_affected_items": 7000}}

            async def get_vulnerabilities(self, **kwargs):
                return {"data": {"affected_items": [], "total_affected_items": 0}}

        async def failing_stats():
            raise ConnectionError("manager down")

        client._indexer_client = Indexer()
        client.get_log_collector_stats = failing_stats
        token = completeness.begin()
        try:
            await client.get_iso27001_dashboard()
            issues = {i["source"]: i["reason"] for i in completeness.issues()}
        finally:
            completeness.end(token)
        assert "newest 4 of 7000 alerts" in issues["iso27001_dashboard.alerts"]
        assert "manager down" in issues["iso27001_dashboard.log_collector_stats"]

    @pytest.mark.asyncio
    async def test_alert_fetch_failure_is_a_tool_error(self, monkeypatch):
        client = _client()
        client._indexer_client = _FailingIndexer()
        result, text = await _call(monkeypatch, client, "get_iso27001_alerts", {"time_range": "24h"})
        assert result["isError"] is True and "Failed to fetch alerts" in text

    @pytest.mark.asyncio
    async def test_sampled_alerts_are_reported(self):
        client = _client()

        class Indexer:
            async def get_alerts(self, **kwargs):
                return {"data": {"affected_items": [_alert(i) for i in range(3)], "total_affected_items": 9000}}

        client._indexer_client = Indexer()
        token = completeness.begin()
        try:
            data = (await client.get_iso27001_alerts("24h"))["data"]
            issues = completeness.issues()
        finally:
            completeness.end(token)
        assert data["total_alerts_fetched"] == 3 and data["total_alerts_matching"] == 9000
        assert "3 of 9000 alerts" in issues[0]["reason"]


class TestAgentConfiguration:
    @pytest.mark.asyncio
    async def test_unreadable_group_configuration_is_not_empty(self):
        client = _client()

        async def fake_request(method, endpoint, **kwargs):
            if endpoint == "/agents":
                return {"data": {"affected_items": [{"id": "001", "group": ["web"]}]}}
            raise ValueError("Wazuh API error for /groups/web/configuration: 403")

        async def select(fields):
            return fields

        client._request = fake_request
        client._agent_select = select
        token = completeness.begin()
        try:
            data = (await client.get_agent_configuration("001"))["data"]
            issues = completeness.issues()
        finally:
            completeness.end(token)
        assert data["group_configuration"] is None and "403" in data["group_configuration_error"]
        assert issues[0]["source"] == "group web configuration"


class TestTruncation:
    @pytest.mark.asyncio
    async def test_notice_survives_the_size_cap(self, monkeypatch):
        monkeypatch.setattr(mcp_server, "MAX_TOOL_RESPONSE_CHARS", 1500)

        class Stub:
            async def get_rules_summary(self):
                completeness.record("Indexer wazuh-alerts-*", "1 of 3 shards failed")
                return {"data": {"blob": "x" * 5000}}

        result, text = await _call(monkeypatch, Stub(), "get_wazuh_rules_summary")
        assert len(text) <= 1500
        assert "[Truncated]" in text and NOTICE in text
        assert "1 of 3 shards failed" in text and "cut at 1,500 characters" in text
