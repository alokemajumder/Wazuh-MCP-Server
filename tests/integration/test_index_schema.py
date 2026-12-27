"""
Index mapping checks: an empty search result names the unmapped field that caused it, and
check_index_schema reports missing, partial, conflicting and non-aggregatable fields.
"""

import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path

os.environ.setdefault("AUTH_MODE", "none")

import httpx  # noqa: E402
import pytest  # noqa: E402

from wazuh_mcp_server import completeness, index_schema  # noqa: E402
from wazuh_mcp_server import server as mcp_server  # noqa: E402
from wazuh_mcp_server.api import wazuh_indexer, wcs  # noqa: E402
from wazuh_mcp_server.api.wazuh_indexer import WazuhIndexerClient, query_fields  # noqa: E402
from wazuh_mcp_server.auth import AuthToken  # noqa: E402
from wazuh_mcp_server.clusters import ClusterRegistry  # noqa: E402


class TestTemplateCovers:
    @pytest.mark.parametrize(
        "template,field,covered",
        [
            ({"path_match": "destination.ip"}, "destination.ip", True),
            ({"path_match": "wazuh.rule.*"}, "wazuh.rule.tags", True),
            ({"path_match": ["a.b", "source.*"]}, "source.ip", True),
            ({"match": "ip"}, "source.ip", True),
            ({"path_match": "source.*", "path_unmatch": "source.ip"}, "source.ip", False),
            ({"match": "*", "unmatch": "ip"}, "source.ip", False),
            ({"match_mapping_type": "string"}, "data.srcip", False),  # 4.x string_as_keyword
            ({"path_match": "destination.ip"}, "destination.port", False),
            ({"path_match": "a.b+c"}, "a.bbc", False),  # only * is a wildcard
        ],
    )
    def test_template_covers(self, template, field, covered):
        assert wazuh_indexer.template_covers([template], field) is covered


class TestQueryFields:
    def test_query_clauses_and_aggregations(self):
        body = {
            "query": {
                "bool": {
                    "must": [
                        {"term": {"agent.id": "001"}},
                        {"terms": {"rule.groups": ["sshd"], "boost": 2}},
                        {"range": {"timestamp": {"gte": "now-1d"}}},
                        {"exists": {"field": "data.srcip"}},
                        {"wildcard": {"_index": "*legacy*"}},
                        {"simple_query_string": {"query": "x", "fields": ["full_log", "*"]}},
                        {"bool": {"should": [{"term": {"wazuh.rule.tags": "a"}}], "minimum_should_match": 1}},
                    ]
                }
            },
            "aggs": {
                "by_rule": {
                    "terms": {"field": "rule.id", "size": 10},
                    "aggs": {"top": {"max": {"field": "rule.level"}}},
                },
                "cves": {"composite": {"sources": [{"cve": {"terms": {"field": "vulnerability.id"}}}]}},
            },
        }
        assert query_fields(body) == {
            "agent.id",
            "rule.groups",
            "timestamp",
            "data.srcip",
            "full_log",
            "wazuh.rule.tags",
            "rule.id",
            "rule.level",
            "vulnerability.id",
        }

    def test_match_all_has_no_fields(self):
        assert query_fields({"query": {"match_all": {}}, "size": 10}) == set()

    @pytest.mark.parametrize(
        "data,empty",
        [
            ({"hits": {"total": {"value": 0}}}, True),
            ({"hits": {"total": 0}}, True),
            ({"hits": {"total": {"value": 3}}}, False),
            ({"hits": {"total": {"value": 3}}, "aggregations": {"a": {"buckets": []}}}, True),
            ({"hits": {"total": {"value": 3}}, "aggregations": {"a": {"value": 0}}}, True),
            ({"hits": {"total": {"value": 3}}, "aggregations": {"a": {"buckets": [{"key": 1}]}}}, False),
        ],
    )
    def test_result_is_empty(self, data, empty):
        assert wazuh_indexer._result_is_empty(data) is empty


def _caps(indices, fields):
    return {"indices": indices, "fields": fields}


def _indexer(search_response, caps_response, calls, mappings=None, major=4):
    def handler(request):
        calls.append((request.method, request.url.path, dict(request.url.params)))
        if request.url.path.endswith("/_mapping"):
            if isinstance(mappings, int):
                return httpx.Response(mappings)
            return httpx.Response(200, json=mappings or {})
        if request.url.path.endswith("/_field_caps"):
            if isinstance(caps_response, int):
                return httpx.Response(caps_response)
            return httpx.Response(200, json=caps_response)
        return httpx.Response(200, json=search_response)

    indexer = WazuhIndexerClient(host="indexer.test", use_ssl=False)
    indexer.client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    indexer._initialized = True
    indexer.api_major_version = major
    return indexer


EMPTY = {"hits": {"total": {"value": 0}, "hits": []}, "_shards": {"total": 3, "failed": 0}}
ONE = {"hits": {"total": {"value": 1}, "hits": [{"_source": {"rule": {"id": "5712"}}}]}}


async def _search(indexer, **kwargs):
    token = completeness.begin()
    try:
        result = await indexer.get_alerts(limit=10, **kwargs)
        return result, completeness.issues()
    finally:
        completeness.end(token)


class TestEmptyResultGuard:
    @pytest.mark.asyncio
    async def test_unmapped_filter_field_is_named(self):
        calls = []
        caps = _caps(
            ["wazuh-alerts-4.x-2026.12.18", "wazuh-alerts-4.x-2026.12.19"],
            {"agent.id": {"keyword": {"type": "keyword", "searchable": True, "aggregatable": True}}},
        )
        indexer = _indexer(EMPTY, caps, calls)
        _, issues = await _search(indexer, agent_id="001", srcip="10.0.0.9")
        reasons = [i["reason"] for i in issues]
        assert any("field data.srcip is not mapped in any of the 2 matching indices" in r for r in reasons)
        assert not any("agent.id" in r for r in reasons)
        caps_call = [c for c in calls if c[1].endswith("/_field_caps")][0]
        assert caps_call[2]["include_unmapped"] == "true" and "data.srcip" in caps_call[2]["fields"]

    @pytest.mark.asyncio
    async def test_partially_mapped_field(self):
        caps = _caps(
            ["a", "b", "c"],
            {
                "data.srcip": {
                    "ip": {"type": "ip", "searchable": True, "aggregatable": True, "indices": ["a"]},
                    "unmapped": {"type": "unmapped", "indices": ["b", "c"]},
                }
            },
        )
        _, issues = await _search(_indexer(EMPTY, caps, []), srcip="10.0.0.9")
        assert any("missing from 2 of the 3 matching indices" in i["reason"] for i in issues)

    @pytest.mark.asyncio
    async def test_no_matching_index(self):
        _, issues = await _search(_indexer(EMPTY, _caps([], {}), []), agent_id="001")
        assert issues[0]["reason"] == "no index matches this pattern, so there was nothing to search"

    @pytest.mark.asyncio
    async def test_field_a_dynamic_template_maps_is_not_a_problem(self):
        # Wazuh 5.x: destination.ip appears in the mapping only once a finding carries it
        calls = []
        mappings = {
            ".ds-wazuh-findings-v5-x-000001": {
                "mappings": {"dynamic_templates": [{"wcs_dst": {"path_match": "destination.ip", "mapping": {}}}]}
            }
        }
        indexer = _indexer(EMPTY, _caps([".ds-wazuh-findings-v5-x-000001"], {}), calls, mappings, major=5)
        token = completeness.begin()
        try:
            await indexer._execute_search("wazuh-findings-v5*", {"term": {"destination.ip": "10.0.0.1"}})
            assert completeness.issues() == []
        finally:
            completeness.end(token)
        assert calls[-1][2]["filter_path"] == "*.mappings.dynamic_templates"

    @pytest.mark.asyncio
    @pytest.mark.parametrize("major,expect_notice", [(5, False), (4, True)])
    async def test_unreadable_mappings_fall_back_by_version(self, major, expect_notice):
        indexer = _indexer(EMPTY, _caps(["a"], {}), [], mappings=403, major=major)
        token = completeness.begin()
        try:
            await indexer._execute_search("p*", {"term": {"destination.ip": "10.0.0.1"}})
            assert bool(completeness.issues()) is expect_notice
        finally:
            completeness.end(token)

    @pytest.mark.asyncio
    async def test_search_without_fields_still_detects_no_index(self):
        calls = []
        indexer = _indexer(EMPTY, _caps([], {}), calls)
        token = completeness.begin()
        try:
            await indexer._execute_search("wazuh-nope-*", {"match_all": {}})
            assert completeness.issues()[0]["reason"].startswith("no index matches")
        finally:
            completeness.end(token)
        assert [c for c in calls if c[1].endswith("/_field_caps")][0][2]["fields"] == "_id"

    @pytest.mark.asyncio
    async def test_non_empty_result_is_not_checked(self):
        calls = []
        result, issues = await _search(_indexer(ONE, _caps([], {}), calls), agent_id="001")
        assert not issues and not any(c[1].endswith("/_field_caps") for c in calls)

    @pytest.mark.asyncio
    async def test_field_caps_failure_changes_nothing(self):
        result, issues = await _search(_indexer(EMPTY, 403, []), agent_id="001")
        assert not issues and result["data"]["affected_items"] == []

    @pytest.mark.asyncio
    async def test_capabilities_are_cached(self):
        calls = []
        caps = _caps(["a"], {"agent.id": {"keyword": {"type": "keyword", "aggregatable": True}}})
        indexer = _indexer(EMPTY, caps, calls)
        await _search(indexer, agent_id="001")
        await _search(indexer, agent_id="002")
        assert sum(1 for c in calls if c[1].endswith("/_field_caps")) == 1
        # expired: older than the TTL on the monotonic clock (0.0 is not old enough on a host up < 10 minutes)
        stale = time.monotonic() - wazuh_indexer.FIELD_CAPS_TTL_SECONDS - 1
        indexer._field_caps_cache[wazuh_indexer.ALERTS_INDEX] = (stale, ["a"], {"agent.id": {}})
        await _search(indexer, agent_id="003")
        assert sum(1 for c in calls if c[1].endswith("/_field_caps")) == 2


class _FakeIndexer:
    def __init__(self, answers, templates=None):
        self.answers = answers
        self.templates = templates or {}
        self.template_calls = []

    async def dynamic_templates(self, index):
        self.template_calls.append(index)
        value = self.templates.get(index, {})
        return value

    async def field_caps(self, index, fields):
        answer = self.answers.get(index, ([], {}))
        if isinstance(answer, Exception):
            raise answer
        return answer


def _kw(agg=True):
    return {"keyword": {"type": "keyword", "searchable": True, "aggregatable": agg}}


class TestCheckIndexSchema:
    @pytest.mark.asyncio
    async def test_v4_statuses(self):
        alerts_fields = {f: _kw() for f in index_schema.FAMILIES_V4[0][3]}
        alerts_fields.pop("syscheck.path")  # missing everywhere
        alerts_fields["data.srcip"] = {"ip": {"type": "ip", "aggregatable": True}, "keyword": {"type": "keyword"}}
        alerts_fields["rule.groups"] = {**_kw(), "unmapped": {"type": "unmapped", "indices": ["old"]}}
        vuln_fields = {f: _kw() for f in index_schema.FAMILIES_V4[1][3]}
        vuln_fields["vulnerability.severity"] = {"text": {"type": "text", "aggregatable": False}}
        fake = _FakeIndexer(
            {
                wazuh_indexer.ALERTS_INDEX: (["new", "old"], alerts_fields),
                wazuh_indexer.VULNERABILITY_INDEX: (["v"], vuln_fields),
            }
        )
        data = (await index_schema.check_index_schema(fake, v5=False))["data"]
        assert data["verdict"] == "problems"
        alerts, vulns = data["families"]
        statuses = {r["field"]: r["status"] for r in alerts["fields"]}
        assert statuses == {"syscheck.path": "missing", "data.srcip": "conflict", "rule.groups": "partial"}
        assert alerts["fields_ok"] == len(index_schema.FAMILIES_V4[0][3]) - 3
        assert {r["field"]: r["status"] for r in vulns["fields"]} == {"vulnerability.severity": "not_aggregatable"}

    @pytest.mark.asyncio
    async def test_v5_missing_and_optional_indices(self):
        answers = {}
        for _, index, _, fields in index_schema.FAMILIES_V5:
            answers[index] = (["x"], {f: _kw() for f in fields})
        answers[wcs.SCA_INDEX] = ([], {})
        answers[wcs.ACTIVE_RESPONSES_INDEX] = ([], {})
        data = (await index_schema.check_index_schema(_FakeIndexer(answers), v5=True))["data"]
        by_family = {f["family"]: f for f in data["families"]}
        assert by_family["sca"]["status"] == "missing"
        assert by_family["active responses"]["status"] == "absent"
        assert by_family["findings"]["status"] == "ok"
        assert data["verdict"] == "problems"  # the SCA index only; the active-response one is optional

    @pytest.mark.asyncio
    async def test_v5_fields_not_seen_yet(self):
        answers = {index: (["x"], {f: _kw() for f in fields}) for _, index, _, fields in index_schema.FAMILIES_V5}
        findings_fields = dict(answers[wcs.FINDINGS_INDEX][1])
        del findings_fields["destination.ip"]  # no finding has had one yet
        del findings_fields["wazuh.rule.tags"]
        answers[wcs.FINDINGS_INDEX] = (["x"], findings_fields)
        templates = {
            wcs.FINDINGS_INDEX: {
                "x": [
                    {"path_match": "destination.ip"},
                    {"path_match": "wazuh.rule.*"},
                    {"match_mapping_type": "string"},
                ]
            }
        }
        fake = _FakeIndexer(answers, templates)
        data = (await index_schema.check_index_schema(fake, v5=True))["data"]
        findings = data["families"][0]
        assert data["verdict"] == "ok" and findings["status"] == "ok"
        assert {r["field"]: r["status"] for r in findings["fields"]} == {
            "destination.ip": "not_seen_yet",
            "wazuh.rule.tags": "not_seen_yet",
        }
        assert fake.template_calls == [wcs.FINDINGS_INDEX]  # only the family with a gap

    @pytest.mark.asyncio
    async def test_v5_unreadable_templates_are_assumed(self):
        answers = {index: (["x"], {f: _kw() for f in fields}) for _, index, _, fields in index_schema.FAMILIES_V5}
        answers[wcs.SCA_INDEX] = (["x"], {})
        fake = _FakeIndexer(answers, {wcs.SCA_INDEX: None})
        data = (await index_schema.check_index_schema(fake, v5=True))["data"]
        sca = next(f for f in data["families"] if f["family"] == "sca")
        assert sca["status"] == "ok" and sca["templates_read"] is False
        assert {r["status"] for r in sca["fields"]} == {"not_seen_yet"}

    @pytest.mark.asyncio
    async def test_unknown_when_field_caps_unavailable(self):
        fake = _FakeIndexer({wazuh_indexer.ALERTS_INDEX: None, wazuh_indexer.VULNERABILITY_INDEX: RuntimeError("down")})
        fake.answers[wazuh_indexer.ALERTS_INDEX] = None
        data = (await index_schema.check_index_schema(fake, v5=False))["data"]
        assert data["verdict"] == "unknown"
        assert {f["status"] for f in data["families"]} == {"unknown"}

    def test_every_listed_field_is_one_the_queries_use(self):
        source = Path(wazuh_indexer.__file__).read_text(encoding="utf-8")
        constants = {getattr(wcs, n) for n in dir(wcs) if n.isupper() and isinstance(getattr(wcs, n), str)}
        for _, _, _, fields in index_schema.FAMILIES_V4 + index_schema.FAMILIES_V5:
            for name in fields:
                assert f'"{name}"' in source or name in constants, name


class TestTool:
    def _session(self):
        s = mcp_server.MCPSession("t", None)
        s._auth_token = AuthToken(
            token="t", api_key_id="x", created_at=datetime.now(timezone.utc), scopes=["wazuh:read"]
        )
        return s

    @pytest.mark.asyncio
    async def test_without_indexer_is_an_error(self, monkeypatch):
        class C:
            _indexer_client = None

            async def data_is_v5(self):
                return False

        monkeypatch.setattr(mcp_server, "cluster_registry", ClusterRegistry({"default": C()}, "default", False))
        result = await mcp_server.handle_tools_call({"name": "check_index_schema", "arguments": {}}, self._session())
        assert result["isError"] is True

    @pytest.mark.asyncio
    async def test_tool_call(self, monkeypatch):
        answers = {index: (["x"], {f: _kw() for f in fields}) for _, index, _, fields in index_schema.FAMILIES_V4}

        class C:
            _indexer_client = _FakeIndexer(answers)

            async def data_is_v5(self):
                return False

        monkeypatch.setattr(mcp_server, "cluster_registry", ClusterRegistry({"default": C()}, "default", False))
        result = await mcp_server.handle_tools_call({"name": "check_index_schema", "arguments": {}}, self._session())
        data = json.loads(result["content"][0]["text"].split("\n", 1)[1])["data"]
        assert result["isError"] is False and data["verdict"] == "ok"
