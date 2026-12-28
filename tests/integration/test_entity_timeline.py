"""
get_entity_timeline: entity validation, the search body on 4.x and 5.x, and how a response
becomes a timeline (roles, order, related entities, levels, the agent record).
"""

import json
import os
from datetime import datetime, timezone

os.environ.setdefault("AUTH_MODE", "none")

import pytest  # noqa: E402

from wazuh_mcp_server import completeness, entity_timeline  # noqa: E402
from wazuh_mcp_server import server as mcp_server  # noqa: E402
from wazuh_mcp_server.api import wcs  # noqa: E402
from wazuh_mcp_server.api.wazuh_indexer import WazuhIndexerClient  # noqa: E402
from wazuh_mcp_server.auth import AuthToken  # noqa: E402
from wazuh_mcp_server.clusters import ClusterRegistry  # noqa: E402
from wazuh_mcp_server.security import ToolValidationError  # noqa: E402


class TestCleanEntity:
    @pytest.mark.parametrize(
        "etype,value,expected",
        [
            ("ip", " 10.0.0.5 ", ("ip", "10.0.0.5")),
            ("IP", "2001:DB8:0:0::1", ("ip", "2001:db8::1")),
            ("agent", "7", ("agent", "007")),
            ("agent", "00123", ("agent", "00123")),
            ("user", "WS01$", ("user", "WS01$")),
            ("user", "CORP admin", ("user", "CORP admin")),
        ],
    )
    def test_valid(self, etype, value, expected):
        assert entity_timeline.clean_entity(etype, value) == expected

    @pytest.mark.parametrize(
        "etype,value",
        [
            ("host", "x"),
            ("ip", "10.0.0.256"),
            ("ip", ""),
            ("agent", "abc"),
            ("agent", "123456"),
            ("user", "a\nb"),
            ("user", "x" * 257),
            ("user", None),
        ],
    )
    def test_invalid(self, etype, value):
        with pytest.raises(ToolValidationError):
            entity_timeline.clean_entity(etype, value)


def _should_fields(body):
    should = body["query"]["bool"]["should"]
    return [next(iter(c["term"])) for c in should], should


class TestInterval:
    NOW = datetime(2026, 12, 19, 12, 0, tzinfo=timezone.utc)

    @pytest.mark.parametrize(
        "start,end,expected",
        [
            ("now-1h", "now", "5m"),  # 12 buckets; 1m would give 60
            ("now-6h", "now", "10m"),
            ("now-24h", "now", "30m"),
            ("now-7d", "now", "6h"),
            ("now-30d", "now", "1d"),
            ("now-1d/d", "now", "30m"),
            ("2026-12-18T09:00:00Z", "2026-12-18T12:00:00Z", "5m"),
            ("2026-12-18", "2026-12-19T12:00:00+00:00", "1h"),
            ("now-2y", "now", "7d"),
            ("now", "now-1h", "1h"),  # end before start: the Indexer returns nothing anyway
            ("garbage", "now", "1h"),
        ],
    )
    def test_interval(self, start, end, expected):
        assert entity_timeline.histogram_interval(start, end, self.NOW) == expected


class TestBody:
    def test_v4_ip(self):
        body = entity_timeline.build_body(4, ("ip", "10.0.0.5"), "now-24h", "now", 50, True)
        fields, should = _should_fields(body)
        assert fields == list(entity_timeline.FIELDS[(4, "ip")])
        assert should[0] == {"term": {"data.srcip": "10.0.0.5"}}  # no case_insensitive on IPs
        assert body["query"]["bool"]["minimum_should_match"] == 1
        assert body["query"]["bool"]["filter"] == [{"range": {"timestamp": {"gte": "now-24h", "lte": "now"}}}]
        assert body["sort"] == [{"timestamp": {"order": "desc"}}] and body["size"] == 50
        assert body["aggs"]["activity"] == {
            "date_histogram": {"field": "timestamp", "fixed_interval": "30m", "min_doc_count": 1}
        }
        assert "related:agent.ip" not in body["aggs"] and "related:data.dstip" in body["aggs"]
        assert "related:data.win.eventdata.targetUserName" in body["aggs"]

    def test_v5_user_case_insensitive(self):
        body = entity_timeline.build_body(5, ("user", "Admin"), "now-7d", "now", 10, True)
        fields, should = _should_fields(body)
        assert "user.target.name" in fields and "related.user" in fields
        assert should[0] == {"term": {"user.name": {"value": "Admin", "case_insensitive": True}}}
        assert body["query"]["bool"]["filter"][0]["range"][wcs.TIMESTAMP]["gte"] == "now-7d"
        assert body["aggs"]["by_level"]["terms"]["field"] == wcs.RULE_LEVEL
        assert body["aggs"]["tactics"]["terms"]["field"] == "wazuh.rule.mitre.tactic.name"

    def test_case_sensitive_user(self):
        body = entity_timeline.build_body(4, ("user", "root"), "now-1h", "now", 5, False)
        assert _should_fields(body)[1][0] == {"term": {"data.srcuser": "root"}}

    def test_agent(self):
        body = entity_timeline.build_body(5, ("agent", "001"), "now-1h", "now", 5, True)
        assert _should_fields(body)[1] == [{"term": {wcs.AGENT_ID: "001"}}]

    def test_source_lists_every_field_read(self):
        source = set(entity_timeline._source_fields(4))
        for f in entity_timeline.FIELDS[(4, "ip")]:
            assert f in source
        assert {"timestamp", "rule.mitre.tactic", "full_log", "location"} <= source


def _hit(src):
    return {"_source": src}


V4_RESPONSE = {
    "hits": {
        "total": {"value": 3},
        "hits": [  # newest first, as sorted
            _hit(
                {
                    "timestamp": "2026-12-19T10:05:00.000+0000",
                    "rule": {"id": "5715", "level": 3, "description": "sshd: authentication success."},
                    "agent": {"id": "001", "name": "web01", "ip": "10.0.0.9"},
                    "data": {"srcip": "203.0.113.7", "dstuser": "deploy"},
                    "full_log": "x" * 400,
                    "location": "/var/log/auth.log",
                }
            ),
            _hit(
                {
                    "timestamp": "2026-12-19T10:00:00.000+0000",
                    "rule": {
                        "id": "5763",
                        "level": 10,
                        "description": "sshd: brute force trying to get access to the system.",
                        "mitre": {"id": ["T1110"], "tactic": ["Credential Access"]},
                    },
                    "agent": {"id": "001", "name": "web01"},
                    "data": {"srcip": "203.0.113.7", "srcuser": "-"},
                }
            ),
        ],
    },
    "aggregations": {
        "first_seen": {"value": 1.7e12, "value_as_string": "2026-12-19T09:58:00.000Z"},
        "last_seen": {"value": 1.7e12, "value_as_string": "2026-12-19T10:05:00.000Z"},
        "activity": {"interval": "5m", "buckets": [{"key_as_string": "2026-12-19T09:55:00.000Z", "doc_count": 3}]},
        "by_rule": {
            "buckets": [
                {
                    "key": "5763",
                    "doc_count": 2,
                    "info": {"hits": {"hits": [_hit({"rule": {"description": "sshd: brute force", "level": 10}})]}},
                }
            ]
        },
        "by_level": {"buckets": [{"key": 10, "doc_count": 2}, {"key": 3, "doc_count": 1}]},
        "tactics": {"buckets": [{"key": "Credential Access", "doc_count": 2}]},
        "agents": {"buckets": [{"key": "web01", "doc_count": 3}]},
        "related:data.srcip": {"buckets": [{"key": "203.0.113.7", "doc_count": 3}]},
        "related:data.dstip": {"buckets": [{"key": "10.0.0.9", "doc_count": 1}]},
        "related:data.srcuser": {"buckets": [{"key": "-", "doc_count": 1}]},
        "related:data.dstuser": {"buckets": [{"key": "deploy", "doc_count": 1}]},
    },
}


class TestSummarise:
    def test_v4_ip_timeline(self):
        data = entity_timeline.summarise(V4_RESPONSE, 4, ("ip", "203.0.113.7"), True)
        assert data["total_events"] == 3 and data["events_shown"] == 2
        assert "2 newest of 3" in data["note"]
        first, second = data["events"]
        assert first["time"] < second["time"]  # oldest first
        assert first["matched_as"] == ["source"]
        assert first["mitre"] == {"tactics": ["Credential Access"], "techniques": ["T1110"]}
        assert "users" not in first  # "-" is Windows/sshd for no account
        assert second["users"] == ["deploy"] and second["ips"] == ["203.0.113.7"]
        assert second["log"].endswith("...") and len(second["log"]) == entity_timeline.FULL_LOG_CHARS + 3
        assert data["related"]["ips"] == [{"value": "10.0.0.9", "events": 1}]  # not the entity itself
        assert data["related"]["users"] == [{"value": "deploy", "events": 1}]
        assert data["levels"] == {"10": 2, "3": 1}
        assert data["top_rules"][0] == {"rule_id": "5763", "count": 2, "description": "sshd: brute force", "level": 10}
        assert data["first_seen"] == "2026-12-19T09:58:00.000Z"
        assert data["activity"] == {"interval": "5m", "buckets": [{"start": "2026-12-19T09:55:00.000Z", "events": 3}]}

    def test_v5_user_roles_and_severity(self):
        response = {
            "hits": {
                "total": {"value": 1},
                "hits": [
                    _hit(
                        {
                            "@timestamp": "2026-12-19T10:00:00Z",
                            "wazuh": {
                                "rule": {"id": "r1", "level": "high", "title": "Logon failure"},
                                "agent": {"id": "002", "name": "dc01"},
                            },
                            "source": {"ip": "198.51.100.4"},
                            "user": {"name": "administrator", "target": {"name": "ADMINISTRATOR"}},
                            "event": {"original": "4625 ..."},
                        }
                    )
                ],
            },
            "aggregations": {"by_level": {"buckets": [{"key": "high", "doc_count": 1}]}},
        }
        data = entity_timeline.summarise(response, 5, ("user", "Administrator"), True)
        event = data["events"][0]
        assert event["matched_as"] == ["actor", "target"]
        assert event["rule"] == {"id": "r1", "level": 14, "description": "Logon failure", "severity": "high"}
        assert event["log"] == "4625 ..."
        assert data["levels"] == {"14": 1} and data["case_insensitive"] is True
        assert "note" not in data
        strict = entity_timeline.summarise(response, 5, ("user", "Administrator"), False)
        assert strict["events"][0]["matched_as"] == []

    def test_empty(self):
        data = entity_timeline.summarise({"hits": {"total": {"value": 0}, "hits": []}}, 4, ("agent", "009"), True)
        assert data["total_events"] == 0 and data["events"] == [] and data["first_seen"] is None


class _Client:
    def __init__(self, response, v5=False, agents=None, agents_error=None):
        self.calls = []
        self._v5 = v5
        self.agents = agents
        self.agents_error = agents_error
        indexer = WazuhIndexerClient(host="indexer.test", use_ssl=False)

        async def aggregate(index, body):
            self.calls.append((index, body))
            return response

        indexer._aggregate = aggregate
        self._indexer_client = indexer

    async def data_is_v5(self):
        return self._v5

    async def get_agents(self, agent_id=None, limit=100, **_):
        if self.agents_error:
            raise self.agents_error
        return self.agents


def _session(scopes=("wazuh:read",)):
    s = mcp_server.MCPSession("t", None)
    s._auth_token = AuthToken(token="t", api_key_id="x", created_at=datetime.now(timezone.utc), scopes=list(scopes))
    return s


async def _call(monkeypatch, client, arguments):
    monkeypatch.setattr(mcp_server, "cluster_registry", ClusterRegistry({"default": client}, "default", False))
    result = await mcp_server.handle_tools_call({"name": "get_entity_timeline", "arguments": arguments}, _session())
    if result["isError"]:
        return result, None
    body = result["content"][0]["text"].split("\n", 1)[1].split("\n\n[Result completeness")[0]
    return result, json.loads(body)["data"]


EMPTY = {"hits": {"total": {"value": 0}, "hits": []}, "aggregations": {}}


class TestTool:
    @pytest.mark.asyncio
    async def test_ip_v4(self, monkeypatch):
        client = _Client(V4_RESPONSE)
        result, data = await _call(
            monkeypatch, client, {"entity_type": "ip", "value": "203.0.113.7", "time_range": "7d"}
        )
        assert result["isError"] is False
        index, body = client.calls[0]
        assert index == "wazuh-alerts-*"
        assert body["query"]["bool"]["filter"][0]["range"]["timestamp"] == {"gte": "now-7d", "lte": "now"}
        assert data["window"] == {"start": "now-7d", "end": "now"} and data["wazuh_major_version"] == 4
        assert "agent" not in data

    @pytest.mark.asyncio
    async def test_v5_excludes_ar_requests_and_explicit_window(self, monkeypatch):
        client = _Client(EMPTY, v5=True)
        _, data = await _call(
            monkeypatch,
            client,
            {"entity_type": "user", "value": "bob", "start": "2026-12-18T09:00:00Z", "end": "2026-12-18T12:00:00Z"},
        )
        index, body = client.calls[0]
        assert index == wcs.FINDINGS_INDEX
        must_not = body["query"]["bool"]["must_not"]
        assert {"term": {"tags": wcs.AR_REQUEST_TAG}} in must_not
        inner = body["query"]["bool"]["must"][0]["bool"]
        assert inner["filter"][0]["range"][wcs.TIMESTAMP] == {
            "gte": "2026-12-18T09:00:00Z",
            "lte": "2026-12-18T12:00:00Z",
        }

    @pytest.mark.asyncio
    async def test_agent_record(self, monkeypatch):
        agents = {
            "data": {
                "affected_items": [
                    {
                        "id": "001",
                        "name": "web01",
                        "ip": "10.0.0.9",
                        "status": "active",
                        "dateAdd": "2026-01-02T03:04:05Z",
                        "lastKeepAlive": "2026-12-19T10:06:00Z",
                        "os": {"name": "Ubuntu", "version": "24.04", "platform": "ubuntu"},
                    }
                ]
            }
        }
        _, data = await _call(monkeypatch, _Client(EMPTY, agents=agents), {"entity_type": "agent", "value": "1"})
        assert data["entity"] == {"type": "agent", "value": "001"}
        assert data["agent"]["dateAdd"] == "2026-01-02T03:04:05Z" and data["agent"]["os"] == "Ubuntu 24.04"

    @pytest.mark.asyncio
    async def test_unregistered_agent(self, monkeypatch):
        _, data = await _call(
            monkeypatch,
            _Client(EMPTY, agents={"data": {"affected_items": []}}),
            {"entity_type": "agent", "value": "42"},
        )
        assert data["agent"] == {"id": "042", "status": "not registered with the Manager"}

    @pytest.mark.asyncio
    async def test_manager_failure_is_partial(self, monkeypatch):
        client = _Client(EMPTY, agents_error=ValueError("HTTP 503"))
        result, data = await _call(monkeypatch, client, {"entity_type": "agent", "value": "001"})
        assert result["isError"] is False and "agent" not in data
        assert "[Result completeness: PARTIAL]" in result["content"][0]["text"]
        assert "Manager agent record" in result["content"][0]["text"]

    @pytest.mark.asyncio
    async def test_bad_arguments(self, monkeypatch):
        for args in (
            {"entity_type": "ip", "value": "nope"},
            {"entity_type": "host", "value": "x"},
            {"entity_type": "ip", "value": "10.0.0.1", "time_range": "2y"},
            {"entity_type": "ip", "value": "10.0.0.1", "limit": 501},
            {"entity_type": "ip", "value": "10.0.0.1", "start": "yesterday"},
        ):
            result, _ = await _call(monkeypatch, _Client(EMPTY), args)
            assert result["isError"] is True, args

    @pytest.mark.asyncio
    async def test_without_indexer(self, monkeypatch):
        client = _Client(EMPTY)
        client._indexer_client = None
        result, _ = await _call(monkeypatch, client, {"entity_type": "ip", "value": "10.0.0.1"})
        assert result["isError"] is True

    def test_completeness_is_per_call(self):
        token = completeness.begin()
        completeness.end(token)
        assert completeness.issues() == []
