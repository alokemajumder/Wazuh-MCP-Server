"""
get_attack_chains: tactic names and weights, the aggregation body on 4.x and 5.x, merging an
entity across fields, the score, and the tool call.
"""

import json
import os
from datetime import datetime, timezone

os.environ.setdefault("AUTH_MODE", "none")

import pytest  # noqa: E402

from wazuh_mcp_server import attack_chains as ac  # noqa: E402
from wazuh_mcp_server import server as mcp_server  # noqa: E402
from wazuh_mcp_server.api import wcs  # noqa: E402
from wazuh_mcp_server.api.wazuh_indexer import WazuhIndexerClient  # noqa: E402
from wazuh_mcp_server.auth import AuthToken  # noqa: E402
from wazuh_mcp_server.clusters import ClusterRegistry  # noqa: E402
from wazuh_mcp_server.config import ConfigurationError  # noqa: E402


class TestTactics:
    @pytest.mark.parametrize(
        "value,expected",
        [
            ("Credential Access", "TA0006"),
            ("credential access", "TA0006"),
            ("TA0008", "TA0008"),
            ("ta0112", "TA0112"),
            ("Defense Evasion", "TA0005"),  # Wazuh rulesets, ATT&CK before v19
            ("Stealth", "TA0005"),
            ("Defense Impairment", "TA0112"),
            ("Command and Control", "TA0011"),
            ("Something Else", None),
            ("", None),
        ],
    )
    def test_tactic_id(self, value, expected):
        assert ac.tactic_id(value) == expected

    def test_fifteen_tactics_in_matrix_order(self):
        assert len(ac.TACTICS) == 15
        assert [t[1] for t in ac.TACTICS[:3]] == ["Reconnaissance", "Resource Development", "Initial Access"]
        assert ac.TACTICS[-1][1] == "Impact"
        assert len({t[0] for t in ac.TACTICS}) == 15


class TestWeights:
    def test_defaults(self):
        weights, progression = ac.load_weights({})
        assert weights["TA0008"] == 5 and weights["TA0043"] == 1 and progression == 2

    def test_overrides(self):
        weights, progression = ac.load_weights(
            {
                "WAZUH_ATTACK_TACTIC_WEIGHTS": " Lateral Movement=8, TA0040=10 ,defense evasion=0",
                "WAZUH_ATTACK_PROGRESSION_WEIGHT": "3.5",
            }
        )
        assert weights["TA0008"] == 8 and weights["TA0040"] == 10 and weights["TA0005"] == 0
        assert weights["TA0006"] == 4 and progression == 3.5

    @pytest.mark.parametrize(
        "env",
        [
            {"WAZUH_ATTACK_TACTIC_WEIGHTS": "Lateral Movement"},
            {"WAZUH_ATTACK_TACTIC_WEIGHTS": "Hacking=3"},
            {"WAZUH_ATTACK_TACTIC_WEIGHTS": "Impact=-1"},
            {"WAZUH_ATTACK_TACTIC_WEIGHTS": "Impact=101"},
            {"WAZUH_ATTACK_TACTIC_WEIGHTS": "Impact=lots"},
            {"WAZUH_ATTACK_PROGRESSION_WEIGHT": "x"},
        ],
    )
    def test_bad_values_stop_startup(self, env):
        with pytest.raises(ConfigurationError):
            ac.load_weights(env)


class TestBody:
    def test_v4_agent(self):
        body = ac.build_body(4, "agent", "now-24h", "now", None, 100)
        filters = body["query"]["bool"]["filter"]
        assert filters == [
            {"range": {"timestamp": {"gte": "now-24h", "lte": "now"}}},
            {"exists": {"field": "rule.mitre.tactic"}},
        ]
        agg = body["aggs"]["by:agent.id"]
        assert agg["terms"]["order"] == [{"tactic_count": "desc"}, {"_count": "desc"}] and agg["terms"]["size"] == 100
        tactics = agg["aggs"]["tactics"]
        assert tactics["terms"]["field"] == "rule.mitre.tactic"
        assert tactics["aggs"]["first"] == {"min": {"field": "timestamp"}}
        assert tactics["aggs"]["techniques"]["terms"]["field"] == "rule.mitre.id"
        assert body["size"] == 0

    def test_v5_user_min_level(self):
        body = ac.build_body(5, "user", "now-7d", "now", 12, 50)
        assert set(body["aggs"]) == {f"by:{f}" for f in ac.ENTITY_FIELDS[(5, "user")]}
        filters = body["query"]["bool"]["filter"]
        assert {"exists": {"field": "wazuh.rule.mitre.tactic.name"}} in filters
        assert {"terms": {wcs.RULE_LEVEL: wcs.severities_at_or_above(12)}} in filters

    def test_v4_min_level(self):
        body = ac.build_body(4, "ip", "now-1h", "now", 10, 50)
        assert {"range": {"rule.level": {"gte": 10}}} in body["query"]["bool"]["filter"]


def _tactic(name, count, first, last, levels=(), techniques=()):
    return {
        "key": name,
        "doc_count": count,
        "first": {"value_as_string": first},
        "last": {"value_as_string": last},
        "levels": {"buckets": [{"key": k, "doc_count": 1} for k in levels]},
        "techniques": {"buckets": [{"key": t, "doc_count": 1} for t in techniques]},
    }


def _entity(key, count, tactics, agents=()):
    return {
        "key": key,
        "doc_count": count,
        "tactic_count": {"value": len(tactics)},
        "tactics": {"buckets": tactics},
        "agents": {"buckets": [{"key": a, "doc_count": count} for a in agents]},
    }


T = "2026-12-19T"
PROGRESSING = _entity(
    "001",
    30,
    [
        _tactic("Credential Access", 20, T + "09:00:00.000Z", T + "09:30:00.000Z", [10], ["T1110"]),
        _tactic("Lateral Movement", 5, T + "10:00:00.000Z", T + "10:10:00.000Z", [12], ["T1021"]),
        _tactic("Exfiltration", 5, T + "11:00:00.000Z", T + "11:05:00.000Z", [13], ["T1041"]),
    ],
    ["web01"],
)
REVERSED = _entity(
    "002",
    30,
    [
        _tactic("Exfiltration", 5, T + "09:00:00.000Z", T + "09:05:00.000Z", [5]),
        _tactic("Lateral Movement", 5, T + "10:00:00.000Z", T + "10:05:00.000Z", [5]),
        _tactic("Credential Access", 20, T + "11:00:00.000Z", T + "11:30:00.000Z", [5]),
    ],
    ["db01"],
)
SINGLE = _entity("003", 99, [_tactic("Discovery", 99, T + "08:00:00.000Z", T + "12:00:00.000Z", [3])], ["x"])


def _response(buckets_by_field, total=159):
    return {
        "hits": {"total": {"value": total}, "hits": []},
        "aggregations": {f"by:{f}": {"buckets": b} for f, b in buckets_by_field.items()},
    }


class TestScore:
    def test_progression_outranks_reverse_order(self):
        weights = ac.load_weights({})
        merged = ac._merge(_response({"agent.id": [PROGRESSING, REVERSED]}), 4, "agent")
        forward = ac.score_entity(merged["001"], *weights)
        backward = ac.score_entity(merged["002"], *weights)
        assert forward["score_parts"] == {"tactic_weights": 15.0, "forward_steps": 2, "progression_points": 4.0}
        assert forward["score"] == 19.0
        assert backward["score_parts"]["forward_steps"] == 0 and backward["score"] == 15.0
        assert [c["tactic"] for c in forward["chain"]] == ["Credential Access", "Lateral Movement", "Exfiltration"]
        assert forward["chain"][1] == {
            "tactic": "Lateral Movement",
            "tactic_id": "TA0008",
            "stage": 11,
            "as_tagged": ["Lateral Movement"],
            "first_seen": T + "10:00:00.000Z",
            "last_seen": T + "10:10:00.000Z",
            "alerts": 5,
            "max_level": 12,
            "techniques": ["T1021"],
            "weight": 5.0,
        }
        assert forward["furthest_stage"] == "Exfiltration" and forward["max_level"] == 13
        assert forward["first_seen"] == T + "09:00:00.000Z" and forward["last_seen"] == T + "11:05:00.000Z"

    def test_legacy_and_unknown_tactics(self):
        entity = _entity(
            "004",
            3,
            [
                _tactic("Defense Evasion", 1, T + "09:00:00.000Z", T + "09:00:00.000Z"),
                _tactic("Stealth", 1, T + "09:30:00.000Z", T + "09:30:00.000Z"),
                _tactic("Custom Thing", 1, T + "10:00:00.000Z", T + "10:00:00.000Z"),
            ],
        )
        merged = ac._merge(_response({"agent.id": [entity]}), 4, "agent")["004"]
        result = ac.score_entity(merged, *ac.load_weights({}))
        stealth, custom = result["chain"]
        assert stealth["tactic"] == "Stealth" and stealth["as_tagged"] == ["Defense Evasion", "Stealth"]
        assert stealth["first_seen"] == T + "09:00:00.000Z" and stealth["stage"] == 7
        assert custom == {**custom, "tactic": "Custom Thing", "tactic_id": None, "stage": None, "weight": 1.0}
        assert result["score"] == 4.0 and result["tactics"] == 2

    def test_user_merged_across_fields_without_double_counting(self):
        actor = _entity("Alice", 4, [_tactic("Credential Access", 4, T + "09:00:00.000Z", T + "09:10:00.000Z", [5])])
        target = _entity(
            "Alice",
            6,
            [
                _tactic("Credential Access", 3, T + "08:50:00.000Z", T + "09:00:00.000Z", [7]),
                _tactic("Privilege Escalation", 3, T + "09:20:00.000Z", T + "09:30:00.000Z", [8]),
            ],
        )
        dash = _entity("-", 50, [_tactic("Discovery", 50, T + "08:00:00.000Z", T + "08:00:00.000Z")])
        merged = ac._merge(_response({"data.srcuser": [actor], "data.dstuser": [target, dash]}), 4, "user")
        assert set(merged) == {"Alice"}
        alice = merged["Alice"]
        assert alice["alerts"] == 6
        ca = alice["tactics"]["TA0006"]
        assert ca["alerts"] == 4 and ca["first"] == T + "08:50:00.000Z" and ca["max_level"] == 7

    def test_v5_severity_levels(self):
        entity = _entity("002", 1, [_tactic("Impact", 1, T + "09:00:00Z", T + "09:00:00Z", ["critical", "low"])])
        merged = ac._merge(_response({wcs.AGENT_ID: [entity]}), 5, "agent")["002"]
        assert merged["tactics"]["TA0040"]["max_level"] == 15


class _Client:
    def __init__(self, response, v5=False):
        self.calls = []
        self._v5 = v5
        indexer = WazuhIndexerClient(host="indexer.test", use_ssl=False)

        async def aggregate(index, body):
            self.calls.append((index, body))
            return response

        indexer._aggregate = aggregate
        self._indexer_client = indexer

    async def data_is_v5(self):
        return self._v5


class TestFindChains:
    @pytest.mark.asyncio
    async def test_ranking_and_filter(self):
        client = _Client(_response({"agent.id": [SINGLE, REVERSED, PROGRESSING]}))
        data = (await ac.find_chains(client, "agent", "now-24h", "now", weights=ac.load_weights({})))["data"]
        assert [e["entity"] for e in data["entities"]] == ["001", "002"]  # 003 has one tactic
        assert data["entities"][0]["agents"] == ["web01"]
        assert data["alerts_with_tactics"] == 159 and data["entities_found"] == 2
        assert data["scoring"]["tactic_weights"]["Lateral Movement"] == 5 and "candidates_examined" not in data
        index, body = client.calls[0]
        assert index == "wazuh-alerts-*" and body["aggs"]["by:agent.id"]["terms"]["size"] == 100

    @pytest.mark.asyncio
    async def test_min_tactics_one_and_limit(self):
        client = _Client(_response({"agent.id": [SINGLE, REVERSED, PROGRESSING]}))
        data = (await ac.find_chains(client, "agent", "now-1h", "now", min_tactics=1, limit=2))["data"]
        assert data["entities_found"] == 3 and len(data["entities"]) == 2

    @pytest.mark.asyncio
    async def test_candidate_cap_is_reported(self):
        many = [_entity(f"{i:03d}", 1, [_tactic("Impact", 1, T + "09:00:00Z", T + "09:00:00Z")]) for i in range(50)]
        client = _Client(_response({"agent.id": many}))
        data = (await ac.find_chains(client, "agent", "now-1h", "now", min_tactics=1, limit=1))["data"]
        assert data["candidates_examined"] == 50 and "Only the 50 entities" in data["note"]

    @pytest.mark.asyncio
    async def test_v5_excludes_ar_requests(self):
        client = _Client(_response({}), v5=True)
        await ac.find_chains(client, "ip", "now-1h", "now")
        index, body = client.calls[0]
        assert index == wcs.FINDINGS_INDEX
        assert {"term": {"tags": wcs.AR_REQUEST_TAG}} in body["query"]["bool"]["must_not"]
        assert set(body["aggs"]) == {"by:source.ip", "by:client.ip"}


def _session():
    s = mcp_server.MCPSession("t", None)
    s._auth_token = AuthToken(token="t", api_key_id="x", created_at=datetime.now(timezone.utc), scopes=["wazuh:read"])
    return s


async def _call(monkeypatch, client, arguments):
    monkeypatch.setattr(mcp_server, "cluster_registry", ClusterRegistry({"default": client}, "default", False))
    result = await mcp_server.handle_tools_call({"name": "get_attack_chains", "arguments": arguments}, _session())
    if result["isError"]:
        return result, None
    body = result["content"][0]["text"].split("\n", 1)[1].split("\n\n[Result completeness")[0]
    return result, json.loads(body)["data"]


class TestTool:
    @pytest.mark.asyncio
    async def test_defaults(self, monkeypatch):
        client = _Client(_response({"agent.id": [PROGRESSING]}))
        result, data = await _call(monkeypatch, client, {})
        assert result["isError"] is False
        assert data["entity_type"] == "agent" and data["window"] == {"start": "now-24h", "end": "now"}
        assert data["entities"][0]["entity"] == "001"

    @pytest.mark.asyncio
    async def test_window_and_level(self, monkeypatch):
        client = _Client(_response({}))
        _, data = await _call(
            monkeypatch,
            client,
            {"entity_type": "ip", "start": "2026-12-18T00:00:00Z", "end": "2026-12-19T00:00:00Z", "min_level": 10},
        )
        filters = client.calls[0][1]["query"]["bool"]["filter"]
        assert filters[0] == {"range": {"timestamp": {"gte": "2026-12-18T00:00:00Z", "lte": "2026-12-19T00:00:00Z"}}}
        assert data["min_level"] == 10

    @pytest.mark.asyncio
    async def test_bad_arguments(self, monkeypatch):
        for args in (
            {"entity_type": "host"},
            {"min_tactics": 0},
            {"min_tactics": 16},
            {"min_level": 17},
            {"limit": 101},
            {"time_range": "1y"},
            {"start": "last tuesday"},
        ):
            result, _ = await _call(monkeypatch, _Client(_response({})), args)
            assert result["isError"] is True, args

    @pytest.mark.asyncio
    async def test_without_indexer(self, monkeypatch):
        client = _Client(_response({}))
        client._indexer_client = None
        result, _ = await _call(monkeypatch, client, {})
        assert result["isError"] is True
