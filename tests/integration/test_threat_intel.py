"""
lookup_threat_intel: the master switch, what is never sent, each provider's request and
verdict mapping, combining answers, caching, and the tool. Every provider is mocked; no test
reaches the network.
"""

import base64
import dataclasses
import json
import logging
import os
from datetime import datetime, timedelta, timezone

os.environ.setdefault("AUTH_MODE", "none")

import httpx  # noqa: E402
import pytest  # noqa: E402

from wazuh_mcp_server import server as mcp_server  # noqa: E402
from wazuh_mcp_server import threat_intel as ti  # noqa: E402
from wazuh_mcp_server.auth import AuthToken  # noqa: E402
from wazuh_mcp_server.config import ConfigurationError, ServerConfig  # noqa: E402
from wazuh_mcp_server.security import ToolValidationError, validate_indicator  # noqa: E402

ALL_KEYS = {
    "VIRUSTOTAL_API_KEY": "vt-key",
    "ABUSEIPDB_API_KEY": "ab-key",
    "GREYNOISE_API_KEY": "gn-key",
    "OTX_API_KEY": "otx-key",
}


def _intel(providers="virustotal,abuseipdb,greynoise,otx", **env):
    return ti.ThreatIntel.from_env(
        {"WAZUH_THREAT_INTEL": "true", "WAZUH_THREAT_INTEL_PROVIDERS": providers, **ALL_KEYS, **env}
    )


class Recorder:
    """Stands in for every provider: answers by host, records each request."""

    def __init__(self, answers):
        self.answers = answers  # host -> (status, json) or callable(request)
        self.requests = []

    def install(self, monkeypatch):
        real = httpx.AsyncClient

        def factory(**kwargs):
            kwargs.pop("follow_redirects", None)
            return real(transport=httpx.MockTransport(self.handle), **kwargs)

        monkeypatch.setattr(ti.httpx, "AsyncClient", factory)
        return self

    def handle(self, request):
        self.requests.append(request)
        answer = self.answers.get(request.url.host, (500, {}))
        if callable(answer):
            answer = answer(request)
        status, body = answer
        return httpx.Response(status, json=body)


VT_HOST, AB_HOST, GN_HOST, OTX_HOST, NA_HOST = (
    "www.virustotal.com",
    "api.abuseipdb.com",
    "api.greynoise.io",
    "otx.alienvault.com",
    "netapi.com",
)


def _vt(malicious=0, suspicious=0, harmless=60, undetected=10, **attrs):
    stats = {"malicious": malicious, "suspicious": suspicious, "harmless": harmless, "undetected": undetected}
    results = {f"Engine{i}": {"category": "malicious"} for i in range(malicious)}
    return 200, {"data": {"attributes": {"last_analysis_stats": stats, "last_analysis_results": results, **attrs}}}


class TestConfig:
    def test_off_by_default(self):
        intel = ti.ThreatIntel.from_env({})
        assert intel.enabled is False and intel.providers == ["virustotal"]

    def test_on_needs_the_key_of_each_listed_provider(self):
        with pytest.raises(ConfigurationError, match="VIRUSTOTAL_API_KEY"):
            ti.ThreatIntel.from_env({"WAZUH_THREAT_INTEL": "true"})
        with pytest.raises(ConfigurationError, match="ABUSEIPDB_API_KEY"):
            ti.ThreatIntel.from_env(
                {
                    "WAZUH_THREAT_INTEL": "1",
                    "WAZUH_THREAT_INTEL_PROVIDERS": "virustotal,abuseipdb",
                    "VIRUSTOTAL_API_KEY": "k",
                }
            )

    def test_greynoise_and_otx_keys_optional(self):
        intel = ti.ThreatIntel.from_env({"WAZUH_THREAT_INTEL": "yes", "WAZUH_THREAT_INTEL_PROVIDERS": "greynoise,otx"})
        assert intel.providers == ["greynoise", "otx"] and intel.keys == {}

    def test_netapi_takes_no_key(self):
        env = {"WAZUH_THREAT_INTEL": "true", "WAZUH_THREAT_INTEL_PROVIDERS": "netapi", "NETAPI_API_KEY": "k"}
        intel = ti.ThreatIntel.from_env(env)
        assert intel.providers == ["netapi"] and intel.keys == {}

    def test_off_does_not_need_keys(self):
        assert ti.ThreatIntel.from_env({"WAZUH_THREAT_INTEL_PROVIDERS": "otx"}).enabled is False

    @pytest.mark.parametrize(
        "env",
        [
            {"WAZUH_THREAT_INTEL_PROVIDERS": "virustotal,shodan"},
            {"WAZUH_THREAT_INTEL_PROVIDERS": " , "},
            {"WAZUH_THREAT_INTEL_CACHE_HOURS": "721"},
            {"WAZUH_THREAT_INTEL_CACHE_HOURS": "-1"},
            {"WAZUH_THREAT_INTEL": "maybe"},
        ],
    )
    def test_bad_values(self, env):
        with pytest.raises(ConfigurationError):
            ti.ThreatIntel.from_env(env)

    def test_tool_hidden_unless_switched_on(self, monkeypatch):
        monkeypatch.delenv("WAZUH_THREAT_INTEL", raising=False)
        assert "lookup_threat_intel" not in ServerConfig.from_env().ENABLED_TOOLS
        monkeypatch.setenv("WAZUH_THREAT_INTEL", "true")
        assert "lookup_threat_intel" in ServerConfig.from_env().ENABLED_TOOLS


class TestNeverSent:
    @pytest.mark.parametrize(
        "itype,value",
        [
            ("ip", "10.1.2.3"),
            ("ip", "192.168.0.1"),
            ("ip", "127.0.0.1"),
            ("ip", "169.254.1.1"),
            ("ip", "100.64.0.1"),  # carrier-grade NAT
            ("ip", "198.51.100.7"),  # documentation range
            ("ip", "::1"),
            ("ip", "fd00::1"),
            ("ip", "fe80::1"),
            ("domain", "fileserver.local"),
            ("domain", "dc01.corp"),
            ("domain", "printer.home.arpa"),
            ("domain", "git.internal"),
            ("domain", "build.example-corp.com"),  # from WAZUH_THREAT_INTEL_INTERNAL_DOMAINS
            ("url", "http://intranet.lan/login"),
            ("url", "https://10.0.0.5/admin"),
            ("url", "https://[fd00::5]/x"),
            ("url", "https://user:secret@evil.example/"),
            ("url", "https://alice@evil.example/"),
        ],
    )
    @pytest.mark.asyncio
    async def test_refused_and_nothing_sent(self, monkeypatch, itype, value):
        recorder = Recorder({}).install(monkeypatch)
        intel = _intel(WAZUH_THREAT_INTEL_INTERNAL_DOMAINS=".example-corp.com")
        data = (await intel.lookup(itype, value))["data"]
        assert data["verdict"] == "inconclusive" and data["sent_to"] == [] and data["not_sent"]
        assert recorder.requests == []

    def test_prepared_values(self):
        intel = _intel()
        assert intel.prepare("ip", "8.8.8.8") == ("8.8.8.8", None)
        assert intel.prepare("ip", "2001:4860:4860:0:0:0:0:8888") == ("2001:4860:4860::8888", None)
        assert intel.prepare("hash", "ABCDEF" * 6 + "abcd") == (("abcdef" * 6 + "abcd").lower(), None)
        assert intel.prepare("domain", "Evil.Example.") == ("evil.example", None)
        assert intel.prepare("url", "https://evil.example/a?b=1#token=x") == ("https://evil.example/a?b=1", None)


class TestVirusTotal:
    @pytest.mark.asyncio
    async def test_requests_and_key(self, monkeypatch):
        recorder = Recorder({VT_HOST: _vt()}).install(monkeypatch)
        intel = _intel("virustotal")
        await intel.lookup("ip", "8.8.8.8")
        await intel.lookup("domain", "evil.example")
        await intel.lookup("hash", "a" * 64)
        await intel.lookup("url", "https://evil.example/x")
        paths = [r.url.path for r in recorder.requests]
        url_id = base64.urlsafe_b64encode(b"https://evil.example/x").decode().strip("=")
        assert paths == [
            "/api/v3/ip_addresses/8.8.8.8",
            "/api/v3/domains/evil.example",
            "/api/v3/files/" + "a" * 64,
            f"/api/v3/urls/{url_id}",
        ]
        assert all(r.headers["x-apikey"] == "vt-key" for r in recorder.requests)

    @pytest.mark.parametrize(
        "answer,status,verdict",
        [
            (_vt(malicious=3), "found", "malicious"),
            (_vt(malicious=2), "found", "suspicious"),
            (_vt(suspicious=1), "found", "suspicious"),
            (_vt(), "found", "no_detections"),
            (_vt(harmless=0, undetected=0), "not_found", None),
            ((404, {"error": {"code": "NotFoundError"}}), "not_found", None),
            ((429, {"error": {"code": "QuotaExceededError"}}), "rate_limited", None),
            ((401, {"error": {"code": "WrongCredentialsError"}}), "error", None),
        ],
    )
    @pytest.mark.asyncio
    async def test_verdicts(self, monkeypatch, answer, status, verdict):
        Recorder({VT_HOST: answer}).install(monkeypatch)
        result = (await _intel("virustotal").lookup("ip", "8.8.8.8"))["data"]["providers"]["virustotal"]
        assert result["status"] == status and result.get("verdict") == verdict

    @pytest.mark.asyncio
    async def test_found_detail(self, monkeypatch):
        Recorder({VT_HOST: _vt(malicious=5, as_owner="ExampleNet", last_analysis_date=1766140800)}).install(monkeypatch)
        result = (await _intel("virustotal").lookup("ip", "8.8.8.8"))["data"]["providers"]["virustotal"]
        assert result["engines"]["malicious"] == 5 and len(result["flagged_by"]) == 5
        assert result["detail"] == "5 malicious and 0 suspicious of 75 engines"
        assert result["link"] == "https://www.virustotal.com/gui/ip-address/8.8.8.8"
        assert result["as_owner"] == "ExampleNet" and result["last_analysis"] == "2025-12-19T10:40:00+00:00"

    @pytest.mark.asyncio
    async def test_sha512_not_supported(self, monkeypatch):
        recorder = Recorder({}).install(monkeypatch)
        data = (await _intel("virustotal").lookup("hash", "b" * 128))["data"]
        assert data["providers"]["virustotal"]["status"] == "not_supported" and data["sent_to"] == []
        assert recorder.requests == []

    @pytest.mark.asyncio
    async def test_garbage_body(self, monkeypatch):
        Recorder({VT_HOST: (200, ["not", "an", "object"])}).install(monkeypatch)
        result = (await _intel("virustotal").lookup("ip", "8.8.8.8"))["data"]["providers"]["virustotal"]
        assert result["status"] == "error"


def _abuse(score, reports, **extra):
    return 200, {"data": {"abuseConfidenceScore": score, "totalReports": reports, "numDistinctUsers": 3, **extra}}


class TestAbuseIPDB:
    @pytest.mark.parametrize(
        "answer,status,verdict",
        [
            (_abuse(90, 40), "found", "malicious"),
            (_abuse(30, 4), "found", "suspicious"),
            (_abuse(5, 1), "found", "no_detections"),
            (_abuse(0, 0), "not_found", None),
            ((422, {"errors": [{"detail": "bad"}]}), "error", None),
        ],
    )
    @pytest.mark.asyncio
    async def test_verdicts(self, monkeypatch, answer, status, verdict):
        recorder = Recorder({AB_HOST: answer}).install(monkeypatch)
        result = (await _intel("abuseipdb").lookup("ip", "2001:db8:1::1".replace("db8", "4860")))["data"]
        provider = result["providers"]["abuseipdb"]
        assert provider["status"] == status and provider.get("verdict") == verdict
        request = recorder.requests[0]
        assert request.url.path == "/api/v2/check" and request.headers["Key"] == "ab-key"
        assert request.url.params["ipAddress"] == "2001:4860:1::1" and request.url.params["maxAgeInDays"] == "90"

    @pytest.mark.asyncio
    async def test_ip_only(self, monkeypatch):
        recorder = Recorder({}).install(monkeypatch)
        data = (await _intel("abuseipdb").lookup("domain", "evil.example"))["data"]
        assert data["providers"]["abuseipdb"]["status"] == "not_supported" and recorder.requests == []


class TestGreyNoise:
    @pytest.mark.parametrize(
        "answer,status,verdict",
        [
            ((200, {"classification": "malicious", "noise": True, "riot": False}), "found", "malicious"),
            ((200, {"classification": "benign", "noise": True, "riot": False}), "found", "no_detections"),
            ((200, {"noise": False, "riot": True, "name": "Google"}), "found", "no_detections"),
            ((200, {"classification": "unknown", "noise": True, "riot": False}), "found", None),
            (
                (404, {"message": "IP not observed scanning the internet or contained in RIOT data set."}),
                "not_found",
                None,
            ),
            ((429, {"plan": "community"}), "rate_limited", None),
        ],
    )
    @pytest.mark.asyncio
    async def test_verdicts(self, monkeypatch, answer, status, verdict):
        recorder = Recorder({GN_HOST: answer}).install(monkeypatch)
        result = (await _intel("greynoise").lookup("ip", "8.8.4.4"))["data"]["providers"]["greynoise"]
        assert result["status"] == status and result.get("verdict") == verdict
        assert recorder.requests[0].url.path == "/v3/community/8.8.4.4"
        assert recorder.requests[0].headers["key"] == "gn-key"

    @pytest.mark.asyncio
    async def test_without_key_and_ipv6(self, monkeypatch):
        recorder = Recorder({GN_HOST: (404, {})}).install(monkeypatch)
        intel = ti.ThreatIntel.from_env({"WAZUH_THREAT_INTEL": "true", "WAZUH_THREAT_INTEL_PROVIDERS": "greynoise"})
        await intel.lookup("ip", "8.8.4.4")
        assert "key" not in recorder.requests[0].headers
        data = (await intel.lookup("ip", "2001:4860:4860::8888"))["data"]
        assert data["providers"]["greynoise"]["status"] == "not_supported" and len(recorder.requests) == 1


class TestOTX:
    @pytest.mark.parametrize(
        "itype,value,path",
        [
            ("ip", "8.8.8.8", "/api/v1/indicators/IPv4/8.8.8.8/general"),
            ("ip", "2001:4860:4860::8888", "/api/v1/indicators/IPv6/2001:4860:4860::8888/general"),
            ("domain", "evil.example", "/api/v1/indicators/domain/evil.example/general"),
            ("domain", "cdn.evil.example", "/api/v1/indicators/hostname/cdn.evil.example/general"),
            ("hash", "c" * 40, "/api/v1/indicators/file/" + "c" * 40 + "/general"),
            ("url", "https://evil.example/a?b=1", "/api/v1/indicators/url/https://evil.example/a%3Fb%3D1/general"),
        ],
    )
    @pytest.mark.asyncio
    async def test_paths(self, monkeypatch, itype, value, path):
        recorder = Recorder({OTX_HOST: (200, {"pulse_info": {"count": 0, "pulses": []}})}).install(monkeypatch)
        await _intel("otx").lookup(itype, value)
        assert recorder.requests[0].url.raw_path.decode() == path
        assert recorder.requests[0].headers["X-OTX-API-KEY"] == "otx-key"

    @pytest.mark.parametrize(
        "body,status,verdict",
        [
            (
                {"pulse_info": {"count": 2, "pulses": [{"name": "Botnet C2"}, {"name": "Phishing"}]}},
                "found",
                "suspicious",
            ),
            ({"validation": [{"source": "majestic", "name": "Whitelisted domain"}]}, "found", "no_detections"),
            (  # allow-listed and in pulses (EICAR, popular domains): conflicting, no verdict
                {"validation": [{"source": "whitelist"}], "pulse_info": {"count": 120, "pulses": [{"name": "a"}] * 50}},
                "found",
                None,
            ),
            ({"pulse_info": {"count": 0, "pulses": []}}, "not_found", None),
        ],
    )
    @pytest.mark.asyncio
    async def test_verdicts(self, monkeypatch, body, status, verdict):
        Recorder({OTX_HOST: (200, body)}).install(monkeypatch)
        result = (await _intel("otx").lookup("domain", "evil.example"))["data"]["providers"]["otx"]
        assert result["status"] == status and result.get("verdict") == verdict
        if verdict == "suspicious":
            assert result["pulse_names"] == ["Botnet C2", "Phishing"] and result["pulses"] == 2


NETAPI_LISTED = {
    "listed_now": True,
    "listed_ever": True,
    "matched_value": "evil.example",
    "first_seen": "2026-12-01",
    "last_seen": "2026-12-26 21:24:38 UTC",
    "block_reason": "phishing",
    "threat_type": "related-phishing",
}
NETAPI_CLEAR = {"listed_now": False, "listed_ever": False, "matched_value": None, "block_reason": None}


class TestNetAPI:
    @pytest.mark.parametrize(
        "answer,status,verdict",
        [
            ((200, NETAPI_LISTED), "found", "suspicious"),
            ((200, {**NETAPI_LISTED, "matched_value": "Evil.Example"}), "found", "suspicious"),
            ((200, {**NETAPI_LISTED, "matched_value": None}), "found", None),
            ((200, NETAPI_CLEAR), "not_found", None),
            ((429, {"error": {"code": "rate_limited"}}), "rate_limited", None),
            ((400, {"error": {"code": "invalid_value"}}), "error", None),
            ((200, {"error": {"code": "unexpected"}}), "error", None),
        ],
    )
    @pytest.mark.asyncio
    async def test_verdicts(self, monkeypatch, answer, status, verdict):
        recorder = Recorder({NA_HOST: answer}).install(monkeypatch)
        result = (await _intel("netapi").lookup("domain", "evil.example"))["data"]["providers"]["netapi"]
        assert result["status"] == status and result.get("verdict") == verdict
        request = recorder.requests[0]
        assert request.url.path == "/api-json/"
        assert dict(request.url.params) == {"method": "compromised-check", "value": "evil.example"}

    @pytest.mark.asyncio
    async def test_no_key_is_sent(self, monkeypatch):
        recorder = Recorder({NA_HOST: (200, NETAPI_CLEAR)}).install(monkeypatch)
        await _intel("netapi").lookup("ip", "8.8.4.4")
        assert not any(key in str(recorder.requests[0].headers) for key in ALL_KEYS.values())

    @pytest.mark.asyncio
    async def test_blocked_request_is_not_reported_as_a_key_problem(self, monkeypatch):
        Recorder({NA_HOST: (403, {})}).install(monkeypatch)
        result = (await _intel("netapi").lookup("ip", "8.8.4.4"))["data"]["providers"]["netapi"]
        assert result == {"status": "error", "detail": "netapi answered HTTP 403", "checked_at": result["checked_at"]}

    @pytest.mark.asyncio
    async def test_listed_parent_domain_gives_no_verdict(self, monkeypatch):
        Recorder({NA_HOST: (200, NETAPI_LISTED)}).install(monkeypatch)
        data = (await _intel("netapi").lookup("domain", "login.evil.example"))["data"]
        result = data["providers"]["netapi"]
        assert data["verdict"] == "inconclusive" and "verdict" not in result
        assert result["matched"] == "evil.example" and result["threat_type"] == "related-phishing"
        assert "only the parent domain is listed" in result["detail"]

    @pytest.mark.parametrize(
        "days,verdict", [(3, "suspicious"), (90, "suspicious"), (91, None), (800, None), (None, None)]
    )
    @pytest.mark.asyncio
    async def test_old_listings_expire(self, monkeypatch, days, verdict):
        seen = None
        if days is not None:
            seen = (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%d %H:%M:%S UTC")
        Recorder({NA_HOST: (200, {**NETAPI_LISTED, "listed_now": False, "last_seen": seen})}).install(monkeypatch)
        result = (await _intel("netapi").lookup("domain", "evil.example"))["data"]["providers"]["netapi"]
        assert result["status"] == "found" and result.get("verdict") == verdict
        assert result["first_seen"] == "2026-12-01" and result["last_seen"] == seen
        assert result["listed_now"] is False and result["detail"].startswith("listed earlier")

    @pytest.mark.asyncio
    async def test_provider_text_is_cut_short(self, monkeypatch):
        fields = ("block_reason", "threat_type", "first_seen", "last_seen")
        answer = {**NETAPI_LISTED, **{name: "x" * 5000 for name in fields}, "matched_value": "y" * 5000}
        Recorder({NA_HOST: (200, answer)}).install(monkeypatch)
        result = (await _intel("netapi").lookup("domain", "evil.example"))["data"]["providers"]["netapi"]
        assert all(len(result[name]) == ti.NETAPI_TEXT_MAX for name in fields[1:])
        assert len(result["matched"]) == ti.NETAPI_DOMAIN_MAX and len(result["detail"]) < 200

    @pytest.mark.asyncio
    async def test_provider_text_is_always_a_string(self, monkeypatch):
        answer = {**NETAPI_LISTED, "block_reason": {"a": 1}, "threat_type": ["b"], "first_seen": 20261201}
        Recorder({NA_HOST: (200, answer)}).install(monkeypatch)
        result = (await _intel("netapi").lookup("domain", "evil.example"))["data"]["providers"]["netapi"]
        assert result["threat_type"] == "['b']" and result["first_seen"] == "20261201"
        assert result["detail"] == "on the current list ({'a': 1})"

    @pytest.mark.parametrize(
        "itype,value", [("hash", "c" * 64), ("url", "https://evil.example/a"), ("ip", "2001:4860:4860::8888")]
    )
    @pytest.mark.asyncio
    async def test_not_supported(self, monkeypatch, itype, value):
        recorder = Recorder({}).install(monkeypatch)
        data = (await _intel("netapi").lookup(itype, value))["data"]
        assert data["providers"]["netapi"]["status"] == "not_supported" and recorder.requests == []


class TestCombined:
    @pytest.mark.asyncio
    async def test_worst_verdict_wins(self, monkeypatch):
        Recorder(
            {
                VT_HOST: _vt(),
                AB_HOST: _abuse(95, 50),
                GN_HOST: (404, {}),
                OTX_HOST: (200, {"pulse_info": {"pulses": [{"name": "x"}]}}),
            }
        ).install(monkeypatch)
        data = (await _intel().lookup("ip", "8.8.8.8"))["data"]
        assert data["verdict"] == "malicious"
        assert data["sent_to"] == ["virustotal", "abuseipdb", "greynoise", "otx"]

    @pytest.mark.asyncio
    async def test_inconclusive_when_nobody_knows(self, monkeypatch):
        Recorder({VT_HOST: (404, {}), AB_HOST: _abuse(0, 0), GN_HOST: (429, {}), OTX_HOST: (503, {})}).install(
            monkeypatch
        )
        data = (await _intel().lookup("ip", "8.8.8.8"))["data"]
        assert data["verdict"] == "inconclusive" and "not the same as safe" in data["note"]

    @pytest.mark.asyncio
    async def test_inconclusive_when_answers_conflict(self, monkeypatch):
        body = {"validation": [{"source": "whitelist"}], "pulse_info": {"count": 3, "pulses": [{"name": "x" * 300}]}}
        Recorder({OTX_HOST: (200, body)}).install(monkeypatch)
        data = (await _intel("otx").lookup("domain", "evil.example"))["data"]
        assert data["verdict"] == "inconclusive" and "do not support a verdict" in data["note"]
        assert data["providers"]["otx"]["pulse_names"] == ["x" * 100]

    @pytest.mark.asyncio
    async def test_no_detections_is_qualified(self, monkeypatch):
        Recorder({VT_HOST: _vt()}).install(monkeypatch)
        data = (await _intel("virustotal").lookup("ip", "8.8.8.8"))["data"]
        assert data["verdict"] == "no_detections" and "not proof" in data["note"]
        assert "clean" not in json.dumps(data).lower()

    @pytest.mark.parametrize(
        "providers,answers,verdict",
        [
            ("virustotal", {VT_HOST: _vt(malicious=3)}, "malicious"),
            ("virustotal", {VT_HOST: _vt(suspicious=1)}, "suspicious"),
            (
                "virustotal,otx",
                {
                    VT_HOST: _vt(suspicious=1),
                    OTX_HOST: (200, {"validation": [{"source": "whitelist"}], "pulse_info": {"count": 2}}),
                },
                "suspicious",
            ),
        ],
    )
    @pytest.mark.asyncio
    async def test_malicious_and_suspicious_have_no_note(self, monkeypatch, providers, answers, verdict):
        Recorder(answers).install(monkeypatch)
        data = (await _intel(providers).lookup("ip", "8.8.8.8"))["data"]
        assert data["verdict"] == verdict and "note" not in data

    @pytest.mark.asyncio
    async def test_unreachable_provider(self, monkeypatch):
        def boom(request):
            raise httpx.ConnectError("down")

        recorder = Recorder({})
        recorder.handle = boom
        recorder.install(monkeypatch)
        result = (await _intel("virustotal").lookup("ip", "8.8.8.8"))["data"]
        assert result["providers"]["virustotal"] == {"status": "error", "detail": "request failed: ConnectError"}

    @pytest.mark.asyncio
    async def test_only_requested_providers(self, monkeypatch):
        recorder = Recorder({VT_HOST: _vt(), AB_HOST: _abuse(0, 0)}).install(monkeypatch)
        data = (await _intel().lookup("ip", "8.8.8.8", ["abuseipdb"]))["data"]
        assert list(data["providers"]) == ["abuseipdb"] and {r.url.host for r in recorder.requests} == {AB_HOST}


class TestCacheAndAudit:
    @pytest.mark.asyncio
    async def test_answers_cached_errors_not(self, monkeypatch):
        recorder = Recorder({VT_HOST: _vt(), AB_HOST: (500, {})}).install(monkeypatch)
        intel = _intel("virustotal,abuseipdb")
        await intel.lookup("ip", "8.8.8.8")
        second = (await intel.lookup("ip", "8.8.8.8"))["data"]["providers"]
        assert second["virustotal"]["cached"] is True and "cached" not in second["abuseipdb"]
        assert [r.url.host for r in recorder.requests] == [VT_HOST, AB_HOST, AB_HOST]

    @pytest.mark.asyncio
    async def test_cache_off(self, monkeypatch):
        recorder = Recorder({VT_HOST: _vt()}).install(monkeypatch)
        intel = _intel("virustotal", WAZUH_THREAT_INTEL_CACHE_HOURS="0")
        await intel.lookup("ip", "8.8.8.8")
        await intel.lookup("ip", "8.8.8.8")
        assert len(recorder.requests) == 2

    @pytest.mark.asyncio
    async def test_each_external_call_is_audited(self, monkeypatch, caplog):
        Recorder({VT_HOST: _vt()}).install(monkeypatch)
        with caplog.at_level(logging.INFO, logger="wazuh_mcp_server.audit"):
            await _intel("virustotal").lookup("ip", "8.8.8.8")
            await _intel("virustotal").lookup("ip", "10.0.0.1")  # refused: not logged as sent
        lines = [r.getMessage() for r in caplog.records if r.name == "wazuh_mcp_server.audit"]
        assert lines == ["Threat intel lookup: provider=virustotal type=ip indicator=8.8.8.8"]


def _session():
    s = mcp_server.MCPSession("t", None)
    s._auth_token = AuthToken(token="t", api_key_id="x", created_at=datetime.now(timezone.utc), scopes=["wazuh:read"])
    return s


async def _call(arguments):
    result = await mcp_server.handle_tools_call({"name": "lookup_threat_intel", "arguments": arguments}, _session())
    if result["isError"]:
        return result, None
    body = result["content"][0]["text"].split("\n", 1)[1].split("\n\n[Result completeness")[0]
    return result, json.loads(body)["data"]


class TestTool:
    def _enable(self, monkeypatch, intel):
        monkeypatch.setattr(mcp_server, "threat_intel", intel)
        tools = set(mcp_server.config.ENABLED_TOOLS) | {"lookup_threat_intel"}
        monkeypatch.setattr(mcp_server, "config", dataclasses.replace(mcp_server.config, ENABLED_TOOLS=tools))

    @pytest.mark.asyncio
    async def test_not_listed_by_default(self):
        listed = await mcp_server.handle_tools_list({}, _session())
        assert "lookup_threat_intel" not in {t["name"] for t in listed["tools"]}

    @pytest.mark.asyncio
    async def test_listed_and_open_world_when_on(self, monkeypatch):
        self._enable(monkeypatch, _intel("virustotal"))
        listed = await mcp_server.handle_tools_list({}, _session())
        tool = next(t for t in listed["tools"] if t["name"] == "lookup_threat_intel")
        assert tool["annotations"] == {"readOnlyHint": True, "openWorldHint": True}

    @pytest.mark.asyncio
    async def test_call(self, monkeypatch):
        Recorder({VT_HOST: _vt(malicious=4)}).install(monkeypatch)
        self._enable(monkeypatch, _intel("virustotal"))
        result, data = await _call({"indicator": "8.8.8.8"})
        assert result["isError"] is False and data["verdict"] == "malicious" and data["type"] == "ip"

    @pytest.mark.asyncio
    async def test_bad_arguments(self, monkeypatch):
        self._enable(monkeypatch, _intel("virustotal"))
        for args in (
            {"indicator": "not-an-ip"},
            {"indicator": "8.8.8.8", "indicator_type": "email"},
            {"indicator": "8.8.8.8", "providers": ["otx"]},  # not configured here
            {"indicator": "8.8.8.8", "providers": []},
            {"indicator": "8.8.8.8", "providers": "virustotal"},
        ):
            result, _ = await _call(args)
            assert result["isError"] is True, args

    @pytest.mark.asyncio
    async def test_switched_off_object_refuses(self, monkeypatch):
        self._enable(monkeypatch, ti.ThreatIntel.from_env({}))
        result, _ = await _call({"indicator": "8.8.8.8"})
        assert result["isError"] is True


class TestDomainValidation:
    @pytest.mark.parametrize(
        "domain",
        [
            "example.com",
            "login.office365.com",
            "a.us-east-1.amazonaws.com",
            "build.example-corp.com",
            "x.com",
            "xn--e1afmkfd.xn--p1ai",
        ],
    )
    def test_valid(self, domain):
        assert validate_indicator(domain, "domain") == domain

    @pytest.mark.parametrize(
        "domain",
        [
            "localhost",
            "-bad.com",
            "bad-.com",
            "a..com",
            "example.com.",
            "1.2.3.4",
            "a_b.com",
            "a.com/x",
            "a" * 64 + ".com",
        ],
    )
    def test_invalid(self, domain):
        with pytest.raises(ToolValidationError):
            validate_indicator(domain, "domain")
