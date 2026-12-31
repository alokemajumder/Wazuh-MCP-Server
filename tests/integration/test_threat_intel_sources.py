"""
lookup_threat_intel: abuse.ch ThreatFox and URLhaus, the CrowdSec CTI API, InternetData, IP2Location.io, and the operator's MISP.

The request each provider receives is pinned to its published API, and so is the reading of each
answer. A listing on its own is not a verdict: age, confidence and what was actually matched decide.
"""

import json
import logging
import os
from datetime import datetime, timedelta, timezone

os.environ.setdefault("AUTH_MODE", "none")

import httpx  # noqa: E402
import pytest  # noqa: E402

from wazuh_mcp_server import threat_intel as ti  # noqa: E402
from wazuh_mcp_server.config import ConfigurationError  # noqa: E402

TF_HOST, UH_HOST, CS_HOST, ID_HOST, MISP_HOST = (
    "threatfox-api.abuse.ch",
    "urlhaus-api.abuse.ch",
    "cti.api.crowdsec.net",
    "api.internetdata.io",
    "misp.corp.example",
)
KEYS = {
    "ABUSECH_AUTH_KEY": "abusech-key",
    "CROWDSEC_CTI_API_KEY": "crowdsec-key",
    "INTERNETDATA_API_KEY": "internetdata-key",
    "MISP_API_KEY": "misp-key",
    "MISP_URL": f"https://{MISP_HOST}/",
}
SHA256 = "b325c92fa540edeb89b95dbfd4400c1cb33599c66859a87aead820e568a2ebe7"
MD5 = "5b7e82e051ade4b14d163eea2a17bf8b"
SHA1 = "da39a3ee5e6b4b0d3255bfef95601890afd80709"


def _days_ago(days):
    return (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%d %H:%M:%S UTC")


def _intel(providers, **env):
    return ti.ThreatIntel.from_env(
        {"WAZUH_THREAT_INTEL": "true", "WAZUH_THREAT_INTEL_PROVIDERS": providers, **KEYS, **env}
    )


class Recorder:
    def __init__(self, answers):
        self.answers = answers
        self.requests = []
        self.client_options = []

    def install(self, monkeypatch):
        real = httpx.AsyncClient

        def factory(**kwargs):
            self.client_options.append(dict(kwargs))
            kwargs.pop("follow_redirects", None)
            kwargs.pop("verify", None)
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


async def _ask(monkeypatch, provider, answer, kind, value, host, **env):
    recorder = Recorder({host: answer}).install(monkeypatch)
    data = (await _intel(provider, **env).lookup(kind, value))["data"]
    return data["providers"][provider], recorder, data


def _form(request):
    return dict(httpx.QueryParams(request.content.decode()))


# ---------------------------------------------------------------------- ThreatFox


def _tf(ioc, confidence=100, first_seen=None, last_seen=None, **extra):
    return {
        "id": "41",
        "ioc": ioc,
        "threat_type": "botnet_cc",
        "ioc_type": "ip:port",
        "malware": "win.cobalt_strike",
        "malware_printable": "Cobalt Strike",
        "confidence_level": confidence,
        "first_seen": first_seen or _days_ago(3),
        "last_seen": last_seen,
        "tags": ["c2", "CobaltStrike"],
        **extra,
    }


class TestThreatFox:
    @pytest.mark.asyncio
    async def test_an_address_is_matched_with_its_port_and_nothing_else(self, monkeypatch):
        entries = [_tf("45.155.205.9:443"), _tf("45.155.205.90:8080", id="42"), _tf("145.155.205.9:1", id="43")]
        result, recorder, _ = await _ask(
            monkeypatch, "threatfox", (200, {"query_status": "ok", "data": entries}), "ip", "45.155.205.9", TF_HOST
        )
        request = recorder.requests[0]
        assert request.method == "POST" and request.url.path == "/api/v1/"
        assert json.loads(request.content) == {
            "query": "search_ioc",
            "search_term": "45.155.205.9",
            "exact_match": False,
        }
        assert request.headers["Auth-Key"] == "abusech-key"
        assert result["status"] == "found" and result["indicators"] == 1 and result["verdict"] == "malicious"
        assert result["malware"] == ["Cobalt Strike"] and result["threat_types"] == ["botnet_cc"]
        assert result["link"] == "https://threatfox.abuse.ch/ioc/41/"

    @pytest.mark.asyncio
    async def test_only_neighbours_matched_means_not_found(self, monkeypatch):
        answer = (200, {"query_status": "ok", "data": [_tf("45.155.205.90:8080")]})
        result, _, data = await _ask(monkeypatch, "threatfox", answer, "ip", "45.155.205.9", TF_HOST)
        assert result["status"] == "not_found" and data["verdict"] == "inconclusive"

    @pytest.mark.parametrize(
        "confidence,age,verdict",
        [(100, 3, "malicious"), (75, 170, "malicious"), (100, 400, "suspicious"), (50, 3, "suspicious"), (25, 3, None)],
    )
    @pytest.mark.asyncio
    async def test_confidence_and_age_decide(self, monkeypatch, confidence, age, verdict):
        answer = (200, {"query_status": "ok", "data": [_tf("evil.example", confidence, _days_ago(age))]})
        result, recorder, _ = await _ask(monkeypatch, "threatfox", answer, "domain", "evil.example", TF_HOST)
        assert json.loads(recorder.requests[0].content)["exact_match"] is True
        assert result["status"] == "found" and result.get("verdict") == verdict and result["confidence"] == confidence

    @pytest.mark.asyncio
    async def test_a_later_sighting_keeps_an_old_indicator_current(self, monkeypatch):
        entry = _tf("evil.example", 100, _days_ago(900), _days_ago(5))
        result, _, _ = await _ask(
            monkeypatch, "threatfox", (200, {"query_status": "ok", "data": [entry]}), "domain", "evil.example", TF_HOST
        )
        assert result["verdict"] == "malicious" and result["first_seen"] < result["last_seen"]

    @pytest.mark.asyncio
    async def test_hash(self, monkeypatch):
        answer = (200, {"query_status": "ok", "data": [_tf("45.155.205.9:443", 100, _days_ago(900))]})
        result, recorder, _ = await _ask(monkeypatch, "threatfox", answer, "hash", SHA256.upper(), TF_HOST)
        assert json.loads(recorder.requests[0].content) == {"query": "search_hash", "hash": SHA256}
        assert result["verdict"] == "malicious" and result["related_indicators"] == ["45.155.205.9:443"]

    @pytest.mark.asyncio
    async def test_sha1_is_not_asked(self, monkeypatch):
        result, recorder, data = await _ask(monkeypatch, "threatfox", (200, {}), "hash", SHA1, TF_HOST)
        assert result["status"] == "not_supported" and recorder.requests == [] and data["sent_to"] == []

    @pytest.mark.parametrize(
        "answer,status",
        [
            ((200, {"query_status": "no_result", "data": "Your search did not yield any results"}), "not_found"),
            ((200, {"query_status": "illegal_search_term", "data": "..."}), "error"),
            ((200, {"unexpected": True}), "error"),
            ((200, {"query_status": "ok", "data": "not a list"}), "error"),
            ((401, {}), "error"),
            ((429, {}), "rate_limited"),
        ],
    )
    @pytest.mark.asyncio
    async def test_other_answers(self, monkeypatch, answer, status):
        result, _, _ = await _ask(monkeypatch, "threatfox", answer, "url", "http://evil.example/a.exe", TF_HOST)
        assert result["status"] == status and "verdict" not in result

    @pytest.mark.asyncio
    async def test_third_party_text_is_cut(self, monkeypatch):
        entry = _tf("evil.example", malware_printable="x" * 5000, tags=["t" * 5000, {"not": "text"}, "ok"] * 20)
        result, _, _ = await _ask(
            monkeypatch, "threatfox", (200, {"query_status": "ok", "data": [entry]}), "domain", "evil.example", TF_HOST
        )
        assert len(result["malware"][0]) == ti.TEXT_MAX and result["tags"] == ["t" * ti.TEXT_MAX, "ok"]


# ---------------------------------------------------------------------- URLhaus

URL = "http://evil.example/payload.exe"


class TestURLhaus:
    @pytest.mark.parametrize(
        "url_status,added,verdict",
        [("online", 400, "malicious"), ("offline", 10, "suspicious"), ("offline", 400, None), ("unknown", 400, None)],
    )
    @pytest.mark.asyncio
    async def test_url(self, monkeypatch, url_status, added, verdict):
        body = {
            "query_status": "ok",
            "urlhaus_reference": "https://urlhaus.abuse.ch/url/105821/",
            "url_status": url_status,
            "date_added": _days_ago(added),
            "threat": "malware_download",
            "tags": ["emotet", "heodo"],
            "payloads": [{"filename": "a.exe"}],
        }
        result, recorder, _ = await _ask(monkeypatch, "urlhaus", (200, body), "url", URL + "#frag", UH_HOST)
        request = recorder.requests[0]
        assert request.method == "POST" and request.url.path == "/v1/url/" and _form(request) == {"url": URL}
        assert request.headers["Auth-Key"] == "abusech-key"
        assert result["status"] == "found" and result.get("verdict") == verdict
        assert result["tags"] == ["emotet", "heodo"] and result["payloads"] == 1

    @pytest.mark.parametrize("kind,value", [("domain", "evil.example"), ("ip", "45.155.205.9")])
    @pytest.mark.asyncio
    async def test_a_host_is_never_more_than_suspicious(self, monkeypatch, kind, value):
        urls = [{"url_status": "online", "threat": "malware_download", "tags": ["elf"]}, {"url_status": "offline"}]
        body = {"query_status": "ok", "urlhaus_reference": "https://urlhaus.abuse.ch/host/x/", "urls": urls}
        result, recorder, _ = await _ask(monkeypatch, "urlhaus", (200, body), kind, value, UH_HOST)
        assert recorder.requests[0].url.path == "/v1/host/" and _form(recorder.requests[0]) == {"host": value}
        assert result["verdict"] == "suspicious" and result["urls"] == 2 and result["urls_online"] == 1

    @pytest.mark.asyncio
    async def test_a_host_with_nothing_online_gets_no_verdict(self, monkeypatch):
        body = {"query_status": "ok", "urls": [{"url_status": "offline"}]}
        result, _, data = await _ask(monkeypatch, "urlhaus", (200, body), "domain", "evil.example", UH_HOST)
        assert result["status"] == "found" and "verdict" not in result and data["verdict"] == "inconclusive"

    @pytest.mark.parametrize("value,field", [(SHA256, "sha256_hash"), (MD5, "md5_hash")])
    @pytest.mark.asyncio
    async def test_payload(self, monkeypatch, value, field):
        body = {
            "query_status": "ok",
            "file_type": "exe",
            "signature": "Heodo",
            "urls": [{}, {}],
            "firstseen": "2026-01-01",
        }
        result, recorder, _ = await _ask(monkeypatch, "urlhaus", (200, body), "hash", value, UH_HOST)
        assert recorder.requests[0].url.path == "/v1/payload/" and _form(recorder.requests[0]) == {field: value}
        assert result["verdict"] == "malicious" and result["signature"] == "Heodo" and result["urls"] == 2

    @pytest.mark.parametrize("kind,value", [("hash", SHA1), ("ip", "2001:4860:4860::8888")])
    @pytest.mark.asyncio
    async def test_not_supported(self, monkeypatch, kind, value):
        result, recorder, _ = await _ask(monkeypatch, "urlhaus", (200, {}), kind, value, UH_HOST)
        assert result["status"] == "not_supported" and recorder.requests == []

    @pytest.mark.parametrize(
        "answer,status",
        [((200, {"query_status": "no_results"}), "not_found"), ((200, {"query_status": "invalid_url"}), "error")]
        + [((403, {}), "error"), ((200, []), "error")],
    )
    @pytest.mark.asyncio
    async def test_other_answers(self, monkeypatch, answer, status):
        result, _, _ = await _ask(monkeypatch, "urlhaus", answer, "url", URL, UH_HOST)
        assert result["status"] == status and "verdict" not in result


# ---------------------------------------------------------------------- CrowdSec

CROWDSEC = {
    "ip": "45.155.205.9",
    "reputation": "malicious",
    "confidence": "high",
    "background_noise": "high",
    "as_name": "Example Hosting",
    "location": {"country": "FR"},
    "history": {"first_seen": "2026-10-01T00:00:00+00:00", "last_seen": "2026-12-27T00:00:00+00:00"},
    "behaviors": [{"name": "ssh:bruteforce", "label": "SSH Bruteforce", "description": "..."}],
    "classifications": {"false_positives": [], "classifications": [{"name": "proxy:tor", "label": "TOR exit node"}]},
}


class TestCrowdSec:
    @pytest.mark.parametrize(
        "reputation,verdict",
        [("malicious", "malicious"), ("suspicious", "suspicious"), ("safe", "no_detections")]
        + [("benign", "no_detections"), ("known", None), ("unknown", None), (None, None)],
    )
    @pytest.mark.asyncio
    async def test_reputation(self, monkeypatch, reputation, verdict):
        body = {**CROWDSEC, "reputation": reputation}
        result, recorder, _ = await _ask(monkeypatch, "crowdsec", (200, body), "ip", "45.155.205.9", CS_HOST)
        request = recorder.requests[0]
        assert request.method == "GET" and request.url.path == "/v2/smoke/45.155.205.9"
        assert request.headers["x-api-key"] == "crowdsec-key"
        assert result["status"] == "found" and result.get("verdict") == verdict
        assert result["behaviors"] == ["SSH Bruteforce"] and result["classifications"] == ["TOR exit node"]
        assert result["country"] == "FR" and result["last_seen"].startswith("2026-12-27")

    @pytest.mark.asyncio
    async def test_ipv6_is_asked_with_the_address_escaped(self, monkeypatch):
        result, recorder, _ = await _ask(
            monkeypatch, "crowdsec", (200, CROWDSEC), "ip", "2001:4860:4860::8888", CS_HOST
        )
        assert (
            recorder.requests[0].url.raw_path == b"/v2/smoke/2001%3A4860%3A4860%3A%3A8888"
            and result["status"] == "found"
        )

    @pytest.mark.parametrize(
        "answer,status", [((404, {}), "not_found"), ((403, {}), "error"), ((429, {}), "rate_limited")]
    )
    @pytest.mark.asyncio
    async def test_other_answers(self, monkeypatch, answer, status):
        result, _, _ = await _ask(monkeypatch, "crowdsec", answer, "ip", "45.155.205.9", CS_HOST)
        assert result["status"] == status

    @pytest.mark.asyncio
    async def test_addresses_only(self, monkeypatch):
        result, recorder, _ = await _ask(monkeypatch, "crowdsec", (200, CROWDSEC), "domain", "evil.example", CS_HOST)
        assert result["status"] == "not_supported" and recorder.requests == []

    @pytest.mark.asyncio
    async def test_malformed_sections_do_not_break_the_answer(self, monkeypatch):
        body = {"reputation": "malicious", "behaviors": "x", "classifications": [], "history": None, "location": "FR"}
        result, _, _ = await _ask(monkeypatch, "crowdsec", (200, body), "ip", "45.155.205.9", CS_HOST)
        assert result["verdict"] == "malicious" and result["behaviors"] == [] and result["country"] is None


# ---------------------------------------------------------------------- InternetData

INTERNETDATA = {  # without a key, or with a free one
    "ip": "198.51.100.20",
    "is_bogon": False,
    "is_tor": True,
    "is_relay": False,
    "is_anycast": False,
    "location": {"continent": "EU", "country": "DE", "country_name": "Germany", "timezone": "Europe/Berlin"},
    "tor": {"provider": "", "provider_name": "", "confidence": "high", "last_seen": "2026-12-29"},
    "relay": {},
    "asn": {"asn": 64500, "name": "Example Networks", "prefix": "198.51.100.0/24", "country": "DE"},
    "hostname": "exit.example.net",
}
INTERNETDATA_PAID = {
    **INTERNETDATA,
    "is_tor": False,
    "is_vpn": True,
    "is_hosting": True,
    "is_resproxy": False,
    "vpn": {"provider": "mullvad", "provider_name": "Mullvad", "confidence": "high", "last_seen": "2026-12-29"},
    "hosting": {"provider": "example", "provider_name": "Example Hosting", "confidence": "high"},
    "location": {"country": "DE", "region": "Berlin", "city": "Berlin"},
    "company": {"name": "Example GmbH"},
    "abuse": {"email": "abuse@example.net"},
}
INTERNETDATA_EMPTY = {
    "ip": "198.51.100.20",
    "is_tor": False,
    "is_relay": False,
    "is_anycast": False,
    "location": {"country": "", "country_name": ""},
    "tor": {},
    "asn": {"asn": 0, "name": "", "prefix": ""},
    "hostname": "",
}


class TestInternetData:
    @pytest.mark.asyncio
    async def test_context_without_a_verdict(self, monkeypatch):
        result, recorder, data = await _ask(
            monkeypatch, "internetdata", (200, INTERNETDATA), "ip", "45.155.205.9", ID_HOST
        )
        request = recorder.requests[0]
        assert request.method == "GET" and request.url.path == "/45.155.205.9" and request.url.scheme == "https"
        assert request.headers["x-api-key"] == "internetdata-key"
        assert result["status"] == "found" and "verdict" not in result and data["verdict"] == "inconclusive"
        assert result["detail"] == "Tor; context only, no verdict"
        assert (result["asn"], result["as_name"], result["country"]) == (64500, "Example Networks", "DE")
        assert result["hostname"] == "exit.example.net" and "city" not in result and result["services"] == {}

    @pytest.mark.asyncio
    async def test_a_flag_the_answer_leaves_out_is_not_reported_as_false(self, monkeypatch):
        result, _, _ = await _ask(monkeypatch, "internetdata", (200, INTERNETDATA), "ip", "45.155.205.9", ID_HOST)
        assert result["flags"] == {"tor": True, "relay": False, "anycast": False}

    @pytest.mark.asyncio
    async def test_a_paid_plans_answer(self, monkeypatch):
        result, _, _ = await _ask(monkeypatch, "internetdata", (200, INTERNETDATA_PAID), "ip", "45.155.205.9", ID_HOST)
        assert result["detail"] == "VPN, hosting; context only, no verdict"
        assert result["flags"]["vpn"] is True and result["flags"]["resproxy"] is False
        assert result["services"] == {"vpn": "Mullvad", "hosting": "Example Hosting"}
        assert (result["city"], result["company"], result["abuse_contact"]) == (
            "Berlin",
            "Example GmbH",
            "abuse@example.net",
        )

    @pytest.mark.asyncio
    async def test_the_key_is_optional(self, monkeypatch):
        recorder = Recorder({ID_HOST: (200, INTERNETDATA)}).install(monkeypatch)
        env = {"WAZUH_THREAT_INTEL": "true", "WAZUH_THREAT_INTEL_PROVIDERS": "internetdata"}
        data = (await ti.ThreatIntel.from_env(env).lookup("ip", "2001:4860:4860::8888"))["data"]
        assert data["providers"]["internetdata"]["status"] == "found"
        assert "x-api-key" not in recorder.requests[0].headers
        assert recorder.requests[0].url.raw_path == b"/2001%3A4860%3A4860%3A%3A8888"

    @pytest.mark.parametrize(
        "answer,status",
        [
            ((200, INTERNETDATA_EMPTY), "not_found"),
            ((401, {}), "error"),
            ((429, {}), "rate_limited"),
            ((500, {}), "error"),
        ]
        + [((200, {"asn": "x", "location": [], "is_tor": "yes", "hostname": 5}), "not_found"), ((200, []), "error")],
    )
    @pytest.mark.asyncio
    async def test_other_answers(self, monkeypatch, answer, status):
        result, _, _ = await _ask(monkeypatch, "internetdata", answer, "ip", "45.155.205.9", ID_HOST)
        assert result["status"] == status and "verdict" not in result

    @pytest.mark.asyncio
    async def test_addresses_only(self, monkeypatch):
        result, recorder, _ = await _ask(
            monkeypatch, "internetdata", (200, INTERNETDATA), "domain", "evil.example", ID_HOST
        )
        assert result["status"] == "not_supported" and recorder.requests == []


# ---------------------------------------------------------------------- IP2Location.io

IPL_HOST = "api.ip2location.io"

IP2LOCATIONIO = {  # keyless, or a free key
    "ip": "8.8.8.8",
    "country_code": "US",
    "country_name": "United States of America",
    "region_name": "California",
    "city_name": "Mountain View",
    "latitude": 37.38605,
    "longitude": -122.08385,
    "zip_code": "94043",
    "time_zone": "-08:00",
    "asn": "15169",
    "as": "Google LLC",
    "is_proxy": False,
}
IP2LOCATIONIO_SECURITY = {
    **IP2LOCATIONIO,
    "ip": "45.155.205.9",
    "is_proxy": True,
    "usage_type": "DCH",
    "fraud_score": 42,
    "proxy": {
        "last_seen": 3,
        "proxy_type": "VPN",
        "threat": "-",
        "provider": "Example VPN",
        "is_vpn": True,
        "is_tor": False,
        "is_data_center": True,
        "is_public_proxy": False,
        "is_web_proxy": False,
        "is_residential_proxy": False,
    },
}
# The real keyless answer for 4000::1, captured on 31 December 2026
IP2LOCATIONIO_EMPTY = {
    "ip": "4000::1",
    "country_code": None,
    "country_name": None,
    "region_name": None,
    "city_name": None,
    "latitude": None,
    "longitude": None,
    "zip_code": None,
    "time_zone": None,
    "asn": None,
    "as": None,
    "is_proxy": False,
    "message": (
        "Limit to 1,000 queries per day. "
        "Sign up for a Free plan at https://www.ip2location.io to get 50K queries per month."
    ),
}


class TestIP2LocationIO:
    @pytest.mark.asyncio
    async def test_context_without_a_verdict(self, monkeypatch):
        result, recorder, data = await _ask(
            monkeypatch, "ip2locationio", (200, IP2LOCATIONIO), "ip", "8.8.8.8", IPL_HOST
        )
        request = recorder.requests[0]
        assert request.method == "GET" and request.url.path == "/" and request.url.scheme == "https"
        assert dict(request.url.params) == {"ip": "8.8.8.8", "format": "json"}
        assert "authorization" not in request.headers  # no key configured
        assert result["status"] == "found" and "verdict" not in result and data["verdict"] == "inconclusive"
        assert result["detail"] == "context only, no verdict"
        assert (result["country_code"], result["city_name"], result["asn"], result["as_name"]) == (
            "US",
            "Mountain View",
            15169,
            "Google LLC",
        )
        assert (result["latitude"], result["longitude"]) == (37.38605, -122.08385)
        assert result["is_proxy"] is False and "flags" not in result and "proxy_type" not in result

    @pytest.mark.asyncio
    async def test_the_key_goes_in_a_header_not_the_url(self, monkeypatch):
        result, recorder, _ = await _ask(
            monkeypatch,
            "ip2locationio",
            (200, IP2LOCATIONIO),
            "ip",
            "8.8.8.8",
            IPL_HOST,
            IP2LOCATION_IO_API_KEY="ip2locationio-key",
        )
        request = recorder.requests[0]
        assert request.headers["Authorization"] == "Bearer ip2locationio-key"
        assert "key" not in request.url.params and "ip2locationio-key" not in str(request.url)
        assert result["status"] == "found"

    @pytest.mark.asyncio
    async def test_ipv6_is_sent_encoded(self, monkeypatch):
        recorder = Recorder({IPL_HOST: (200, {**IP2LOCATIONIO, "ip": "2001:4860:4860::8888"})}).install(monkeypatch)
        env = {"WAZUH_THREAT_INTEL": "true", "WAZUH_THREAT_INTEL_PROVIDERS": "ip2locationio"}
        data = (await ti.ThreatIntel.from_env(env).lookup("ip", "2001:4860:4860::8888"))["data"]
        assert data["providers"]["ip2locationio"]["status"] == "found"
        assert recorder.requests[0].url.params["ip"] == "2001:4860:4860::8888"
        assert b"2001%3A4860%3A4860%3A%3A8888" in recorder.requests[0].url.query

    @pytest.mark.asyncio
    async def test_the_detailed_proxy_fields_when_the_plan_returns_them(self, monkeypatch):
        result, _, _ = await _ask(
            monkeypatch, "ip2locationio", (200, IP2LOCATIONIO_SECURITY), "ip", "45.155.205.9", IPL_HOST
        )
        assert result["detail"] == "VPN, data center; context only, no verdict"
        assert result["flags"] == {
            "vpn": True,
            "tor": False,
            "data_center": True,
            "public_proxy": False,
            "web_proxy": False,
            "residential_proxy": False,
        }
        assert "scanner" not in result["flags"]  # not in the answer, so not reported as false
        assert (result["proxy_type"], result["proxy_provider"], result["fraud_score"]) == ("VPN", "Example VPN", 42)
        assert result["proxy_last_seen_days"] == 3 and result["usage_type"] == "DCH"
        assert "threat" not in result  # "-" means not available
        assert "verdict" not in result

    @pytest.mark.asyncio
    async def test_a_proxy_without_the_detailed_fields(self, monkeypatch):
        result, _, _ = await _ask(
            monkeypatch, "ip2locationio", (200, {**IP2LOCATIONIO, "is_proxy": True}), "ip", "8.8.8.8", IPL_HOST
        )
        assert result["detail"] == "proxy; context only, no verdict" and "flags" not in result

    @pytest.mark.parametrize(
        "answer,status",
        [
            ((200, IP2LOCATIONIO_EMPTY), "not_found"),
            ((200, {}), "not_found"),
            ((200, {"error": {"error_code": 10001, "error_message": "Invalid IP address."}}), "error"),
            ((200, {"error": {"error_code": 10007, "error_message": "Daily quota exceeded"}}), "rate_limited"),
            ((400, {"error": {"error_code": 10001, "error_message": "Invalid IP address."}}), "error"),
            ((401, {"error": {"error_code": 10000, "error_message": "Invalid API key."}}), "error"),
            ((402, {"error": {"error_code": 10006, "error_message": "Insufficient credits."}}), "error"),
            ((429, {"error": {"error_code": 10007}}), "rate_limited"),
            ((500, {"error": {"error_code": 10002}}), "error"),
            ((200, {"country_code": 5, "latitude": "x", "asn": [], "is_proxy": "no", "proxy": []}), "not_found"),
            ((200, []), "error"),
        ],
    )
    @pytest.mark.asyncio
    async def test_other_answers(self, monkeypatch, answer, status):
        result, _, _ = await _ask(monkeypatch, "ip2locationio", answer, "ip", "8.8.8.8", IPL_HOST)
        assert result["status"] == status and "verdict" not in result

    @pytest.mark.parametrize(
        "extra",
        [
            {},
            {"is_proxy": True},
            {"proxy": {"proxy_type": "VPN", "is_vpn": True}, "fraud_score": 0},
            {"country_code": "-", "country_name": "", "region_name": "-", "city_name": "", "asn": "-", "as": "-"},
        ],
    )
    @pytest.mark.asyncio
    async def test_no_location_and_no_network_is_not_found(self, monkeypatch, extra):
        result, recorder, data = await _ask(
            monkeypatch, "ip2locationio", (200, {**IP2LOCATIONIO_EMPTY, **extra}), "ip", "4000::1", IPL_HOST
        )
        assert recorder.requests[0].url.params["ip"] == "4000::1"
        assert result["status"] == "not_found" and result["detail"] == "ip2locationio has no data on this address"
        assert "is_proxy" not in result and "verdict" not in result and data["verdict"] == "inconclusive"

    @pytest.mark.parametrize(
        "partial,expected",
        [
            ({"country_code": "US"}, {"country_code": "US"}),
            ({"asn": "15169"}, {"asn": 15169}),
            ({"latitude": 0, "longitude": 0}, {"latitude": 0, "longitude": 0}),
        ],
    )
    @pytest.mark.asyncio
    async def test_location_or_network_alone_is_found(self, monkeypatch, partial, expected):
        result, _, _ = await _ask(
            monkeypatch, "ip2locationio", (200, {**IP2LOCATIONIO_EMPTY, **partial}), "ip", "4000::1", IPL_HOST
        )
        assert result["status"] == "found"
        assert {name: result[name] for name in expected} == expected

    @pytest.mark.asyncio
    async def test_crawler_labels_are_distinct(self, monkeypatch):
        body = {**IP2LOCATIONIO, "proxy": {"is_web_crawler": True, "is_ai_crawler": True}}
        result, _, _ = await _ask(monkeypatch, "ip2locationio", (200, body), "ip", "8.8.8.8", IPL_HOST)
        assert result["detail"] == "web crawler, AI crawler; context only, no verdict"

    @pytest.mark.asyncio
    async def test_403_from_another_provider_is_still_a_rejected_key(self, monkeypatch):
        result, _, _ = await _ask(monkeypatch, "internetdata", (403, {}), "ip", "8.8.8.8", ID_HOST)
        assert result["status"] == "error" and result["detail"] == "internetdata rejected the API key (HTTP 403)"

    @pytest.mark.asyncio
    async def test_a_blocked_caller_is_not_reported_as_a_rejected_key(self, monkeypatch):
        result, _, _ = await _ask(
            monkeypatch, "ip2locationio", (403, {"error": {"error_code": 10005}}), "ip", "8.8.8.8", IPL_HOST
        )
        assert result["status"] == "error" and "API key" not in result["detail"] and "403" in result["detail"]

    @pytest.mark.asyncio
    async def test_a_timeout_is_an_error_and_not_cached(self, monkeypatch):
        def timeout(request):
            raise httpx.ReadTimeout("timed out", request=request)

        recorder = Recorder({IPL_HOST: timeout}).install(monkeypatch)
        intel = _intel("ip2locationio")
        first = (await intel.lookup("ip", "8.8.8.8"))["data"]["providers"]["ip2locationio"]
        second = (await intel.lookup("ip", "8.8.8.8"))["data"]["providers"]["ip2locationio"]
        assert first["status"] == "error" and first["detail"] == "request failed: ReadTimeout"
        assert "cached" not in second and len(recorder.requests) == 2

    @pytest.mark.parametrize(
        "kind,value", [("domain", "evil.example"), ("hash", SHA256), ("url", "https://evil.example/x")]
    )
    @pytest.mark.asyncio
    async def test_addresses_only(self, monkeypatch, kind, value):
        result, recorder, _ = await _ask(monkeypatch, "ip2locationio", (200, IP2LOCATIONIO), kind, value, IPL_HOST)
        assert result["status"] == "not_supported" and recorder.requests == []

    @pytest.mark.parametrize("value", ["10.1.2.3", "127.0.0.1", "192.168.1.1", "::1", "fd00::1"])
    @pytest.mark.asyncio
    async def test_private_addresses_are_never_sent(self, monkeypatch, value):
        recorder = Recorder({IPL_HOST: (200, IP2LOCATIONIO)}).install(monkeypatch)
        data = (await _intel("ip2locationio").lookup("ip", value))["data"]
        assert data["sent_to"] == [] and "not_sent" in data and recorder.requests == []

    def test_listing_it_needs_no_key_and_nothing_changes_by_default(self):
        env = {"WAZUH_THREAT_INTEL": "true", "WAZUH_THREAT_INTEL_PROVIDERS": "ip2locationio"}
        intel = ti.ThreatIntel.from_env(env)
        assert intel.providers == ["ip2locationio"] and "ip2locationio" not in intel.keys
        assert ti.ThreatIntel.from_env({}).providers == ["virustotal"]
        assert ti.ThreatIntel.from_env({}).enabled is False

    @pytest.mark.asyncio
    async def test_the_key_is_not_logged(self, monkeypatch, caplog):
        caplog.set_level(logging.DEBUG)
        await _ask(
            monkeypatch,
            "ip2locationio",
            (401, {"error": {"error_code": 10000}}),
            "ip",
            "8.8.8.8",
            IPL_HOST,
            IP2LOCATION_IO_API_KEY="ip2locationio-secret-key",
        )
        assert "ip2locationio-secret-key" not in caplog.text


# ---------------------------------------------------------------------- MISP


def _attribute(to_ids=True, **extra):
    return {
        "id": "7",
        "event_id": "12",
        "type": "ip-dst",
        "category": "Network activity",
        "to_ids": to_ids,
        "timestamp": "1798400000",
        "comment": "C2 from incident 2026-114",
        "value": "45.155.205.9",
        "Event": {"id": "12", "info": "Cobalt Strike campaign", "org_id": "1"},
        **extra,
    }


def _misp_body(*attributes):
    return {"response": {"Attribute": list(attributes)}}


class TestMISP:
    @pytest.mark.asyncio
    async def test_a_detection_attribute_is_malicious(self, monkeypatch):
        body = _misp_body(_attribute(), _attribute(False, event_id="15", Event={"id": "15", "info": "OSINT feed"}))
        result, recorder, _ = await _ask(monkeypatch, "misp", (200, body), "ip", "45.155.205.9", MISP_HOST)
        request = recorder.requests[0]
        assert request.method == "POST" and str(request.url) == f"https://{MISP_HOST}/attributes/restSearch"
        assert json.loads(request.content) == {"returnFormat": "json", "value": "45.155.205.9", "limit": 50, "page": 1}
        assert request.headers["Authorization"] == "misp-key" and request.headers["Accept"] == "application/json"
        assert result["verdict"] == "malicious" and result["attributes"] == 2 and result["to_ids"] == 1
        assert result["events"] == [
            {"id": "12", "info": "Cobalt Strike campaign", "link": f"https://{MISP_HOST}/events/view/12"},
            {"id": "15", "info": "OSINT feed", "link": f"https://{MISP_HOST}/events/view/15"},
        ]
        assert result["types"] == ["ip-dst"] and result["last_updated"].startswith("20")

    @pytest.mark.asyncio
    async def test_context_only_gets_no_verdict(self, monkeypatch):
        body = _misp_body(_attribute(False), _attribute("0"))
        result, _, data = await _ask(monkeypatch, "misp", (200, body), "domain", "evil.example", MISP_HOST)
        assert result["status"] == "found" and "verdict" not in result and data["verdict"] == "inconclusive"

    @pytest.mark.parametrize("body", [_misp_body(), _misp_body(_attribute(deleted=True))])
    @pytest.mark.asyncio
    async def test_nothing_or_only_deleted(self, monkeypatch, body):
        result, _, _ = await _ask(monkeypatch, "misp", (200, body), "hash", SHA256, MISP_HOST)
        assert result["status"] == "not_found"

    @pytest.mark.parametrize(
        "answer", [(403, {"message": "Authentication failed"}), (200, {"response": []}), (500, {})]
    )
    @pytest.mark.asyncio
    async def test_errors(self, monkeypatch, answer):
        result, _, _ = await _ask(monkeypatch, "misp", answer, "ip", "45.155.205.9", MISP_HOST)
        assert result["status"] == "error" and "misp-key" not in json.dumps(result)

    @pytest.mark.asyncio
    async def test_a_base_path_is_kept(self, monkeypatch):
        _, recorder, _ = await _ask(
            monkeypatch,
            "misp",
            (200, _misp_body()),
            "ip",
            "45.155.205.9",
            MISP_HOST,
            MISP_URL=f"https://{MISP_HOST}/misp/",
        )
        assert recorder.requests[0].url.path == "/misp/attributes/restSearch"

    @pytest.mark.parametrize("setting,expected", [(None, None), ("true", None), ("false", False)])
    @pytest.mark.asyncio
    async def test_certificate_checks_are_on_unless_turned_off(self, monkeypatch, setting, expected):
        env = {} if setting is None else {"MISP_VERIFY_SSL": setting}
        _, recorder, _ = await _ask(monkeypatch, "misp", (200, _misp_body()), "ip", "45.155.205.9", MISP_HOST, **env)
        assert recorder.client_options[0].get("verify") is expected

    @pytest.mark.parametrize("kind,value", [("ip", "10.1.2.3"), ("domain", "dc01.corp"), ("url", "https://intranet/x")])
    @pytest.mark.asyncio
    async def test_internal_indicators_are_not_sent_to_misp_either(self, monkeypatch, kind, value):
        recorder = Recorder({MISP_HOST: (200, _misp_body())}).install(monkeypatch)
        data = (await _intel("misp").lookup(kind, value))["data"]
        assert data["sent_to"] == [] and "not_sent" in data and recorder.requests == []


# ---------------------------------------------------------------------- configuration


class TestConfiguration:
    @pytest.mark.parametrize(
        "providers,missing",
        [("threatfox,urlhaus", "ABUSECH_AUTH_KEY"), ("crowdsec", "CROWDSEC_CTI_API_KEY"), ("misp", "MISP_API_KEY")],
    )
    def test_a_listed_provider_needs_its_key(self, providers, missing):
        env = {k: v for k, v in KEYS.items() if k != missing}
        with pytest.raises(ConfigurationError) as error:
            ti.ThreatIntel.from_env({"WAZUH_THREAT_INTEL": "true", "WAZUH_THREAT_INTEL_PROVIDERS": providers, **env})
        assert str(error.value).count(missing) == 1

    def test_misp_needs_its_url(self):
        env = {k: v for k, v in KEYS.items() if k != "MISP_URL"}
        with pytest.raises(ConfigurationError, match="MISP_URL"):
            ti.ThreatIntel.from_env({"WAZUH_THREAT_INTEL": "true", "WAZUH_THREAT_INTEL_PROVIDERS": "misp", **env})

    @pytest.mark.parametrize(
        "url",
        [
            "http://misp.corp.example",
            "misp.corp.example",
            "https://user:pw@misp.corp.example",
            "https://m.example/?a=1",
        ],
    )
    def test_misp_url_must_be_plain_https(self, url):
        with pytest.raises(ConfigurationError, match="MISP_URL"):
            _intel("misp", MISP_URL=url)

    def test_misp_verify_ssl_is_a_strict_boolean(self):
        with pytest.raises(ConfigurationError, match="MISP_VERIFY_SSL"):
            _intel("misp", MISP_VERIFY_SSL="maybe")

    def test_nothing_new_is_needed_when_the_providers_are_not_listed(self):
        intel = ti.ThreatIntel.from_env({"WAZUH_THREAT_INTEL": "true", "VIRUSTOTAL_API_KEY": "k"})
        assert intel.providers == ["virustotal"] and intel.misp_url == ""

    @pytest.mark.asyncio
    async def test_the_tool_schema_lists_every_provider(self, monkeypatch):
        import dataclasses

        from wazuh_mcp_server import server as mcp_server

        tools = set(mcp_server.config.ENABLED_TOOLS) | {"lookup_threat_intel"}
        monkeypatch.setattr(mcp_server, "config", dataclasses.replace(mcp_server.config, ENABLED_TOOLS=tools))
        listed = (await mcp_server.handle_tools_list({}, mcp_server.MCPSession("t", None)))["tools"]
        tool = next(t for t in listed if t["name"] == "lookup_threat_intel")
        assert tuple(tool["inputSchema"]["properties"]["providers"]["items"]["enum"]) == ti.PROVIDERS


class TestCombined:
    @pytest.mark.asyncio
    async def test_all_four_together(self, monkeypatch):
        answers = {
            TF_HOST: (200, {"query_status": "no_result"}),
            UH_HOST: (200, {"query_status": "no_results"}),
            CS_HOST: (200, {**CROWDSEC, "reputation": "suspicious"}),
            MISP_HOST: (200, _misp_body(_attribute())),
        }
        recorder = Recorder(answers).install(monkeypatch)
        intel = _intel("threatfox,urlhaus,crowdsec,misp")
        data = (await intel.lookup("ip", "45.155.205.9"))["data"]
        assert data["verdict"] == "malicious" and data["sent_to"] == ["threatfox", "urlhaus", "crowdsec", "misp"]
        assert {r.url.host for r in recorder.requests} == set(answers)
        for request in recorder.requests:  # each key goes to its own service only
            sent = {k for k in ("Auth-Key", "x-api-key", "Authorization") if k in request.headers}
            assert sent == {{CS_HOST: "x-api-key", MISP_HOST: "Authorization"}.get(request.url.host, "Auth-Key")}
        again = (await intel.lookup("ip", "45.155.205.9"))["data"]
        assert len(recorder.requests) == 4 and all(r.get("cached") for r in again["providers"].values())
