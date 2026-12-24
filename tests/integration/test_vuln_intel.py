"""
Vulnerability intelligence: CISA KEV and FIRST EPSS from their bulk feeds, priority bands, the
fleet-wide priorities tool, and enrichment of the existing vulnerability tools.

The feed samples below use the published formats (EPSS daily CSV with its '#model_version'
line, KEV catalog JSON).
"""

import gzip
import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path

os.environ.setdefault("AUTH_MODE", "none")

import httpx  # noqa: E402
import pytest  # noqa: E402

from wazuh_mcp_server import completeness  # noqa: E402
from wazuh_mcp_server import server as mcp_server  # noqa: E402
from wazuh_mcp_server import vuln_intel as vi  # noqa: E402
from wazuh_mcp_server.api.wazuh_indexer import WazuhIndexerClient  # noqa: E402
from wazuh_mcp_server.auth import AuthToken  # noqa: E402
from wazuh_mcp_server.clusters import ClusterRegistry  # noqa: E402
from wazuh_mcp_server.config import ConfigurationError  # noqa: E402

EPSS_CSV = (
    "#model_version:v2026.06.15,score_date:2026-12-19T12:00:20Z\n"
    "cve,epss,percentile\n"
    "CVE-1999-0001,0.04753,0.92311\n"
    "CVE-2021-1000,0.20000,0.95000\n"
    "CVE-2021-44228,0.99999,1.00000\n"
    "CVE-2021-9999,0.01000,0.50000\n"  # string order, not numeric: must still be found
    "CVE-2026-152070,0.00801,0.58433\n"  # six-digit sequence number
    "not-a-cve,0.5,0.5\n"
    "CVE-2022-0001,abc,0.1\n"
)

KEV_JSON = {
    "title": "CISA Catalog of Known Exploited Vulnerabilities",
    "catalogVersion": "2026.12.18",
    "dateReleased": "2026-12-18T19:46:51.5617Z",
    "count": 2,
    "vulnerabilities": [
        {
            "cveID": "CVE-2021-44228",
            "vendorProject": "Apache",
            "product": "Log4j2",
            "vulnerabilityName": "Apache Log4j2 Remote Code Execution Vulnerability",
            "dateAdded": "2021-12-10",
            "dueDate": "2021-12-24",
            "knownRansomwareCampaignUse": "Known",
            "requiredAction": "Apply updates per vendor instructions.",
        },
        {
            "cveID": "CVE-2026-152070",
            "vulnerabilityName": "Acronis Backup Improper Authorization Vulnerability",
            "dateAdded": "2026-12-18",
            "dueDate": "2027-01-01",
            "knownRansomwareCampaignUse": "Unknown",
        },
    ],
}


def _write_feeds(tmp_path, gz=True):
    epss = tmp_path / ("epss.csv.gz" if gz else "epss.csv")
    epss.write_bytes(gzip.compress(EPSS_CSV.encode()) if gz else EPSS_CSV.encode())
    kev = tmp_path / "kev.json"
    kev.write_text(json.dumps(KEV_JSON))
    return str(kev), str(epss)


def _intel(tmp_path, **kw):
    kev, epss = _write_feeds(tmp_path)
    return vi.VulnIntel(enabled=True, kev_url=kw.pop("kev_url", kev), epss_url=kw.pop("epss_url", epss), **kw)


class TestParsers:
    @pytest.mark.parametrize("gz", [True, False])
    def test_epss_parse_and_lookup(self, gz):
        raw = gzip.compress(EPSS_CSV.encode()) if gz else EPSS_CSV.encode()
        table = vi.parse_epss(raw)
        assert len(table) == 5  # the two malformed rows are skipped
        assert table.model_version == "v2026.06.15" and table.score_date == "2026-12-19T12:00:20Z"
        assert table.get("CVE-2021-44228") == (0.99999, 1.0)
        assert table.get("cve-2021-9999") == (0.01, 0.5)
        assert table.get("CVE-2026-152070") == (0.00801, 0.58433)
        assert table.get("CVE-2099-0001") is None and table.get("junk") is None

    @pytest.mark.parametrize(
        "raw,match",
        [
            (b"cve,score\nCVE-2021-1,0.1\n", "unexpected header"),
            (b"#model_version:x\ncve,epss,percentile\n", "no scores"),
            (b"\x1f\x8bnot gzip", "could not be read"),
        ],
    )
    def test_epss_rejects_bad_files(self, raw, match):
        with pytest.raises(vi.FeedError, match=match):
            vi.parse_epss(raw)

    def test_kev_parse(self):
        kev = vi.parse_kev(json.dumps(KEV_JSON).encode())
        assert len(kev) == 2 and kev.catalog_version == "2026.12.18"
        entry = kev.get("cve-2021-44228")
        assert entry["due_date"] == "2021-12-24" and entry["known_ransomware_campaign_use"] == "Known"

    @pytest.mark.parametrize("raw", [b"{}", b"not json", json.dumps({"vulnerabilities": [{"cveID": "x"}]}).encode()])
    def test_kev_rejects_bad_files(self, raw):
        with pytest.raises(vi.FeedError):
            vi.parse_kev(raw)


class TestLocalFeeds:
    @pytest.mark.asyncio
    @pytest.mark.parametrize("as_url", [str, lambda p: Path(p).as_uri()], ids=["absolute-path", "file-uri"])
    async def test_native_absolute_path_and_file_uri(self, tmp_path, as_url):
        folder = tmp_path / "vuln feeds"  # as_uri() writes the space as %20
        folder.mkdir()
        kev, epss = _write_feeds(folder)
        intel = vi.VulnIntel(enabled=True, kev_url=as_url(kev), epss_url=as_url(epss))
        r = await intel.assess_many(["CVE-2021-44228"])
        assert r["CVE-2021-44228"]["priority"] == "act" and r["CVE-2021-44228"]["epss"]


class TestPriority:
    @pytest.mark.asyncio
    async def test_bands(self, tmp_path):
        intel = _intel(tmp_path)
        r = await intel.assess_many(["CVE-2021-44228", "CVE-2021-1000", "CVE-1999-0001", "CVE-2099-0001", "RHSA-1"])
        assert r["CVE-2021-44228"]["priority"] == "act"
        assert r["CVE-2021-44228"]["kev"]["due_date"] == "2021-12-24"
        assert r["CVE-2021-1000"]["priority"] == "attend" and r["CVE-2021-1000"]["kev"] is False
        assert r["CVE-1999-0001"]["priority"] == "track"
        assert r["CVE-2099-0001"]["priority"] == "unknown" and r["CVE-2099-0001"]["epss"] is None
        assert r["RHSA-1"]["priority"] == "unknown"

    @pytest.mark.asyncio
    async def test_kev_in_kev_beats_low_epss(self, tmp_path):
        r = await _intel(tmp_path).assess_many(["CVE-2026-152070"])
        assert r["CVE-2026-152070"]["priority"] == "act"

    @pytest.mark.asyncio
    async def test_missing_kev_never_lowers_a_band(self, tmp_path):
        intel = _intel(tmp_path, kev_url=str(tmp_path / "missing.json"))
        token = completeness.begin()
        try:
            r = await intel.assess_many(["CVE-1999-0001", "CVE-2021-1000", "CVE-2021-44228"])
            issues = completeness.issues()
        finally:
            completeness.end(token)
        assert r["CVE-1999-0001"]["priority"] == "unknown"  # not "track": it might be in KEV
        assert r["CVE-1999-0001"]["kev"] is None
        assert r["CVE-2021-1000"]["priority"] == "attend"  # EPSS alone is enough for attend
        assert r["CVE-2021-44228"]["priority"] == "attend"  # cannot be "act" without the catalog
        assert issues[0]["source"] == "vulnerability intelligence (KEV)" and "unavailable" in issues[0]["reason"]

    @pytest.mark.asyncio
    async def test_missing_epss_leaves_non_kev_unknown(self, tmp_path):
        intel = _intel(tmp_path, epss_url=str(tmp_path / "missing.csv.gz"))
        r = await intel.assess_many(["CVE-2021-44228", "CVE-1999-0001"])
        assert r["CVE-2021-44228"]["priority"] == "act"
        assert r["CVE-1999-0001"]["priority"] == "unknown"

    @pytest.mark.asyncio
    async def test_threshold_is_configurable(self, tmp_path):
        r = await _intel(tmp_path, epss_threshold=0.04).assess_many(["CVE-1999-0001"])
        assert r["CVE-1999-0001"]["priority"] == "attend"


class TestRefresh:
    @pytest.mark.asyncio
    async def test_failed_refresh_keeps_last_data_and_says_how_old(self, tmp_path):
        intel = _intel(tmp_path)
        await intel.ensure_loaded()
        intel._epss.loaded_at = time.time() - 30 * 3600  # past the 24h refresh interval
        intel._epss.url = str(tmp_path / "gone.csv.gz")
        token = completeness.begin()
        try:
            r = await intel.assess_many(["CVE-2021-1000"])
            issues = completeness.issues()
        finally:
            completeness.end(token)
        assert r["CVE-2021-1000"]["priority"] == "attend"  # old data still used
        assert any("downloaded 30 hours ago" in i["reason"] for i in issues)
        assert intel.status()["epss"]["stale"] is True

    @pytest.mark.asyncio
    async def test_failure_is_not_retried_on_every_call(self, tmp_path, monkeypatch):
        intel = _intel(tmp_path, kev_url=str(tmp_path / "missing.json"))
        attempts = []
        real = intel._download

        async def counting(url):
            attempts.append(url)
            return await real(url)

        monkeypatch.setattr(intel, "_download", counting)
        for _ in range(3):
            await intel.ensure_loaded()
        assert attempts.count(str(tmp_path / "missing.json")) == 1

    @pytest.mark.asyncio
    async def test_http_download_follows_redirects_and_caps_size(self, monkeypatch):
        def handler(request):
            if request.url.path == "/feed":
                return httpx.Response(302, headers={"Location": "https://mirror.test/real"})
            return httpx.Response(200, content=gzip.compress(EPSS_CSV.encode()))

        real_client = httpx.AsyncClient

        def client_factory(**kwargs):
            kwargs["transport"] = httpx.MockTransport(handler)
            return real_client(**kwargs)

        monkeypatch.setattr(vi.httpx, "AsyncClient", client_factory)
        intel = vi.VulnIntel(enabled=True, epss_url="https://feeds.test/feed", kev_url="https://feeds.test/kev")
        raw = await intel._download("https://feeds.test/feed")
        assert vi.parse_epss(raw).get("CVE-2021-44228")

        monkeypatch.setattr(vi, "MAX_DOWNLOAD_BYTES", 10)
        with pytest.raises(vi.FeedError, match="larger than"):
            await intel._download("https://feeds.test/real")

    @pytest.mark.asyncio
    async def test_unsupported_scheme_is_refused(self):
        with pytest.raises(vi.FeedError, match="unsupported feed URL"):
            await vi.VulnIntel(enabled=True)._download("ftp://example.test/x")


class TestConfig:
    def test_defaults_off(self, monkeypatch):
        for name in ("WAZUH_VULN_INTEL", "WAZUH_VULN_EPSS_THRESHOLD", "WAZUH_VULN_INTEL_REFRESH_HOURS"):
            monkeypatch.delenv(name, raising=False)
        intel = vi.VulnIntel.from_env()
        assert intel.enabled is False and intel.epss_threshold == 0.1
        assert intel._kev.url == vi.DEFAULT_KEV_URL and intel._epss.url == vi.DEFAULT_EPSS_URL

    @pytest.mark.parametrize(
        "name,value",
        [
            ("WAZUH_VULN_EPSS_THRESHOLD", "0"),
            ("WAZUH_VULN_EPSS_THRESHOLD", "abc"),
            ("WAZUH_VULN_INTEL_REFRESH_HOURS", "0"),
            ("WAZUH_VULN_INTEL", "maybe"),
        ],
    )
    def test_bad_values_fail_loudly(self, monkeypatch, name, value):
        monkeypatch.setenv(name, value)
        with pytest.raises(ConfigurationError):
            vi.VulnIntel.from_env()


# ---------------------------------------------------------------- Indexer: every distinct CVE


def _bucket(cve, agents, score, names=("web-01",)):
    return {
        "key": {"cve": cve},
        "doc_count": agents,
        "agents": {"value": agents},
        "agent_names": {"buckets": [{"key": n} for n in names]},
        "packages": {"buckets": [{"key": "openssl"}]},
        "severity": {"buckets": [{"key": "High"}]},
        "max_score": {"value": score},
    }


def _paged_indexer(pages):
    """Indexer answering composite pages in order and recording each request body."""
    bodies = []

    def handler(request):
        body = json.loads(request.content)
        bodies.append(body)
        page = pages[len(bodies) - 1]
        agg = {"buckets": page}
        if page:
            agg["after_key"] = page[-1]["key"]
        return httpx.Response(200, json={"hits": {"total": {"value": 42}}, "aggregations": {"cves": agg}})

    indexer = WazuhIndexerClient(host="indexer.test", use_ssl=False)
    indexer.client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    indexer._initialized = True
    indexer.api_major_version = 4
    return indexer, bodies


class TestCveGroups:
    @pytest.mark.asyncio
    async def test_pages_until_a_short_page(self):
        page1 = [_bucket(f"CVE-2024-{i:04d}", 1, 5.0) for i in range(2)]
        page2 = [_bucket("CVE-2021-44228", 3, 10.0)]
        indexer, bodies = _paged_indexer([page1, page2])
        result = await indexer.vulnerability_cve_groups(page_size=2)
        assert [g["cve"] for g in result["groups"]] == ["CVE-2024-0000", "CVE-2024-0001", "CVE-2021-44228"]
        assert result["total_findings"] == 42 and result["truncated"] is False
        assert "after" not in bodies[0]["aggs"]["cves"]["composite"]
        assert bodies[1]["aggs"]["cves"]["composite"]["after"] == {"cve": "CVE-2024-0001"}
        assert result["groups"][2]["max_score"] == 10.0 and result["groups"][2]["affected_agents"] == 3

    @pytest.mark.asyncio
    async def test_cap_is_reported(self):
        pages = [[_bucket(f"CVE-2024-{p}{i}", 1, 5.0) for i in range(2)] for p in range(5)]
        indexer, bodies = _paged_indexer(pages)
        token = completeness.begin()
        try:
            result = await indexer.vulnerability_cve_groups(page_size=2, max_groups=4)
            issues = completeness.issues()
        finally:
            completeness.end(token)
        assert result["truncated"] is True and len(result["groups"]) == 4 and len(bodies) == 2
        assert "stopped after 4 distinct CVEs" in issues[0]["reason"]

    @pytest.mark.asyncio
    async def test_agent_filter_uses_the_version_field(self):
        indexer, bodies = _paged_indexer([[]])
        indexer.api_major_version = 5
        await indexer.vulnerability_cve_groups(agent_id="001")
        assert {"term": {"wazuh.agent.id": "001"}} in bodies[0]["query"]["bool"]["must"]


# ---------------------------------------------------------------- tools


def _session():
    s = mcp_server.MCPSession("t", None)
    s._auth_token = AuthToken(
        token="t", api_key_id="tester", created_at=datetime.now(timezone.utc), scopes=["wazuh:read"]
    )
    return s


class _Client:
    def __init__(self, groups=None, vulns=None):
        self.groups = groups or []
        self.vulns = vulns or []

    async def get_vulnerability_cve_groups(self, agent_id=None):
        return {"total_findings": sum(g["findings"] for g in self.groups), "groups": self.groups, "truncated": False}

    async def get_vulnerabilities(self, **kwargs):
        return {"data": {"affected_items": self.vulns, "total_affected_items": len(self.vulns)}}


async def _call(monkeypatch, client, intel, name, arguments=None):
    monkeypatch.setattr(mcp_server, "cluster_registry", ClusterRegistry({"default": client}, "default", False))
    monkeypatch.setattr(mcp_server, "vuln_intel", intel)
    result = await mcp_server.handle_tools_call({"name": name, "arguments": arguments or {}}, _session())
    return result, result["content"][0]["text"]


def _group(cve, agents):
    return {
        "cve": cve,
        "findings": agents,
        "affected_agents": agents,
        "agents": ["web-01"],
        "packages": ["x"],
        "severity": "High",
        "max_score": 7.5,
    }


class TestPrioritiesTool:
    @pytest.mark.asyncio
    async def test_disabled_is_a_tool_error_with_setup_hint(self, monkeypatch):
        result, text = await _call(monkeypatch, _Client(), vi.VulnIntel(enabled=False), "get_vulnerability_priorities")
        assert result["isError"] is True and "WAZUH_VULN_INTEL=true" in text

    @pytest.mark.asyncio
    async def test_ranks_kev_then_epss(self, monkeypatch, tmp_path):
        groups = [
            _group("CVE-1999-0001", 50),  # track
            _group("CVE-2021-1000", 2),  # attend, EPSS 0.2
            _group("CVE-2026-152070", 9),  # act, more agents
            _group("CVE-2021-44228", 1),  # act
            _group("CVE-2099-0001", 1),  # unknown: no EPSS score
        ]
        result, text = await _call(
            monkeypatch, _Client(groups), _intel(tmp_path), "get_vulnerability_priorities", {"limit": 1}
        )
        assert result["isError"] is False
        data = json.loads(text.split("\n", 1)[1])["data"]
        assert data["priority_counts"] == {"act": 2, "attend": 1, "track": 1, "unknown": 1}
        assert [r["cve"] for r in data["act"]] == ["CVE-2026-152070"]  # most affected agents first
        assert data["act_not_listed"] == 1
        assert data["attend"][0]["cve"] == "CVE-2021-1000" and data["attend"][0]["epss"]["score"] == 0.2
        assert data["distinct_cves"] == 5 and data["feeds"]["kev"]["catalog_version"] == "2026.12.18"

    @pytest.mark.asyncio
    async def test_feed_outage_is_in_the_result(self, monkeypatch, tmp_path):
        intel = _intel(tmp_path, kev_url=str(tmp_path / "missing.json"))
        _, text = await _call(monkeypatch, _Client([_group("CVE-1999-0001", 1)]), intel, "get_vulnerability_priorities")
        assert "[Result completeness: PARTIAL]" in text and "vulnerability intelligence (KEV)" in text


class TestExistingToolEnrichment:
    VULNS = [
        {"id": "CVE-2021-44228", "cve": "CVE-2021-44228", "severity": "Critical", "agent": {"id": "001"}},
        {"id": "CVE-1999-0001", "cve": "CVE-1999-0001", "severity": "Low", "agent": {"id": "001"}},
    ]

    @pytest.mark.asyncio
    async def test_records_get_exploit_intel_when_enabled(self, monkeypatch, tmp_path):
        _, text = await _call(
            monkeypatch, _Client(vulns=[dict(v) for v in self.VULNS]), _intel(tmp_path), "get_wazuh_vulnerabilities"
        )
        assert '"exploit_intel"' in text and '"priority":"act"' in text.replace(" ", "")

    @pytest.mark.asyncio
    async def test_unchanged_when_disabled(self, monkeypatch):
        _, text = await _call(
            monkeypatch,
            _Client(vulns=[dict(v) for v in self.VULNS]),
            vi.VulnIntel(enabled=False),
            "get_wazuh_vulnerabilities",
        )
        assert "exploit_intel" not in text and "CVE-2021-44228" in text
