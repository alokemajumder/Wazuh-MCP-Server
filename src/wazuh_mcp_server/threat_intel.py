"""Opt-in indicator lookups against external threat-intelligence services.

This is the one place where an indicator from your Wazuh data is sent to a third party, so:

- Nothing is sent unless WAZUH_THREAT_INTEL is true (default false). While it is false the
  lookup_threat_intel tool is not listed at all.
- Private, loopback, link-local, reserved and other non-global IP addresses are never sent;
  nor are single-label or internal domain names (.local, .lan, .internal, .corp and the
  suffixes in WAZUH_THREAT_INTEL_INTERNAL_DOMAINS), or URLs whose host is one of those or that
  carry a user name or password. URL fragments are dropped before sending.
- A provider that has no data, refuses, fails or is rate-limited gives no verdict. The overall
  verdict is "inconclusive" unless at least one provider had data; "no_detections" means the
  providers that had data flagged nothing, which is not proof the indicator is safe. Nothing
  is ever reported as "clean".

Providers: VirusTotal API v3 (default), AbuseIPDB API v2, GreyNoise Community API v3,
AlienVault OTX DirectConnect API v1, the NetAPI compromised check, abuse.ch ThreatFox and URLhaus,
the CrowdSec CTI API, InternetData, the IP2Location.io API, and a MISP instance of your own
(MISP_URL). Each is called over HTTPS with its own key (NetAPI has none); results are cached (WAZUH_THREAT_INTEL_CACHE_HOURS) to spare
free-tier quotas. The never-sent rules above apply to MISP as well, although it is yours.
"""

import asyncio
import base64
import ipaddress
import logging
import os
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote, unquote, urlsplit, urlunsplit

import httpx

from wazuh_mcp_server.config import _FALSE_TOKENS, _TRUE_TOKENS, ConfigurationError

logger = logging.getLogger(__name__)
audit_logger = logging.getLogger("wazuh_mcp_server.audit")

PROVIDERS = (
    "virustotal",
    "abuseipdb",
    "greynoise",
    "otx",
    "netapi",
    "threatfox",
    "urlhaus",
    "crowdsec",
    "internetdata",
    "ip2locationio",
    "misp",
)
KEY_VARS = {
    "virustotal": "VIRUSTOTAL_API_KEY",
    "abuseipdb": "ABUSEIPDB_API_KEY",
    "greynoise": "GREYNOISE_API_KEY",
    "otx": "OTX_API_KEY",
    "threatfox": "ABUSECH_AUTH_KEY",  # abuse.ch issues one key for all its platforms
    "urlhaus": "ABUSECH_AUTH_KEY",
    "crowdsec": "CROWDSEC_CTI_API_KEY",
    "internetdata": "INTERNETDATA_API_KEY",
    "ip2locationio": "IP2LOCATION_IO_API_KEY",
    "misp": "MISP_API_KEY",
}
KEY_HEADERS = {
    "virustotal": "x-apikey",
    "abuseipdb": "Key",
    "greynoise": "key",
    "otx": "X-OTX-API-KEY",
    "threatfox": "Auth-Key",
    "urlhaus": "Auth-Key",
    "crowdsec": "x-api-key",
    "internetdata": "X-Api-Key",
    "ip2locationio": "Authorization",  # sent as a Bearer token, which keeps the key out of the URL
    "misp": "Authorization",
}
# GreyNoise and OTX answer without a key (GreyNoise Community a few lookups a day); a key raises the
# limits. InternetData answers the country, network and Tor without one. The NetAPI check takes no key at all.
# IP2Location.io answers without a key too, up to 1,000 lookups a day; a free key raises that to 50,000 a month.
KEY_OPTIONAL = frozenset({"greynoise", "otx", "netapi", "internetdata", "ip2locationio"})
BASE_URLS = {
    "virustotal": "https://www.virustotal.com/api/v3",
    "abuseipdb": "https://api.abuseipdb.com/api/v2",
    "greynoise": "https://api.greynoise.io/v3",
    "otx": "https://otx.alienvault.com/api/v1",
    "netapi": "https://netapi.com/api-json/",
    "threatfox": "https://threatfox-api.abuse.ch/api/v1/",
    "urlhaus": "https://urlhaus-api.abuse.ch/v1",
    "crowdsec": "https://cti.api.crowdsec.net/v2",
    "internetdata": "https://api.internetdata.io",
    "ip2locationio": "https://api.ip2location.io/",
}
DEFAULT_INTERNAL_SUFFIXES = (
    "local",
    "localhost",
    "localdomain",
    "lan",
    "home",
    "home.arpa",
    "internal",
    "intranet",
    "corp",
    "private",
    "arpa",
)
DEFAULT_CACHE_HOURS = 24
REQUEST_TIMEOUT = 15.0
CACHE_MAX_ENTRIES = 10000

# Verdict thresholds (ours, not the providers')
VT_MALICIOUS_ENGINES = 3  # at least this many engines saying malicious -> malicious
ABUSEIPDB_MALICIOUS_SCORE = 75
ABUSEIPDB_SUSPICIOUS_SCORE = 25
ABUSEIPDB_MAX_AGE_DAYS = 90

PULSE_NAME_MAX = 100
NETAPI_MAX_AGE_DAYS = 90  # an indicator last listed before that gets no verdict
NETAPI_TEXT_MAX = 100
NETAPI_DOMAIN_MAX = 253

THREATFOX_MALICIOUS_CONFIDENCE = 75  # ThreatFox's own confidence level, 0 to 100
THREATFOX_SUSPICIOUS_CONFIDENCE = 50
THREATFOX_MAX_AGE_DAYS = 180  # addresses and domains change hands; an older sighting is no longer "malicious"
URLHAUS_MAX_AGE_DAYS = 90
MISP_MAX_ATTRIBUTES = 50
IP2LOCATIONIO_FLAGS = {  # the proxy object's is_<name> fields, and how each reads in the detail line
    "vpn": "VPN",
    "tor": "Tor",
    "data_center": "data center",
    "public_proxy": "public proxy",
    "web_proxy": "web proxy",
    "web_crawler": "web crawler",
    "ai_crawler": "AI crawler",
    "residential_proxy": "residential proxy",
    "consumer_privacy_network": "consumer privacy network",
    "enterprise_private_network": "enterprise private network",
    "spammer": "spammer",
    "scanner": "scanner",
    "botnet": "botnet",
    "bogon": "bogon",
}
INTERNETDATA_FLAGS = {  # the answer's is_<name> fields, and how each reads in the detail line
    "tor": "Tor",
    "relay": "privacy relay",
    "vpn": "VPN",
    "resproxy": "residential proxy",
    "dcproxy": "datacenter proxy",
    "mobproxy": "mobile proxy",
    "ispproxy": "ISP proxy",
    "pubproxy": "public proxy",
    "hosting": "hosting",
    "cdn": "CDN",
    "bot": "bot",
    "anycast": "anycast",
    "carrier": "mobile carrier",
    "satellite": "satellite",
}
TEXT_MAX = 100  # third-party text is cut to this
LIST_MAX = 8

VERDICT_ORDER = ("malicious", "suspicious", "no_detections")


_NUMERIC_LABEL = re.compile(r"0x[0-9a-f]*|[0-9]+")
_NAT64 = ipaddress.ip_network("64:ff9b::/96")
# IPv4-compatible (::a.b.c.d) and IPv4-translated (::ffff:0:a.b.c.d): deprecated, still parsed
_LOW32 = (_NAT64, ipaddress.ip_network("::/96"), ipaddress.ip_network("::ffff:0:0:0/96"))


def _printable(text: str) -> str:
    """Text for a refusal message: control characters out, cut short."""
    return "".join(c if c.isprintable() else "?" for c in text)[:TEXT_MAX]


def _embedded_ipv4(ip) -> List[ipaddress.IPv4Address]:
    """The IPv4 addresses an IPv6 address stands for: mapped, compatible, translated, NAT64, 6to4, Teredo."""
    if ip.version != 6:
        return []
    found = [ip.ipv4_mapped, ip.sixtofour]
    if ip.teredo:
        found.extend(ip.teredo)
    if any(ip in network for network in _LOW32):
        found.append(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))
    return [a for a in found if a is not None]


@dataclass
class ThreatIntel:
    enabled: bool = False
    providers: List[str] = field(default_factory=lambda: ["virustotal"])
    keys: Dict[str, str] = field(default_factory=dict)
    cache_hours: int = DEFAULT_CACHE_HOURS
    internal_suffixes: Tuple[str, ...] = DEFAULT_INTERNAL_SUFFIXES
    misp_url: str = ""
    misp_verify_ssl: bool = True
    _cache: Dict[Tuple[str, str, str], Tuple[float, Dict[str, Any]]] = field(default_factory=dict, repr=False)

    @classmethod
    def from_env(cls, env: Optional[Dict[str, str]] = None) -> "ThreatIntel":
        env = os.environ if env is None else env

        def get(name: str) -> str:
            return (env.get(name) or "").strip()

        enabled = _bool("WAZUH_THREAT_INTEL", get("WAZUH_THREAT_INTEL"))
        raw = get("WAZUH_THREAT_INTEL_PROVIDERS") or "virustotal"
        providers = []
        for name in (p.strip().lower() for p in raw.split(",") if p.strip()):
            if name not in PROVIDERS:
                raise ConfigurationError(
                    f"WAZUH_THREAT_INTEL_PROVIDERS: unknown provider '{name}'. Valid: {', '.join(PROVIDERS)}"
                )
            if name not in providers:
                providers.append(name)
        if not providers:
            raise ConfigurationError("WAZUH_THREAT_INTEL_PROVIDERS lists no provider")
        keys = {p: get(var) for p, var in KEY_VARS.items() if get(var)}
        if enabled:
            missing = list(dict.fromkeys(KEY_VARS[p] for p in providers if p not in keys and p not in KEY_OPTIONAL))
            if missing:
                raise ConfigurationError(
                    f"WAZUH_THREAT_INTEL is on but {', '.join(missing)} is not set for the listed provider(s)"
                )
        misp_url = _misp_base(get("MISP_URL"))
        if enabled and "misp" in providers and not misp_url:
            raise ConfigurationError("WAZUH_THREAT_INTEL_PROVIDERS lists misp but MISP_URL is not set")
        misp_verify = get("MISP_VERIFY_SSL")
        cache_raw = get("WAZUH_THREAT_INTEL_CACHE_HOURS") or str(DEFAULT_CACHE_HOURS)
        if not cache_raw.isdigit() or int(cache_raw) > 720:
            raise ConfigurationError(f"WAZUH_THREAT_INTEL_CACHE_HOURS must be 0 to 720, got '{cache_raw}'")
        extra = tuple(
            s.strip().lower().strip(".")
            for s in get("WAZUH_THREAT_INTEL_INTERNAL_DOMAINS").split(",")
            if s.strip().strip(".")
        )
        return cls(
            enabled=enabled,
            providers=providers,
            keys=keys,
            cache_hours=int(cache_raw),
            internal_suffixes=DEFAULT_INTERNAL_SUFFIXES + extra,
            misp_url=misp_url,
            misp_verify_ssl=_bool("MISP_VERIFY_SSL", misp_verify) if misp_verify else True,
        )

    # ------------------------------------------------------------------ what may be sent

    def _internal_name(self, host: str) -> bool:
        host = host.lower().rstrip(".")
        if "." not in host:
            return True
        return any(host == s or host.endswith("." + s) for s in self.internal_suffixes)

    def _host_refusal(self, host: str) -> Optional[str]:
        # The host as a client would resolve it: percent-decoded, without the root dot or brackets.
        # "10.0.0.1." and "%31%30.0.0.1" are 10.0.0.1 to a browser and must be to this check.
        raw = host.strip().strip("[]").rstrip(".").lower()
        host = unquote(raw).strip().strip("[]").rstrip(".").lower()
        ip = None
        # Both spellings: "fd00::1%0e.b1" is an address with a zone as written, and stops being
        # one when the zone is percent-decoded
        for form in (host, raw):
            try:
                ip = ipaddress.ip_address(form)
                break
            except ValueError:
                continue
        if ip is None:
            if ":" in host:
                return f"{_printable(host)} is an address in a non-standard form"  # no name holds a colon
            labels = host.split(".")
            if _NUMERIC_LABEL.fullmatch(labels[-1]):
                # No public name ends in a number. What is left are the address spellings that
                # ipaddress rejects and resolvers accept: 127.1, 0x0a.0.0.1, 010.0.0.1, 167772161.
                return f"{host} is an address in a non-standard form"
            if self._internal_name(host):
                return f"{host} is a single-label or internal name"
            return None
        if getattr(ip, "scope_id", None):
            return f"{_printable(str(ip))} has a zone identifier, which only means something on this network"
        for candidate in (ip, *_embedded_ipv4(ip)):
            if not candidate.is_global:
                return f"{candidate} is not a public address (private, loopback, link-local or reserved)"
        return None

    def prepare(self, indicator_type: str, indicator: str) -> Tuple[Optional[str], Optional[str]]:
        """(value to send, None) or (None, why it is never sent)."""
        if indicator_type == "hash":
            return indicator.lower(), None
        if indicator_type == "ip":
            # Checked as parsed: the text and the address it parses to must not be judged apart
            address = ipaddress.ip_address(indicator.strip())
            refusal = self._host_refusal(str(address))
            return (None, refusal) if refusal else (str(address), None)
        if indicator_type == "domain":
            refusal = self._host_refusal(indicator)
            return (None, refusal) if refusal else (indicator.lower().rstrip("."), None)
        parts = urlsplit(indicator)
        if parts.username is not None or parts.password is not None:
            return None, "the URL contains a user name or password"
        if not parts.hostname:
            return None, "the URL has no host"
        refusal = self._host_refusal(parts.hostname)
        if refusal:
            return None, refusal
        return urlunsplit((parts.scheme, parts.netloc, parts.path, parts.query, "")), None

    # ------------------------------------------------------------------ lookups

    def available(self) -> List[str]:
        return list(self.providers)

    async def lookup(
        self, indicator_type: str, indicator: str, providers: Optional[List[str]] = None
    ) -> Dict[str, Any]:
        """Look the indicator up with each provider and combine the answers."""
        chosen = providers or self.providers
        value, refusal = self.prepare(indicator_type, indicator)
        data: Dict[str, Any] = {"indicator": indicator, "type": indicator_type}
        if refusal:
            data.update(
                verdict="inconclusive",
                sent_to=[],
                not_sent=refusal,
                note="Nothing was sent outside your network. Use the local tools (check_ioc_reputation) instead.",
            )
            return {"data": data}
        if value != indicator:
            data["sent_as"] = value
        results = await asyncio.gather(*(self._one(p, indicator_type, value) for p in chosen))
        by_provider = dict(zip(chosen, results))
        verdict = "inconclusive"
        for candidate in VERDICT_ORDER:
            if any(r.get("verdict") == candidate for r in by_provider.values()):
                verdict = candidate
                break
        data.update(
            verdict=verdict,
            providers=by_provider,
            sent_to=[p for p, r in by_provider.items() if r["status"] != "not_supported"],
        )
        if verdict == "no_detections":
            data["note"] = (
                "The providers that know this indicator flagged nothing. That is not proof it is safe: new or "
                "targeted infrastructure is often unknown to them."
            )
        elif verdict == "inconclusive":
            if any(r["status"] == "found" for r in by_provider.values()):
                data["note"] = "The providers' answers do not support a verdict; read each provider's detail."
            else:
                data["note"] = "No provider had data on this indicator. Unknown is not the same as safe."
        return {"data": data}

    async def _one(self, provider: str, indicator_type: str, value: str) -> Dict[str, Any]:
        handler = {
            "virustotal": _virustotal,
            "abuseipdb": _abuseipdb,
            "greynoise": _greynoise,
            "otx": _otx,
            "netapi": _netapi,
            "threatfox": _threatfox,
            "urlhaus": _urlhaus,
            "crowdsec": _crowdsec,
            "internetdata": _internetdata,
            "ip2locationio": _ip2locationio,
            "misp": lambda kind, indicator: _misp(self.misp_url, kind, indicator),
        }[provider]
        request = handler(indicator_type, value)
        if request is None:
            return {"status": "not_supported", "detail": f"{provider} does not look up {indicator_type} indicators"}
        key = (provider, indicator_type, value)
        cached = self._cache.get(key)
        if cached and time.time() - cached[0] < self.cache_hours * 3600:
            return {**cached[1], "cached": True}
        url, params, parse, *rest = request
        post = rest[0] if rest else None  # {"json": ...} or {"data": ...} for the providers that take a POST
        options: Dict[str, Any] = {"timeout": REQUEST_TIMEOUT, "follow_redirects": False}
        if provider == "misp" and not self.misp_verify_ssl:
            options["verify"] = False
        headers = _auth_headers(provider, self.keys.get(provider))
        audit_logger.info(f"Threat intel lookup: provider={provider} type={indicator_type} indicator={value}")
        try:
            async with httpx.AsyncClient(**options) as client:
                if post is None:
                    response = await client.get(url, params=params, headers=headers)
                else:
                    response = await client.post(url, headers=headers, **post)
        except httpx.HTTPError as e:
            return {"status": "error", "detail": f"request failed: {type(e).__name__}"}
        result = _status_result(provider, response) or _safe_parse(parse, response)
        result["checked_at"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
        if result["status"] in ("found", "not_found") and self.cache_hours:
            if len(self._cache) >= CACHE_MAX_ENTRIES:
                self._cache.pop(next(iter(self._cache)))
            self._cache[key] = (time.time(), result)
        return result


def _bool(name: str, text: str) -> bool:
    """A boolean setting, spelled as config.env_bool accepts; unset or empty is false."""
    token = text.strip().lower()
    if not token or token in _FALSE_TOKENS:
        return False
    if token in _TRUE_TOKENS:
        return True
    raise ConfigurationError(f"{name} must be a boolean (true/false/1/0/yes/no/on/off), got '{text}'")


def _auth_headers(provider: str, key: Optional[str]) -> Dict[str, str]:
    headers = {"Accept": "application/json", "User-Agent": "wazuh-mcp-server"}
    if not key:
        return headers
    headers[KEY_HEADERS[provider]] = f"Bearer {key}" if provider == "ip2locationio" else key
    return headers


def _status_result(provider: str, response: httpx.Response) -> Optional[Dict[str, Any]]:
    """Results that the HTTP status alone decides (not found, quota, auth), or None."""
    status = response.status_code
    if status == 404 and provider in ("virustotal", "greynoise", "otx", "crowdsec"):
        return {"status": "not_found", "detail": f"{provider} has no record of this indicator"}
    if status == 429:
        return {"status": "rate_limited", "detail": f"{provider} quota exhausted; try later"}
    if status == 403 and provider == "ip2locationio":
        # 403 here means the calling address is blocked, not that the key (which may be absent) was rejected
        return {"status": "error", "detail": "ip2locationio refused the request (HTTP 403)"}
    if status in (401, 403) and provider in KEY_VARS:
        return {"status": "error", "detail": f"{provider} rejected the API key (HTTP {status})"}
    if status >= 400:
        return {"status": "error", "detail": f"{provider} answered HTTP {status}"}
    return None


def _safe_parse(parse, response: httpx.Response) -> Dict[str, Any]:
    try:
        return parse(response.json())
    except (ValueError, AttributeError, TypeError, KeyError) as e:
        return {"status": "error", "detail": f"unexpected response ({type(e).__name__})"}


def _misp_base(url: str) -> str:
    """MISP_URL as a base to append paths to; empty when unset."""
    if not url:
        return ""
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname:
        raise ConfigurationError("MISP_URL must be an https:// URL, e.g. https://misp.example.org")
    if parts.username is not None or parts.password is not None or parts.query or parts.fragment:
        raise ConfigurationError(
            "MISP_URL must not carry credentials, a query or a fragment; the key goes in MISP_API_KEY"
        )
    return urlunsplit((parts.scheme, parts.netloc, parts.path.rstrip("/"), "", ""))


def _text(value: Any, limit: int = TEXT_MAX) -> Optional[str]:
    """Third-party text: a string, cut short; None for anything else or nothing."""
    return value[:limit] or None if isinstance(value, str) else None


def _texts(values: Any, limit: int = LIST_MAX) -> List[str]:
    """The distinct strings in a list a provider sent, in order, cut and capped."""
    seen: Dict[str, None] = {}
    for value in values if isinstance(values, list) else []:
        text = _text(value)
        if text:
            seen.setdefault(text)
    return list(seen)[:limit]


def _hash_kind(value: str) -> Optional[str]:
    return {32: "md5", 40: "sha1", 64: "sha256"}.get(len(value))


def _epoch(value: Any) -> Optional[str]:
    if isinstance(value, (int, float)) and value > 0:
        return datetime.fromtimestamp(value, timezone.utc).isoformat(timespec="seconds")
    return None


# ---------------------------------------------------------------------- VirusTotal


def _virustotal(indicator_type: str, value: str):
    base = BASE_URLS["virustotal"]
    if indicator_type == "ip":
        path, gui = f"/ip_addresses/{value}", f"ip-address/{value}"
    elif indicator_type == "domain":
        path, gui = f"/domains/{value}", f"domain/{value}"
    elif indicator_type == "hash":
        if not _hash_kind(value):
            return None  # SHA-512 is not a VirusTotal file id
        path, gui = f"/files/{value}", f"file/{value}"
    else:
        url_id = base64.urlsafe_b64encode(value.encode()).decode().strip("=")
        path, gui = f"/urls/{url_id}", f"url/{url_id}"

    def parse(body: Dict[str, Any]) -> Dict[str, Any]:
        attrs = (body.get("data") or {}).get("attributes") or {}
        stats = attrs.get("last_analysis_stats") or {}
        counts = {k: int(stats.get(k) or 0) for k in ("malicious", "suspicious", "harmless", "undetected", "timeout")}
        if not any(counts.values()):
            return {"status": "not_found", "detail": "VirusTotal has the object but no analysis of it"}
        if counts["malicious"] >= VT_MALICIOUS_ENGINES:
            verdict = "malicious"
        elif counts["malicious"] or counts["suspicious"]:
            verdict = "suspicious"
        else:
            verdict = "no_detections"
        flagged = sorted(
            name
            for name, r in (attrs.get("last_analysis_results") or {}).items()
            if isinstance(r, dict) and r.get("category") in ("malicious", "suspicious")
        )
        result: Dict[str, Any] = {
            "status": "found",
            "verdict": verdict,
            "detail": f"{counts['malicious']} malicious and {counts['suspicious']} suspicious of "
            f"{sum(counts.values())} engines",
            "engines": counts,
            "flagged_by": flagged[:15],
            "reputation": attrs.get("reputation"),
            "last_analysis": _epoch(attrs.get("last_analysis_date")),
            "link": f"https://www.virustotal.com/gui/{gui}",
        }
        for key in ("as_owner", "country", "meaningful_name", "type_description"):
            if attrs.get(key):
                result[key] = attrs[key]
        if attrs.get("tags"):
            result["tags"] = list(attrs["tags"])[:10]
        return result

    return base + path, None, parse


# ---------------------------------------------------------------------- AbuseIPDB


def _abuseipdb(indicator_type: str, value: str):
    if indicator_type != "ip":
        return None

    def parse(body: Dict[str, Any]) -> Dict[str, Any]:
        d = body["data"]
        score = int(d.get("abuseConfidenceScore") or 0)
        reports = int(d.get("totalReports") or 0)
        if reports == 0:
            return {"status": "not_found", "detail": f"no AbuseIPDB reports in {ABUSEIPDB_MAX_AGE_DAYS} days"}
        if score >= ABUSEIPDB_MALICIOUS_SCORE:
            verdict = "malicious"
        elif score >= ABUSEIPDB_SUSPICIOUS_SCORE:
            verdict = "suspicious"
        else:
            verdict = "no_detections"
        result = {
            "status": "found",
            "verdict": verdict,
            "detail": f"confidence {score}/100 from {reports} reports by {d.get('numDistinctUsers')} users",
            "abuse_confidence": score,
            "reports": reports,
            "last_reported": d.get("lastReportedAt"),
            "link": f"https://www.abuseipdb.com/check/{value}",
        }
        for src, dst in (("isWhitelisted", "allow_listed"), ("isTor", "tor"), ("usageType", "usage_type")):
            if d.get(src) is not None:
                result[dst] = d[src]
        for key in ("isp", "countryCode", "domain"):
            if d.get(key):
                result[key] = d[key]
        return result

    params = {"ipAddress": value, "maxAgeInDays": str(ABUSEIPDB_MAX_AGE_DAYS)}
    return BASE_URLS["abuseipdb"] + "/check", params, parse


# ---------------------------------------------------------------------- GreyNoise


def _greynoise(indicator_type: str, value: str):
    if indicator_type != "ip" or ipaddress.ip_address(value).version != 4:
        return None  # the Community API takes routable IPv4 only

    def parse(body: Dict[str, Any]) -> Dict[str, Any]:
        classification = body.get("classification")
        riot = bool(body.get("riot"))
        noise = bool(body.get("noise"))
        if classification == "malicious":
            verdict, detail = "malicious", "classified malicious: seen scanning or attacking the internet"
        elif classification == "benign" or riot:
            verdict = "no_detections"
            detail = "a common business service (RIOT)" if riot else "classified benign (a known scanner)"
        else:
            verdict = None
            detail = "seen scanning the internet, intent unknown" if noise else "no classification"
        result = {
            "status": "found",
            "detail": detail,
            "classification": classification,
            "noise": noise,
            "riot": riot,
            "name": body.get("name"),
            "last_seen": body.get("last_seen"),
            "link": body.get("link") or f"https://viz.greynoise.io/ip/{value}",
        }
        if verdict:
            result["verdict"] = verdict
        return result

    return f"{BASE_URLS['greynoise']}/community/{value}", None, parse


# ---------------------------------------------------------------------- OTX


def _otx(indicator_type: str, value: str):
    if indicator_type == "ip":
        section = "IPv4" if ipaddress.ip_address(value).version == 4 else "IPv6"
    elif indicator_type == "domain":
        section = "domain" if value.count(".") == 1 else "hostname"
    elif indicator_type == "hash":
        if not _hash_kind(value):
            return None
        section = "file"
    else:
        section = "url"
    path_value = quote(value, safe=":/") if indicator_type == "url" else value

    def parse(body: Dict[str, Any]) -> Dict[str, Any]:
        info = body.get("pulse_info") or {}
        pulses = info.get("pulses") or []
        # pulses is capped (50 seen); count is the real total when present
        count = info.get("count") if isinstance(info.get("count"), int) else len(pulses)
        # Pulse names are free text from OTX users: untrusted, and cut short
        names = [str(p["name"])[:PULSE_NAME_MAX] for p in pulses if isinstance(p, dict) and p.get("name")]
        validation = body.get("validation") or []
        sources = sorted({str(v.get("source") or v.get("name")) for v in validation if isinstance(v, dict)})
        listed = "on the OTX allow list" + (f" ({', '.join(sources)})" if sources else "")
        link = f"https://otx.alienvault.com/indicator/{section.lower()}/{path_value}"
        if not count and not validation:
            return {"status": "not_found", "detail": "not in any OTX pulse"}
        result: Dict[str, Any] = {"status": "found", "pulses": count, "link": link}
        if names:
            result["pulse_names"] = names[:10]
        if validation and count:
            # Both: popular and test indicators are allow-listed yet in many pulses, and a compromised
            # allow-listed site is in pulses for a reason. OTX gives no verdict either way.
            result["detail"] = f"in {count} OTX community pulse(s) but {listed}; conflicting, no verdict"
            result["allow_listed"] = sources or True
        elif validation:
            result.update(verdict="no_detections", detail=listed, allow_listed=sources or True)
        else:
            result.update(verdict="suspicious", detail=f"in {count} OTX community pulse(s)")
        return result

    return f"{BASE_URLS['otx']}/indicators/{section}/{path_value}/general", None, parse


# ---------------------------------------------------------------------- NetAPI


def _is_recent(date: str, days: int) -> bool:
    """Whether a "2026-12-26 21:24:38 UTC" is at most so many days ago; False when it is no date."""
    try:
        seen = datetime.strptime(date[:10], "%Y-%m-%d").replace(tzinfo=timezone.utc)
    except ValueError:
        return False
    return (datetime.now(timezone.utc) - seen).days <= days


def _netapi(indicator_type: str, value: str):
    if indicator_type not in ("ip", "domain"):
        return None
    if indicator_type == "ip" and ipaddress.ip_address(value).version != 4:
        return None  # the IP list holds IPv4 only

    def parse(body: Dict[str, Any]) -> Dict[str, Any]:
        listed_now = bool(body["listed_now"])
        if not listed_now and not body["listed_ever"]:
            return {"status": "not_found", "detail": "not on the NetAPI compromised lists"}
        # The text fields are third-party content: strings only, and cut short
        reason, threat_type, first_seen, last_seen = (
            str(body.get(name) or "")[:NETAPI_TEXT_MAX]
            for name in ("block_reason", "threat_type", "first_seen", "last_seen")
        )
        matched = str(body.get("matched_value") or "")
        result: Dict[str, Any] = {
            "status": "found",
            "listed_now": listed_now,
            "first_seen": first_seen or None,
            "last_seen": last_seen or None,
            "link": (
                "https://netapi.com/compromised-ips/"
                if indicator_type == "ip"
                else "https://netapi.com/compromised-urls/"
            ),
        }
        if matched.lower() != value:
            # A listed parent says nothing about its other subdomains (shared hosting, dynamic DNS, site builders)
            result["matched"] = matched[:NETAPI_DOMAIN_MAX] or None
            result["detail"] = "only the parent domain is listed; no verdict"
        elif listed_now:
            # One list on its own does not make an indicator malicious
            result.update(verdict="suspicious", detail="on the current list")
        elif _is_recent(last_seen, NETAPI_MAX_AGE_DAYS):
            result.update(verdict="suspicious", detail="listed earlier, not on the current list")
        else:
            result["detail"] = f"listed earlier, not seen in the last {NETAPI_MAX_AGE_DAYS} days; no verdict"
        if reason:
            result["detail"] += f" ({reason})"
        if threat_type:
            result["threat_type"] = threat_type
        return result

    return BASE_URLS["netapi"], {"method": "compromised-check", "value": value}, parse


# ---------------------------------------------------------------------- abuse.ch ThreatFox


def _threatfox(indicator_type: str, value: str):
    if indicator_type == "hash":
        if _hash_kind(value) not in ("md5", "sha256"):
            return None
        query: Dict[str, Any] = {"query": "search_hash", "hash": value}
    else:
        # An address is stored with its port ("203.0.113.9:443"), so it is searched as a prefix and
        # the answers are filtered below; names and URLs are matched exactly.
        query = {"query": "search_ioc", "search_term": value, "exact_match": indicator_type != "ip"}

    def matches(entry: Dict[str, Any]) -> bool:
        ioc = str(entry.get("ioc") or "")
        if indicator_type == "hash":
            return True
        if indicator_type == "ip":
            return ioc == value or ioc.startswith(value + ":") or ioc.startswith(f"[{value}]:")
        return ioc.lower() == value.lower()

    def parse(body: Dict[str, Any]) -> Dict[str, Any]:
        status = body["query_status"]
        if status == "no_result":
            return {"status": "not_found", "detail": "ThreatFox has no indicator matching this"}
        if status != "ok":
            return {"status": "error", "detail": f"ThreatFox answered {_text(str(status), 40)}"}
        if not isinstance(body["data"], list):
            raise TypeError("data is not a list")
        entries = [e for e in body["data"] if isinstance(e, dict) and matches(e)]
        if not entries:
            return {"status": "not_found", "detail": "ThreatFox has no indicator matching this"}
        confidence = max(
            (e.get("confidence_level") for e in entries if isinstance(e.get("confidence_level"), int)), default=0
        )
        dates = sorted(d for e in entries for d in (_text(e.get("first_seen")), _text(e.get("last_seen"))) if d)
        recent = indicator_type == "hash" or any(_is_recent(d, THREATFOX_MAX_AGE_DAYS) for d in dates)
        result: Dict[str, Any] = {
            "status": "found",
            "indicators": len(entries),
            "confidence": confidence,
            "malware": _texts([e.get("malware_printable") for e in entries]),
            "threat_types": _texts([e.get("threat_type") for e in entries]),
            "tags": _texts([tag for e in entries for tag in (e.get("tags") or [])]),
            "first_seen": dates[0] if dates else None,
            "last_seen": dates[-1] if dates else None,
            "link": f"https://threatfox.abuse.ch/ioc/{quote(str(entries[0].get('id') or ''), safe='')}/",
        }
        if indicator_type == "hash":
            result["related_indicators"] = _texts([e.get("ioc") for e in entries])
        if confidence >= THREATFOX_MALICIOUS_CONFIDENCE and recent:
            result.update(verdict="malicious", detail=f"listed with confidence {confidence}")
        elif confidence >= THREATFOX_SUSPICIOUS_CONFIDENCE:
            aged = "" if recent else f", not seen in the last {THREATFOX_MAX_AGE_DAYS} days"
            result.update(verdict="suspicious", detail=f"listed with confidence {confidence}{aged}")
        else:
            result["detail"] = f"listed with low confidence ({confidence}); no verdict"
        return result

    return BASE_URLS["threatfox"], None, parse, {"json": query}


# ---------------------------------------------------------------------- abuse.ch URLhaus


def _urlhaus(indicator_type: str, value: str):
    base = BASE_URLS["urlhaus"]
    if indicator_type == "url":
        path, form = "/url/", {"url": value}
    elif indicator_type == "hash":
        kind = _hash_kind(value)
        if kind not in ("md5", "sha256"):
            return None
        path, form = "/payload/", {f"{kind}_hash": value}
    else:
        if indicator_type == "ip" and ipaddress.ip_address(value).version != 4:
            return None  # hosts are IPv4 addresses or names
        path, form = "/host/", {"host": value}

    def parse(body: Dict[str, Any]) -> Dict[str, Any]:
        status = body["query_status"]
        if status == "no_results":
            return {"status": "not_found", "detail": "URLhaus has no record of this"}
        if status != "ok":
            return {"status": "error", "detail": f"URLhaus answered {_text(str(status), 40)}"}
        result: Dict[str, Any] = {"status": "found", "link": _text(body.get("urlhaus_reference"), 200)}
        if indicator_type == "url":
            online = body.get("url_status") == "online"
            added, last_online = _text(body.get("date_added")), _text(body.get("last_online"))
            result.update(
                url_status=_text(body.get("url_status"), 20),
                threat=_text(body.get("threat")),
                tags=_texts(body.get("tags")),
                date_added=added,
                last_online=last_online,
                payloads=len(body.get("payloads") or []),
            )
            if online:
                result.update(verdict="malicious", detail="serving malware now")
            elif any(_is_recent(d, URLHAUS_MAX_AGE_DAYS) for d in (added, last_online) if d):
                result.update(verdict="suspicious", detail="served malware recently, offline now")
            else:
                result["detail"] = f"served malware more than {URLHAUS_MAX_AGE_DAYS} days ago; no verdict"
        elif indicator_type == "hash":
            result.update(
                verdict="malicious",
                detail="a payload URLhaus downloaded from a malware URL",
                file_type=_text(body.get("file_type"), 20),
                signature=_text(body.get("signature")),
                first_seen=_text(body.get("firstseen")),
                last_seen=_text(body.get("lastseen")),
                urls=len(body.get("urls") or []),
            )
        else:
            urls = [u for u in body.get("urls") or [] if isinstance(u, dict)]
            online_count = sum(1 for u in urls if u.get("url_status") == "online")
            result.update(
                urls=len(urls),
                urls_online=online_count,
                first_seen=_text(body.get("firstseen")),
                threats=_texts([u.get("threat") for u in urls]),
                tags=_texts([tag for u in urls for tag in (u.get("tags") or [])]),
            )
            # A host is not the same as its URLs: code hosting, file sharing and CDNs are listed too
            if online_count:
                result.update(verdict="suspicious", detail=f"{online_count} malware URL(s) online on this host now")
            else:
                result["detail"] = "malware URLs were hosted here, none online now; no verdict"
        return result

    return base + path, None, parse, {"data": form}


# ---------------------------------------------------------------------- CrowdSec CTI


def _crowdsec(indicator_type: str, value: str):
    if indicator_type != "ip":
        return None

    def parse(body: Dict[str, Any]) -> Dict[str, Any]:
        reputation = _text(body.get("reputation"), 20) or "unknown"
        history = body.get("history") if isinstance(body.get("history"), dict) else {}
        location = body.get("location") if isinstance(body.get("location"), dict) else {}

        def labels(items: Any) -> List[str]:
            return _texts([i.get("label") or i.get("name") for i in items or [] if isinstance(i, dict)])

        classifications = body.get("classifications") if isinstance(body.get("classifications"), dict) else {}
        result: Dict[str, Any] = {
            "status": "found",
            "reputation": reputation,
            "confidence": _text(body.get("confidence"), 20),
            "behaviors": labels(body.get("behaviors")),
            "classifications": labels(classifications.get("classifications")),
            "false_positives": labels(classifications.get("false_positives")),
            "background_noise": _text(body.get("background_noise"), 20),
            "as_name": _text(body.get("as_name")),
            "country": _text(location.get("country"), 2),
            "first_seen": _text(history.get("first_seen"), 40),
            "last_seen": _text(history.get("last_seen"), 40),
            "link": f"https://app.crowdsec.net/cti/{value}",
        }
        if reputation == "malicious":
            result.update(verdict="malicious", detail="reported attacking by the CrowdSec network")
        elif reputation == "suspicious":
            result.update(verdict="suspicious", detail="reported by the CrowdSec network, not enough for malicious")
        elif reputation in ("safe", "benign"):
            what = "a known legitimate service" if reputation == "safe" else "a known scanner or crawler"
            result.update(verdict="no_detections", detail=what)
        else:
            result["detail"] = f"reputation {reputation}; no verdict"
        return result

    return f"{BASE_URLS['crowdsec']}/smoke/{quote(value, safe='')}", None, parse


# ---------------------------------------------------------------------- InternetData


def _internetdata(indicator_type: str, value: str):
    if indicator_type != "ip":
        return None

    def parse(body: Dict[str, Any]) -> Dict[str, Any]:
        def section(name: str) -> Dict[str, Any]:
            return body[name] if isinstance(body.get(name), dict) else {}

        location, asn, company, abuse = (section(name) for name in ("location", "asn", "company", "abuse"))
        # Only what the answer holds: which flags there are depends on the key's plan, and one that is
        # missing was not checked, which must not read as "no VPN"
        flags = {name: body[f"is_{name}"] for name in INTERNETDATA_FLAGS if isinstance(body.get(f"is_{name}"), bool)}
        number = asn.get("asn")
        result: Dict[str, Any] = {
            "asn": number if isinstance(number, int) and number > 0 else None,  # 0 when no network announces it
            "as_name": _text(asn.get("name")),
            "prefix": _text(asn.get("prefix"), 50),
            "country": _text(location.get("country"), 2),
            "region": _text(location.get("region")),
            "city": _text(location.get("city")),
            "hostname": _text(body.get("hostname"), 253),
            "company": _text(company.get("name")),
            "abuse_contact": _text(abuse.get("email")),
        }
        result = {name: field for name, field in result.items() if field is not None}
        found = [label for name, label in INTERNETDATA_FLAGS.items() if flags.get(name)]
        if not result and not found:
            return {"status": "not_found", "detail": "internetdata has no data on this address"}
        services = {name: _text(section(name).get("provider_name")) for name in flags if flags[name]}
        # What an address is says nothing about what it did, so this is never a verdict
        detail = "context only, no verdict"
        return {
            "status": "found",
            "detail": f"{', '.join(found)}; {detail}" if found else detail,
            **result,
            "flags": flags,
            "services": {name: service for name, service in services.items() if service},
            "link": f"https://internetdata.io/{value}",
        }

    return f"{BASE_URLS['internetdata']}/{quote(value, safe='')}", None, parse


# ---------------------------------------------------------------------- IP2Location.io


def _ip2locationio_number(value: Any) -> Optional[float]:
    """A coordinate: a number, or None for anything else (a bool is not a coordinate)."""
    return value if isinstance(value, (int, float)) and not isinstance(value, bool) else None


def _ip2locationio_asn(value: Any) -> Optional[int]:
    """The ASN, which the API sends as a string ("15169"); None when absent or not a number."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value > 0 else None
    if isinstance(value, str) and value.strip().isdigit():
        number = int(value.strip())
        return number if number > 0 else None
    return None


def _ip2locationio_text(value: Any, limit: int = TEXT_MAX) -> Optional[str]:
    """Third-party text, with the API's "-" placeholder for "not available" read as absent."""
    text = _text(value, limit)
    return None if text is None or text.strip() in ("", "-") else text


def _ip2locationio(indicator_type: str, value: str):
    if indicator_type != "ip":
        return None

    def parse(body: Dict[str, Any]) -> Dict[str, Any]:
        if not isinstance(body, dict):
            raise TypeError("answer is not an object")
        error = body.get("error")
        if isinstance(error, dict):
            # Errors normally come with a 4xx or 5xx status; an error object inside a 200 is still an error
            if error.get("error_code") == 10007:
                return {"status": "rate_limited", "detail": "ip2locationio quota exhausted; try later"}
            return {"status": "error", "detail": "ip2locationio answered with an error"}
        proxy = body["proxy"] if isinstance(body.get("proxy"), dict) else {}
        # Only what the answer holds: the proxy object comes with some plans only, and a flag that is
        # missing was not checked, which must not read as "not a VPN"
        flags = {name: proxy[f"is_{name}"] for name in IP2LOCATIONIO_FLAGS if isinstance(proxy.get(f"is_{name}"), bool)}
        result: Dict[str, Any] = {
            "country_code": _ip2locationio_text(body.get("country_code"), 2),
            "country_name": _ip2locationio_text(body.get("country_name")),
            "region_name": _ip2locationio_text(body.get("region_name")),
            "city_name": _ip2locationio_text(body.get("city_name")),
            "latitude": _ip2locationio_number(body.get("latitude")),
            "longitude": _ip2locationio_number(body.get("longitude")),
            "asn": _ip2locationio_asn(body.get("asn")),
            "as_name": _ip2locationio_text(body.get("as")),
            "is_proxy": body["is_proxy"] if isinstance(body.get("is_proxy"), bool) else None,
            "proxy_type": _ip2locationio_text(proxy.get("proxy_type"), 10),
            "threat": _ip2locationio_text(proxy.get("threat"), 20),
            "proxy_provider": _ip2locationio_text(proxy.get("provider")),
            "usage_type": _ip2locationio_text(body.get("usage_type"), 10),
        }
        fraud = body.get("fraud_score")
        if isinstance(fraud, int) and not isinstance(fraud, bool) and 0 <= fraud <= 99:
            result["fraud_score"] = fraud
        seen = proxy.get("last_seen")
        if isinstance(seen, int) and not isinstance(seen, bool) and seen >= 0:
            result["proxy_last_seen_days"] = seen
        result = {name: field for name, field in result.items() if field is not None}
        # Every answer has is_proxy, even one with no data (null location and ASN), so only the
        # location and the network say whether the address is known
        known = ("country_code", "country_name", "region_name", "city_name", "latitude", "longitude", "asn", "as_name")
        if not any(name in result for name in known):
            return {"status": "not_found", "detail": "ip2locationio has no data on this address"}
        found = [label for name, label in IP2LOCATIONIO_FLAGS.items() if flags.get(name)]
        if not found and result.get("is_proxy") is True:
            found = ["proxy"]
        # Where an address is and what kind of network it is on says nothing about what it did,
        # so this is never a verdict
        detail = "context only, no verdict"
        answer: Dict[str, Any] = {
            "status": "found",
            "detail": f"{', '.join(found)}; {detail}" if found else detail,
            **result,
        }
        if flags:
            answer["flags"] = flags
        return answer

    return BASE_URLS["ip2locationio"], {"ip": value, "format": "json"}, parse


# ---------------------------------------------------------------------- MISP (your own instance)


def _misp(base: str, indicator_type: str, value: str):
    def parse(body: Dict[str, Any]) -> Dict[str, Any]:
        listed = body["response"]["Attribute"]
        if not isinstance(listed, list):
            raise TypeError("Attribute is not a list")
        attributes = [a for a in listed if isinstance(a, dict) and not a.get("deleted")]
        if not attributes:
            return {"status": "not_found", "detail": "your MISP has no attribute with this value"}
        flagged = [a for a in attributes if a.get("to_ids") in (True, 1, "1")]
        events: Dict[str, Dict[str, Any]] = {}
        for attribute in attributes:
            event = attribute.get("Event") if isinstance(attribute.get("Event"), dict) else {}
            event_id = str(attribute.get("event_id") or event.get("id") or "")
            if event_id.isdigit() and event_id not in events:
                events[event_id] = {
                    "id": event_id,
                    "info": _text(event.get("info")),
                    "link": f"{base}/events/view/{event_id}",
                }
        stamps = [int(a["timestamp"]) for a in attributes if str(a.get("timestamp") or "").isdigit()]
        result: Dict[str, Any] = {
            "status": "found",
            "attributes": len(attributes),
            "to_ids": len(flagged),
            "types": _texts([a.get("type") for a in attributes]),
            "categories": _texts([a.get("category") for a in attributes]),
            "comments": _texts([a.get("comment") for a in attributes], 3),
            "events": list(events.values())[:LIST_MAX],
            "last_updated": _epoch(max(stamps)) if stamps else None,
        }
        if len(attributes) >= MISP_MAX_ATTRIBUTES:
            result["truncated"] = f"only the first {MISP_MAX_ATTRIBUTES} attributes were read"
        if flagged:
            result.update(verdict="malicious", detail=f"{len(flagged)} attribute(s) flagged for detection (to_ids)")
        else:
            result["detail"] = "present as context only (no attribute is flagged for detection); no verdict"
        return result

    query = {"returnFormat": "json", "value": value, "limit": MISP_MAX_ATTRIBUTES, "page": 1}
    return f"{base}/attributes/restSearch", None, parse, {"json": query}
