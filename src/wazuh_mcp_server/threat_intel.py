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
AlienVault OTX DirectConnect API v1, and the NetAPI compromised check. Each is called over HTTPS
with its own key (NetAPI has none); results are cached (WAZUH_THREAT_INTEL_CACHE_HOURS) to spare
free-tier quotas.
"""

import asyncio
import base64
import ipaddress
import logging
import os
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote, urlsplit, urlunsplit

import httpx

from wazuh_mcp_server.config import _FALSE_TOKENS, _TRUE_TOKENS, ConfigurationError

logger = logging.getLogger(__name__)
audit_logger = logging.getLogger("wazuh_mcp_server.audit")

PROVIDERS = ("virustotal", "abuseipdb", "greynoise", "otx", "netapi")
KEY_VARS = {
    "virustotal": "VIRUSTOTAL_API_KEY",
    "abuseipdb": "ABUSEIPDB_API_KEY",
    "greynoise": "GREYNOISE_API_KEY",
    "otx": "OTX_API_KEY",
}
# GreyNoise and OTX answer without a key (GreyNoise Community a few lookups a day); a key raises the
# limits. The NetAPI check takes no key at all.
KEY_OPTIONAL = frozenset({"greynoise", "otx", "netapi"})
BASE_URLS = {
    "virustotal": "https://www.virustotal.com/api/v3",
    "abuseipdb": "https://api.abuseipdb.com/api/v2",
    "greynoise": "https://api.greynoise.io/v3",
    "otx": "https://otx.alienvault.com/api/v1",
    "netapi": "https://netapi.com/api-json/",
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

VERDICT_ORDER = ("malicious", "suspicious", "no_detections")


@dataclass
class ThreatIntel:
    enabled: bool = False
    providers: List[str] = field(default_factory=lambda: ["virustotal"])
    keys: Dict[str, str] = field(default_factory=dict)
    cache_hours: int = DEFAULT_CACHE_HOURS
    internal_suffixes: Tuple[str, ...] = DEFAULT_INTERNAL_SUFFIXES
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
            missing = [KEY_VARS[p] for p in providers if p not in keys and p not in KEY_OPTIONAL]
            if missing:
                raise ConfigurationError(
                    f"WAZUH_THREAT_INTEL is on but {', '.join(missing)} is not set for the listed provider(s)"
                )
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
        )

    # ------------------------------------------------------------------ what may be sent

    def _internal_name(self, host: str) -> bool:
        host = host.lower().rstrip(".")
        if "." not in host:
            return True
        return any(host == s or host.endswith("." + s) for s in self.internal_suffixes)

    def _host_refusal(self, host: str) -> Optional[str]:
        try:
            ip = ipaddress.ip_address(host.strip("[]"))
        except ValueError:
            if self._internal_name(host):
                return f"{host} is a single-label or internal name"
            return None
        if not ip.is_global:
            return f"{ip} is not a public address (private, loopback, link-local or reserved)"
        return None

    def prepare(self, indicator_type: str, indicator: str) -> Tuple[Optional[str], Optional[str]]:
        """(value to send, None) or (None, why it is never sent)."""
        if indicator_type == "hash":
            return indicator.lower(), None
        if indicator_type == "ip":
            refusal = self._host_refusal(indicator)
            return (None, refusal) if refusal else (str(ipaddress.ip_address(indicator)), None)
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
        }[provider]
        request = handler(indicator_type, value)
        if request is None:
            return {"status": "not_supported", "detail": f"{provider} does not look up {indicator_type} indicators"}
        key = (provider, indicator_type, value)
        cached = self._cache.get(key)
        if cached and time.time() - cached[0] < self.cache_hours * 3600:
            return {**cached[1], "cached": True}
        url, params, parse = request
        headers = _auth_headers(provider, self.keys.get(provider))
        audit_logger.info(f"Threat intel lookup: provider={provider} type={indicator_type} indicator={value}")
        try:
            async with httpx.AsyncClient(timeout=REQUEST_TIMEOUT, follow_redirects=False) as client:
                response = await client.get(url, params=params, headers=headers)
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
    name = {"virustotal": "x-apikey", "abuseipdb": "Key", "greynoise": "key", "otx": "X-OTX-API-KEY"}[provider]
    headers[name] = key
    return headers


def _status_result(provider: str, response: httpx.Response) -> Optional[Dict[str, Any]]:
    """Results that the HTTP status alone decides (not found, quota, auth), or None."""
    status = response.status_code
    if status == 404 and provider in ("virustotal", "greynoise", "otx"):
        return {"status": "not_found", "detail": f"{provider} has no record of this indicator"}
    if status == 429:
        return {"status": "rate_limited", "detail": f"{provider} quota exhausted; try later"}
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
