"""Exploitation intelligence for CVEs: CISA KEV and FIRST EPSS, from their published bulk feeds.

Wazuh rates a vulnerability by CVSS, which says how bad exploitation would be, not how likely it
is. Two public feeds answer the second question:

- CISA Known Exploited Vulnerabilities (KEV): CVEs with evidence of exploitation in the wild.
- FIRST EPSS: for each published CVE, the probability that exploitation activity is observed in
  the next 30 days, with its percentile among all scored CVEs.

Both feeds are downloaded whole, at most once per refresh interval, and looked up locally, so no
CVE identifier or anything else about the environment is sent to either publisher. The feature
is off unless WAZUH_VULN_INTEL=true. The feed URLs can point at an internal mirror or a local
file (file:// or an absolute path) for sites without internet access.

Priority bands come from exploitation evidence only. They do not weigh asset exposure or
business impact, which the server cannot see:

- act:     listed in KEV
- attend:  not in KEV, EPSS at or above the threshold (default 0.1)
- track:   not in KEV, EPSS below the threshold
- unknown: a feed needed to decide is unavailable, or the CVE has no EPSS score

A missing feed never lowers a band: without KEV, a CVE below the EPSS threshold is unknown, not
track.
"""

import asyncio
import bisect
import gzip
import io
import json
import logging
import os
import re
import time
from array import array
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.request import url2pathname

import httpx

from wazuh_mcp_server import completeness
from wazuh_mcp_server.config import ConfigurationError, env_bool

logger = logging.getLogger(__name__)

DEFAULT_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
DEFAULT_EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
DEFAULT_EPSS_THRESHOLD = 0.1
DEFAULT_REFRESH_HOURS = 24
# After a failed download, wait this long before trying again instead of retrying on every call
RETRY_AFTER_FAILURE_SECONDS = 900
# Bounds on what a download may be. Current sizes: KEV about 2 MB, EPSS about 3 MB compressed.
MAX_DOWNLOAD_BYTES = 64 * 1024 * 1024
MAX_DECOMPRESSED_BYTES = 256 * 1024 * 1024
DOWNLOAD_TIMEOUT_SECONDS = 120

_CVE = re.compile(r"^CVE-(\d{4})-(\d{4,9})$")


def cve_key(cve_id: Any) -> Optional[int]:
    """CVE-2021-44228 -> 2021000044228; None for anything that is not a CVE id."""
    match = _CVE.match(str(cve_id or "").strip().upper())
    if not match:
        return None
    return int(match.group(1)) * 1_000_000_000 + int(match.group(2))


class FeedError(Exception):
    """A feed could not be downloaded or parsed."""


@dataclass
class EpssTable:
    """EPSS scores in sorted parallel arrays: about 7 MB for 430,000 CVEs."""

    keys: array
    scores: array
    percentiles: array
    model_version: Optional[str]
    score_date: Optional[str]

    def get(self, cve_id: str) -> Optional[Tuple[float, float]]:
        key = cve_key(cve_id)
        if key is None:
            return None
        i = bisect.bisect_left(self.keys, key)
        if i < len(self.keys) and self.keys[i] == key:
            return round(self.scores[i], 5), round(self.percentiles[i], 5)
        return None

    def __len__(self) -> int:
        return len(self.keys)


def parse_epss(raw: bytes) -> EpssTable:
    """Parse the EPSS daily CSV (gzip or plain): a '#model_version:...,score_date:...' line,
    a 'cve,epss,percentile' header, then one row per CVE.

    Rows stream straight into typed arrays, so parsing the 430,000-row file peaks at tens of
    megabytes rather than the hundreds a list of tuples would take.
    """
    if raw[:2] == b"\x1f\x8b":
        stream: Any = gzip.GzipFile(fileobj=io.BytesIO(raw))
    else:
        stream = io.BytesIO(raw)
    keys, scores, percentiles = array("q"), array("f"), array("f")
    model_version = score_date = None
    header_seen = False
    consumed = 0
    try:
        with io.TextIOWrapper(stream, encoding="utf-8") as text:
            for line in text:
                consumed += len(line)
                if consumed > MAX_DECOMPRESSED_BYTES:
                    raise FeedError("EPSS file is larger than expected after decompression")
                line = line.strip()
                if not line:
                    continue
                if line.startswith("#"):
                    for part in line.lstrip("#").split(","):
                        name, _, value = part.partition(":")
                        if name.strip() == "model_version":
                            model_version = value.strip()
                        elif name.strip() == "score_date":
                            score_date = value.strip()
                    continue
                if not header_seen:
                    if line.lower().replace(" ", "") != "cve,epss,percentile":
                        raise FeedError(f"EPSS file has an unexpected header: {line[:80]!r}")
                    header_seen = True
                    continue
                cve, _, rest = line.partition(",")
                score_text, _, pct_text = rest.partition(",")
                key = cve_key(cve)
                try:
                    score, pct = float(score_text), float(pct_text)
                except ValueError:
                    continue
                if key is None or not (0.0 <= score <= 1.0) or not (0.0 <= pct <= 1.0):
                    continue
                keys.append(key)
                scores.append(score)
                percentiles.append(pct)
    except (OSError, EOFError, UnicodeDecodeError) as e:
        raise FeedError(f"EPSS file could not be read: {e}") from e
    if not header_seen or not keys:
        raise FeedError("EPSS file holds no scores")
    # The file is ordered by CVE string, which is not numeric order (CVE-2021-1000 sorts
    # before CVE-2021-999), so sort by key for the binary search.
    if any(keys[i] > keys[i + 1] for i in range(len(keys) - 1)):
        order = sorted(range(len(keys)), key=keys.__getitem__)
        keys = array("q", (keys[i] for i in order))
        scores = array("f", (scores[i] for i in order))
        percentiles = array("f", (percentiles[i] for i in order))
    return EpssTable(
        keys=keys, scores=scores, percentiles=percentiles, model_version=model_version, score_date=score_date
    )


@dataclass
class KevCatalog:
    entries: Dict[str, Dict[str, Any]]
    catalog_version: Optional[str]
    date_released: Optional[str]

    def get(self, cve_id: str) -> Optional[Dict[str, Any]]:
        return self.entries.get(str(cve_id or "").strip().upper())

    def __len__(self) -> int:
        return len(self.entries)


def parse_kev(raw: bytes) -> KevCatalog:
    """Parse the CISA KEV JSON catalog, keeping the fields an analyst acts on."""
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as e:
        raise FeedError(f"KEV file is not valid JSON: {e}") from e
    vulns = doc.get("vulnerabilities") if isinstance(doc, dict) else None
    if not isinstance(vulns, list) or not vulns:
        raise FeedError("KEV file holds no vulnerabilities")
    entries: Dict[str, Dict[str, Any]] = {}
    for v in vulns:
        if not isinstance(v, dict):
            continue
        cve = str(v.get("cveID") or "").strip().upper()
        if cve_key(cve) is None:
            continue
        entries[cve] = {
            "vulnerability_name": v.get("vulnerabilityName"),
            "date_added": v.get("dateAdded"),
            "due_date": v.get("dueDate"),
            "known_ransomware_campaign_use": v.get("knownRansomwareCampaignUse"),
        }
    if not entries:
        raise FeedError("KEV file holds no CVE entries")
    return KevCatalog(entries=entries, catalog_version=doc.get("catalogVersion"), date_released=doc.get("dateReleased"))


class _Feed:
    """One downloaded feed: the parsed data, when it was loaded, and the last failure."""

    def __init__(self, name: str, url: str, parser):
        self.name = name
        self.url = url
        self.parser = parser
        self.data: Any = None
        self.loaded_at: Optional[float] = None
        self.last_error: Optional[str] = None
        self.next_attempt: float = 0.0

    def status(self, refresh_seconds: float) -> Dict[str, Any]:
        age = None if self.loaded_at is None else int(time.time() - self.loaded_at)
        status: Dict[str, Any] = {
            "source": self.url,
            "available": self.data is not None,
            "entries": len(self.data) if self.data is not None else 0,
            "downloaded_at": (
                datetime.fromtimestamp(self.loaded_at, timezone.utc).isoformat() if self.loaded_at else None
            ),
            "stale": age is not None and age > refresh_seconds,
        }
        if self.last_error:
            status["last_error"] = self.last_error
        return status


class VulnIntel:
    """KEV and EPSS lookups backed by periodically downloaded feeds."""

    def __init__(
        self,
        enabled: bool = False,
        kev_url: str = DEFAULT_KEV_URL,
        epss_url: str = DEFAULT_EPSS_URL,
        epss_threshold: float = DEFAULT_EPSS_THRESHOLD,
        refresh_hours: int = DEFAULT_REFRESH_HOURS,
        verify_ssl: bool = True,
    ):
        self.enabled = enabled
        self.epss_threshold = epss_threshold
        self.refresh_seconds = refresh_hours * 3600
        self.verify_ssl = verify_ssl
        self._kev = _Feed("KEV", kev_url, parse_kev)
        self._epss = _Feed("EPSS", epss_url, parse_epss)
        self._lock = asyncio.Lock()

    @classmethod
    def from_env(cls) -> "VulnIntel":
        threshold_raw = os.getenv("WAZUH_VULN_EPSS_THRESHOLD", str(DEFAULT_EPSS_THRESHOLD)).strip()
        try:
            threshold = float(threshold_raw)
        except ValueError:
            threshold = -1.0
        if not 0.0 < threshold <= 1.0:
            raise ConfigurationError(
                f"WAZUH_VULN_EPSS_THRESHOLD must be a number above 0 and at most 1, got '{threshold_raw}'"
            )
        refresh_raw = os.getenv("WAZUH_VULN_INTEL_REFRESH_HOURS", str(DEFAULT_REFRESH_HOURS)).strip()
        if not refresh_raw.isdigit() or not 1 <= int(refresh_raw) <= 720:
            raise ConfigurationError(
                f"WAZUH_VULN_INTEL_REFRESH_HOURS must be a whole number from 1 to 720, got '{refresh_raw}'"
            )
        return cls(
            enabled=env_bool("WAZUH_VULN_INTEL", False),
            kev_url=os.getenv("WAZUH_VULN_KEV_URL", "").strip() or DEFAULT_KEV_URL,
            epss_url=os.getenv("WAZUH_VULN_EPSS_URL", "").strip() or DEFAULT_EPSS_URL,
            epss_threshold=threshold,
            refresh_hours=int(refresh_raw),
            verify_ssl=env_bool("WAZUH_VULN_INTEL_VERIFY_SSL", True),
        )

    # ------------------------------------------------------------------ loading

    async def _download(self, url: str) -> bytes:
        if url.startswith("file://") or url.startswith("/") or os.path.isabs(url):
            # url2pathname decodes %20 and, on Windows, turns /C:/dir into C:\dir
            path = url2pathname(url[len("file://") :]) if url.startswith("file://") else url
            return await asyncio.to_thread(_read_local, path)
        if not url.startswith("https://") and not url.startswith("http://"):
            raise FeedError(f"unsupported feed URL {url!r}: use https://, http://, file:// or an absolute path")
        async with httpx.AsyncClient(
            timeout=DOWNLOAD_TIMEOUT_SECONDS, follow_redirects=True, verify=self.verify_ssl
        ) as client:
            async with client.stream("GET", url, headers={"User-Agent": "wazuh-mcp-server"}) as response:
                if response.status_code != 200:
                    raise FeedError(f"HTTP {response.status_code} from {response.url.host}")
                chunks: List[bytes] = []
                size = 0
                async for chunk in response.aiter_bytes():
                    size += len(chunk)
                    if size > MAX_DOWNLOAD_BYTES:
                        raise FeedError(f"download is larger than {MAX_DOWNLOAD_BYTES // (1024 * 1024)} MB")
                    chunks.append(chunk)
        return b"".join(chunks)

    async def _refresh(self, feed: _Feed) -> None:
        now = time.time()
        fresh = feed.loaded_at is not None and now - feed.loaded_at < self.refresh_seconds
        if fresh or now < feed.next_attempt:
            return
        try:
            raw = await self._download(feed.url)
            data = await asyncio.to_thread(feed.parser, raw)
        except (FeedError, httpx.HTTPError, OSError) as e:
            feed.last_error = f"{type(e).__name__}: {e}" if not isinstance(e, FeedError) else str(e)
            feed.next_attempt = now + RETRY_AFTER_FAILURE_SECONDS
            logger.warning(f"Vulnerability intelligence: {feed.name} feed refresh failed: {feed.last_error}")
            return
        feed.data, feed.loaded_at, feed.last_error, feed.next_attempt = data, time.time(), None, 0.0
        logger.info(f"Vulnerability intelligence: loaded {len(data)} {feed.name} entries from {feed.url}")

    async def ensure_loaded(self) -> None:
        """Load or refresh both feeds as needed, and note any gap in the current tool result."""
        async with self._lock:
            await asyncio.gather(self._refresh(self._kev), self._refresh(self._epss))
        for feed in (self._kev, self._epss):
            if feed.data is None:
                completeness.record(
                    f"vulnerability intelligence ({feed.name})",
                    f"unavailable: {feed.last_error or 'not downloaded yet'}; priorities that need it are 'unknown'",
                )
            elif feed.last_error:
                hours = int((time.time() - (feed.loaded_at or 0)) / 3600)
                completeness.record(
                    f"vulnerability intelligence ({feed.name})",
                    f"using data downloaded {hours} hours ago; the refresh failed: {feed.last_error}",
                )

    # ------------------------------------------------------------------ lookups

    def assess(self, cve_id: Any) -> Dict[str, Any]:
        """KEV entry, EPSS score and priority band for one CVE, from the loaded feeds."""
        cve = str(cve_id or "").strip().upper()
        kev_loaded = self._kev.data is not None
        epss_loaded = self._epss.data is not None
        kev = self._kev.data.get(cve) if kev_loaded else None
        epss = self._epss.data.get(cve) if epss_loaded else None
        result: Dict[str, Any] = {
            # False: checked and not listed. None: the KEV feed is unavailable.
            "kev": kev if kev else (False if kev_loaded else None),
            "epss": {"score": epss[0], "percentile": epss[1]} if epss else None,
        }
        if cve_key(cve) is None:
            result["priority"], result["priority_reason"] = "unknown", "not a CVE identifier"
        elif kev:
            result["priority"] = "act"
            result["priority_reason"] = f"listed in CISA KEV (known exploited), due {kev.get('due_date')}"
        elif epss and epss[0] >= self.epss_threshold:
            result["priority"] = "attend"
            result["priority_reason"] = (
                f"EPSS {epss[0]:.3f} (percentile {epss[1]:.3f}) is at or above {self.epss_threshold}"
                + ("" if kev_loaded else "; KEV unavailable")
            )
        elif epss and kev_loaded:
            result["priority"] = "track"
            result["priority_reason"] = f"not in KEV; EPSS {epss[0]:.3f} is below {self.epss_threshold}"
        elif not kev_loaded:
            result["priority"], result["priority_reason"] = "unknown", "the KEV feed is unavailable"
        elif not epss_loaded:
            result["priority"], result["priority_reason"] = "unknown", "not in KEV; the EPSS feed is unavailable"
        else:
            result["priority"], result["priority_reason"] = "unknown", "not in KEV; no EPSS score for this CVE"
        return result

    async def assess_many(self, cve_ids: Iterable[Any]) -> Dict[str, Dict[str, Any]]:
        await self.ensure_loaded()
        return {str(c).strip().upper(): self.assess(c) for c in cve_ids if c}

    def status(self) -> Dict[str, Any]:
        kev, epss = self._kev.data, self._epss.data
        return {
            "kev": {
                **self._kev.status(self.refresh_seconds),
                "catalog_version": kev.catalog_version if kev else None,
            },
            "epss": {
                **self._epss.status(self.refresh_seconds),
                "model_version": epss.model_version if epss else None,
                "score_date": epss.score_date if epss else None,
            },
            "epss_threshold": self.epss_threshold,
        }


def _read_local(path: str) -> bytes:
    size = os.path.getsize(path)
    if size > MAX_DOWNLOAD_BYTES:
        raise FeedError(f"{path} is larger than {MAX_DOWNLOAD_BYTES // (1024 * 1024)} MB")
    with open(path, "rb") as f:
        return f.read()


DISABLED_MESSAGE = (
    "Vulnerability intelligence is off. Set WAZUH_VULN_INTEL=true to enable it: the server then "
    "downloads the CISA KEV catalog and the FIRST EPSS scores once a day and looks CVEs up locally "
    "(no CVE ids or other data are sent). For sites without internet access, point "
    "WAZUH_VULN_KEV_URL and WAZUH_VULN_EPSS_URL at an internal mirror or a local file."
)
