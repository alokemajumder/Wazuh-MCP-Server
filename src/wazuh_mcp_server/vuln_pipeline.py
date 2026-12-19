"""Vulnerability pipeline health: tell "no vulnerabilities" from "nothing is being scanned".

The vulnerability tools read what the Manager's vulnerability scanner wrote to the Indexer. An
empty or thin result looks the same whether the fleet is patched or the pipeline is broken, so
this module checks each stage the data passes through, read-only:

1. The module: enabled, and on 4.x writing to the Indexer (`index-status`); on 5.x ready, with a
   loaded feed (`GET /cluster/{node}/status`, which reports the vulnerability detector).
2. Recent errors and warnings logged by the scanner, the indexer connector or the content updater.
3. The vulnerability index: present, and how many findings it holds.
4. Agent coverage: active agents with no findings, and whether those agents have a package
   inventory the scanner could have used.

Sources: Wazuh 4.14 `vulnerability-detection` reference (enabled, index-status, offline-url),
Wazuh 5.0 API specification (`GET /cluster/{node_id}/status`, modulesd vulnerability-detector)
and the 5.0 vulnerability scanner architecture notes (feed loaded from the Indexer before scans).
"""

import asyncio
import logging
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from wazuh_mcp_server import completeness

logger = logging.getLogger(__name__)

OK, WARNING, FAIL, UNKNOWN = "ok", "warning", "fail", "unknown"
# Agents read from GET /agents, in pages of this size, up to MAX_AGENTS
AGENT_PAGE = 500
MAX_AGENTS = 10000
# On 4.x each agent without findings costs two syscollector reads; check at most this many
MAX_INVENTORY_PROBES = 50
INVENTORY_CONCURRENCY = 5
# Log entries whose tag contains one of these come from the vulnerability pipeline
PIPELINE_LOG_TAGS = ("vulnerability", "indexer-connector", "content-updater", "content_manager", "content-manager")
LOG_WINDOW = timedelta(hours=24)
# 5.x: a feed not refreshed for this long is reported (the default update interval is 60m)
FEED_STALE_AFTER = timedelta(hours=24)

_VERSION = re.compile(r"(\d+)\.(\d+)")


def _check(name: str, status: str, detail: str, **extra: Any) -> Dict[str, Any]:
    return {"check": name, "status": status, "detail": detail, **extra}


def _major(version: Any) -> Optional[int]:
    match = _VERSION.search(str(version or ""))
    return int(match.group(1)) if match else None


def _yes(value: Any) -> Optional[bool]:
    if isinstance(value, bool):
        return value
    text = str(value or "").strip().lower()
    if text in ("yes", "true", "1"):
        return True
    if text in ("no", "false", "0"):
        return False
    return None


def _parse_time(value: Any) -> Optional[datetime]:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00").replace(" ", "T", 1))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


async def _module_check_v4(client) -> List[Dict[str, Any]]:
    try:
        result = await client._request("GET", "/manager/configuration", params={"section": "vulnerability-detection"})
    except Exception as e:
        if getattr(e, "_http_status", None) != 400:
            return [_check("module", UNKNOWN, f"Could not read the vulnerability-detection configuration: {e}")]
        # Wazuh answers 400 when the section is not in ossec.conf; confirm from the whole document
        try:
            full = await client._request("GET", "/manager/configuration")
        except Exception as e2:
            return [_check("module", UNKNOWN, f"Could not read the Manager configuration: {e2}")]
        items = (full.get("data") or {}).get("affected_items") or [{}]
        if "vulnerability-detection" not in (items[0] or {}):
            return [
                _check(
                    "module",
                    FAIL,
                    "The Manager configuration has no <vulnerability-detection> section, so the scanner is not "
                    "configured. Add it to ossec.conf on the master node.",
                )
            ]
        result = full
    items = (result.get("data") or {}).get("affected_items") or [{}]
    section = (items[0] or {}).get("vulnerability-detection") or {}
    enabled = _yes(section.get("enabled"))
    index_status = _yes(section.get("index-status"))
    offline = section.get("offline-url")
    config = {
        k: section.get(k) for k in ("enabled", "index-status", "feed-update-interval", "offline-url") if k in section
    }
    checks = []
    if enabled is False:
        checks.append(
            _check("module", FAIL, "Vulnerability detection is disabled (enabled: no).", configuration=config)
        )
    elif enabled is None:
        checks.append(
            _check("module", UNKNOWN, "The configuration does not say whether it is enabled.", configuration=config)
        )
    else:
        detail = "Vulnerability detection is enabled on the master node."
        if offline:
            detail += f" It uses offline content ({offline}), which is only as current as that file."
        checks.append(_check("module", OK, detail, configuration=config))
    if index_status is False:
        checks.append(
            _check(
                "indexing",
                FAIL,
                "index-status is no: the scanner runs but does not write its findings to the Indexer, so the "
                "vulnerability tools see none. Set <index-status>yes</index-status>.",
            )
        )
    elif index_status is True:
        checks.append(_check("indexing", OK, "Findings are written to the Indexer (index-status: yes)."))
    return checks


async def _module_check_v5(client) -> List[Dict[str, Any]]:
    try:
        node = await client._cluster_node()
        result = await client._request("GET", f"/cluster/{node}/status")
    except Exception as e:
        return [_check("module", UNKNOWN, f"Could not read the node status (GET /cluster/{{node_id}}/status): {e}")]
    items = (result.get("data") or {}).get("affected_items") or [{}]
    modulesd = (items[0] or {}).get("wazuh-manager-modulesd") or {}
    vd = (modulesd.get("modules") or {}).get("vulnerability-detector")
    status_view = {"node": node, "modulesd_running": modulesd.get("running"), "vulnerability_detector": vd}
    if modulesd and modulesd.get("running") is False:
        return [_check("module", FAIL, f"wazuh-manager-modulesd is not running on {node}.", node_status=status_view)]
    if not isinstance(vd, dict):
        return [
            _check(
                "module", UNKNOWN, f"Node {node} did not report the vulnerability detector.", node_status=status_view
            )
        ]
    if vd.get("enabled") is False:
        return [_check("module", FAIL, "Vulnerability detection is disabled.", node_status=status_view)]
    if vd.get("available") is False:
        return [
            _check("module", FAIL, "The vulnerability detector is not available on this node.", node_status=status_view)
        ]
    checks = []
    state = vd.get("status")
    if state == "ready":
        checks.append(
            _check("module", OK, f"The vulnerability detector is enabled and ready on {node}.", node_status=status_view)
        )
    else:
        checks.append(
            _check(
                "module",
                WARNING,
                f"The vulnerability detector is enabled but its status is '{state}', not 'ready'. A fresh install "
                "loads the CVE feed from the Indexer before the first scan, which takes a while.",
                node_status=status_view,
            )
        )
    updated = vd.get("last_successful_update")
    if isinstance(updated, (int, float)):
        if updated <= 0:
            checks.append(
                _check(
                    "feed",
                    FAIL,
                    "The CVE feed has never been loaded, so no agent has been scanned against it. Check the "
                    "content-updater entries in the Manager log and the Wazuh CTI consumer in the Indexer.",
                )
            )
        else:
            when = datetime.fromtimestamp(updated, timezone.utc)
            age = datetime.now(timezone.utc) - when
            stale = age > FEED_STALE_AFTER
            checks.append(
                _check(
                    "feed",
                    WARNING if stale else OK,
                    f"The CVE feed was last updated {when.isoformat()} ({int(age.total_seconds() // 3600)} hours ago)"
                    + ("; it updates every 60 minutes by default." if stale else "."),
                    last_successful_update=when.isoformat(),
                )
            )
    return checks


async def _log_check(client) -> Dict[str, Any]:
    since = datetime.now(timezone.utc) - LOG_WINDOW
    entries: List[Dict[str, Any]] = []
    try:
        for level in ("error", "warning"):
            result = await client._manager_logs({"level": level, "limit": 500, "sort": "-timestamp"})
            for entry in (result.get("data") or {}).get("affected_items") or []:
                tag = str(entry.get("tag") or "").lower()
                if not any(t in tag for t in PIPELINE_LOG_TAGS):
                    continue
                when = _parse_time(entry.get("timestamp"))
                if when is not None and when < since:
                    continue
                entries.append(entry)
    except Exception as e:
        return _check("logs", UNKNOWN, f"Could not read the Manager log: {e}")
    if not entries:
        return _check("logs", OK, "No errors or warnings from the vulnerability scanner in the last 24 hours.")
    errors = [e for e in entries if str(e.get("level")).lower() == "error"]
    distinct: Dict[str, Dict[str, Any]] = {}
    for entry in entries:
        key = f"{entry.get('tag')}|{str(entry.get('description') or '')[:160]}"
        distinct.setdefault(key, entry)
    sample = [
        {k: e.get(k) for k in ("timestamp", "level", "tag")} | {"description": str(e.get("description") or "")[:300]}
        for e in list(distinct.values())[:5]
    ]
    return _check(
        "logs",
        WARNING,
        f"{len(errors)} error(s) and {len(entries) - len(errors)} warning(s) from the vulnerability pipeline in the "
        "last 24 hours (of the newest 500 entries per level).",
        entries=sample,
    )


async def _active_agents(client) -> Dict[str, Any]:
    select = await client._agent_select("id,name,version,os.name,os.platform")
    agents: List[Dict[str, Any]] = []
    total = None
    offset = 0
    while offset < MAX_AGENTS:
        result = await client._request(
            "GET",
            "/agents",
            params={"status": "active", "limit": AGENT_PAGE, "offset": offset, "select": select},
        )
        data = result.get("data") or {}
        page = data.get("affected_items") or []
        total = data.get("total_affected_items", len(page))
        agents.extend(page)
        offset += len(page)
        if not page or offset >= total:
            break
    if total is not None and total > len(agents):
        completeness.record("active agents", f"checked the first {len(agents)} of {total}")
    return {"agents": agents, "total": total if total is not None else len(agents)}


async def _inventory_v4(client, agent_ids: List[str]) -> Dict[str, Dict[str, Any]]:
    """Package count and last syscollector scan for each agent, from the Manager API."""
    semaphore = asyncio.Semaphore(INVENTORY_CONCURRENCY)

    async def probe(agent_id: str) -> Dict[str, Any]:
        async with semaphore:
            try:
                packages = await client._request("GET", f"/syscollector/{agent_id}/packages", params={"limit": 1})
                count = (packages.get("data") or {}).get("total_affected_items", 0)
                scan_time = None
                try:
                    os_info = await client._request("GET", f"/syscollector/{agent_id}/os")
                    items = (os_info.get("data") or {}).get("affected_items") or [{}]
                    scan_time = ((items[0] or {}).get("scan") or {}).get("time")
                except Exception:
                    pass
                return {"packages": count, "inventory_scanned_at": scan_time}
            except Exception as e:
                return {"error": str(e)}

    results = await asyncio.gather(*(probe(a) for a in agent_ids))
    return dict(zip(agent_ids, results))


def _verdict(checks: List[Dict[str, Any]]) -> str:
    statuses = {c["status"] for c in checks}
    if FAIL in statuses:
        return "broken"
    if WARNING in statuses:
        return "degraded"
    if UNKNOWN in statuses:
        return "unknown"
    return "healthy"


async def check_pipeline(client) -> Dict[str, Any]:
    """Run every check and return a verdict, the checks and the agents without findings."""
    indexer = client._indexer_client
    v5 = await client.is_v5()
    checks: List[Dict[str, Any]] = []

    if indexer is None:
        checks.append(
            _check(
                "indexer",
                FAIL,
                "WAZUH_INDEXER_HOST is not set. Vulnerability findings are stored only in the Wazuh Indexer, so the "
                "vulnerability tools cannot read any.",
            )
        )

    checks.extend(await (_module_check_v5(client) if v5 else _module_check_v4(client)))
    checks.append(await _log_check(client))

    findings: Optional[Dict[str, Any]] = None
    if indexer is not None:
        try:
            findings = await indexer.vulnerability_findings_by_agent()
        except Exception as e:
            checks.append(_check("index", UNKNOWN, f"Could not read the vulnerability index: {e}"))
        else:
            if not findings["index_found"]:
                checks.append(
                    _check(
                        "index",
                        FAIL,
                        f"No vulnerability index ({findings['index']}) is visible to the Indexer account. Either the "
                        "scanner has never written findings, or the account lacks read access to it.",
                    )
                )
            elif findings["total"] == 0:
                checks.append(
                    _check(
                        "index",
                        WARNING,
                        f"{findings['index']} exists but holds no findings. That is expected only for a fleet with "
                        "nothing vulnerable, or right after installation.",
                    )
                )
            else:
                checks.append(
                    _check(
                        "index",
                        OK,
                        f"{findings['total']:,} open findings on {len(findings['agents'])} agent(s); the newest was "
                        f"detected {findings.get('newest_detection') or 'at an unknown time'}.",
                    )
                )

    coverage: Dict[str, Any] = {}
    try:
        active = await _active_agents(client)
    except Exception as e:
        checks.append(_check("coverage", UNKNOWN, f"Could not list the active agents: {e}"))
        active = None
    if active is not None and findings is not None:
        with_findings = findings["agents"]
        without = [a for a in active["agents"] if str(a.get("id")) not in with_findings]
        coverage = {
            "active_agents": active["total"],
            "agents_with_findings": len(active["agents"]) - len(without),
            "agents_without_findings": len(without),
        }
        if findings["agents_truncated"]:
            completeness.record("vulnerability index", "more than 10,000 agents have findings; coverage is partial")
        rows: List[Dict[str, Any]] = []
        manager_major = 5 if v5 else 4
        inventory: Dict[str, Dict[str, Any]] = {}
        if without and v5:
            try:
                packages = await indexer.package_inventory_by_agent()
                inventory = {
                    str(a.get("id")): {"packages": packages["agents"].get(str(a.get("id")), 0)} for a in without
                }
            except Exception as e:
                checks.append(_check("inventory", UNKNOWN, f"Could not read the package inventory index: {e}"))
        elif without:
            probed = [str(a.get("id")) for a in without[:MAX_INVENTORY_PROBES]]
            inventory = await _inventory_v4(client, probed)
            if len(without) > MAX_INVENTORY_PROBES:
                completeness.record(
                    "package inventory", f"checked {MAX_INVENTORY_PROBES} of {len(without)} agents without findings"
                )
        no_inventory = 0
        for agent in without:
            aid = str(agent.get("id"))
            row = {
                "id": aid,
                "name": agent.get("name"),
                "version": agent.get("version"),
                "os": (agent.get("os") or {}).get("name") or (agent.get("os") or {}).get("platform"),
            }
            inv = inventory.get(aid)
            agent_major = _major(agent.get("version"))
            if v5 and agent_major is not None and agent_major < manager_major:
                row["reason"] = (
                    f"agent runs {agent.get('version')}; agents older than 5.0 send no inventory to a 5.x Manager, "
                    "so they are never scanned"
                )
                no_inventory += 1
            elif inv is None:
                row["reason"] = "inventory not checked"
            elif "error" in inv:
                row["reason"] = f"inventory could not be read: {inv['error']}"
            elif not inv.get("packages"):
                row["reason"] = (
                    "no package inventory: syscollector is disabled or has not reported, so the scanner has nothing "
                    "to evaluate"
                )
                no_inventory += 1
            else:
                row.update({k: v for k, v in inv.items() if v is not None})
                row["reason"] = (
                    "has a package inventory but no findings: nothing vulnerable was found, or the OS is not one "
                    "Wazuh evaluates"
                )
            rows.append(row)
        coverage["agents_without_inventory"] = no_inventory
        coverage["agents"] = rows[:100]
        if len(rows) > 100:
            coverage["agents_not_listed"] = len(rows) - 100
        if no_inventory:
            checks.append(
                _check(
                    "coverage",
                    WARNING,
                    f"{no_inventory} of {active['total']} active agent(s) cannot be scanned: they have no package "
                    "inventory. Their zero findings mean not scanned, not clean.",
                )
            )
        elif without:
            checks.append(
                _check(
                    "coverage",
                    OK,
                    f"{len(without)} active agent(s) have no findings; those checked have a package inventory.",
                )
            )
        else:
            checks.append(_check("coverage", OK, "Every active agent has findings in the index."))

    verdict = _verdict(checks)
    total = findings["total"] if findings else None
    if verdict == "healthy":
        meaning = "The pipeline checks passed, so the findings (or their absence) reflect the scanned inventory."
    else:
        meaning = (
            "Do not read zero or few findings as 'not vulnerable': the checks marked fail, warning or unknown "
            "mean some hosts may not be scanned or indexed."
        )
    return {
        "data": {
            "verdict": verdict,
            "wazuh_major_version": 5 if v5 else 4,
            "total_findings": total,
            "interpretation": meaning,
            "checks": checks,
            "coverage": coverage,
        }
    }
