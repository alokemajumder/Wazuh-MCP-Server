"""Fleet-wide search of the installed-software inventory (#173).

`get_agent_packages` answers "which version of this package is on this host". This answers the
question a SOC asks across the fleet: which hosts have software matching a name or vendor, in
one Indexer query instead of one Manager request per agent.

The data is the package inventory the Manager writes to the Indexer:

- Wazuh 4.13 and later: `wazuh-states-inventory-packages-<cluster>`, agent fields under `agent`.
  The documents carry no operating system and no scan time, so an OS filter is resolved through
  `wazuh-states-inventory-system-<cluster>` first.
- Wazuh 5.x: the `wazuh-states-inventory-packages` alias, agent fields under `wazuh.agent`, with
  the OS and the time the record last changed (`state.modified_at`).

Every field used is a keyword, so partial matches are case-insensitive wildcard queries.
Versions are returned as recorded and never compared here: version strings do not sort.

A search that finds nothing only means "not installed" on hosts that have an inventory, so the
result also says how many agents in scope have none (agents from the Manager's list that are
absent from the index).

Sources: wazuh/wazuh v4.14.1 `inventory_harvester/indexer/template/` and wazuh-indexer-plugins
v5.0.0 `templates/states/inventory-packages.json`.
"""

import logging
import re
from typing import Any, Dict, List, Optional, Set, Tuple

from wazuh_mcp_server import completeness
from wazuh_mcp_server.api import wcs

logger = logging.getLogger(__name__)

V4_PACKAGES_INDEX = "wazuh-states-inventory-packages-*"
V4_SYSTEM_INDEX = "wazuh-states-inventory-system-*"
GROUPS = ("package", "version", "agent")
# from + size may not pass the index's max_result_window (10,000 by default)
MAX_WINDOW = 10000
# Agents read from GET /agents for the coverage figures, in pages of this size, up to MAX_AGENTS
AGENT_PAGE = 500
MAX_AGENTS = 10000
# Agents without an inventory that are listed by name; the rest are counted
MISSING_LISTED = 25
# Versions listed per package when grouping by package
VERSIONS_PER_PACKAGE = 20
# Above this many distinct agents the cardinality aggregation becomes an estimate
AGENT_PRECISION = 40000
# These agents have never reported, so they are not expected to have an inventory
NEVER_REPORTED = ("never_connected", "pending")
# The Manager's agent list has the platform but not the OS type the indices carry (WCS
# host.os.type: linux, macos, unix, windows), so the type is derived from the platform.
_OS_TYPES = {"windows": "windows", "darwin": "macos"}
_UNIX_PLATFORMS = frozenset({"sunos", "solaris", "aix", "hp-ux", "hpux", "bsd", "freebsd", "openbsd", "netbsd"})

_WILDCARD_SPECIAL = re.compile(r"([\\*?])")


def _contains(field: str, text: str) -> Dict[str, Any]:
    escaped = _WILDCARD_SPECIAL.sub(r"\\\1", text)
    return {"wildcard": {field: {"value": f"*{escaped}*", "case_insensitive": True}}}


def _equals(field: str, text: str) -> Dict[str, Any]:
    return {"term": {field: {"value": text, "case_insensitive": True}}}


def _fields(v5: bool) -> Dict[str, str]:
    agent = "wazuh.agent" if v5 else "agent"
    return {"id": f"{agent}.id", "name": f"{agent}.name", "ip": f"{agent}.host.ip", "os": f"{agent}.host.os"}


def _platform_clause(os_field: str, platform: str) -> Dict[str, Any]:
    """Matches the platform (windows, ubuntu, darwin) or the OS type (windows, linux, macos)."""
    return {
        "bool": {
            "should": [_equals(f"{os_field}.platform", platform), _equals(f"{os_field}.type", platform)],
            "minimum_should_match": 1,
        }
    }


async def _platform_agents_v4(indexer, platform: str) -> List[str]:
    """Agent ids running `platform`, from the 4.x system inventory (the package index has no OS)."""
    body = {
        "size": 0,
        "query": _platform_clause("host.os", platform),
        "aggs": {"agents": {"terms": {"field": "agent.id", "size": MAX_AGENTS}}},
    }
    data = await indexer.search_state_index(V4_SYSTEM_INDEX, body)
    if data is None:
        raise ValueError(
            f"os_platform needs the system inventory index ({V4_SYSTEM_INDEX}), which is not visible to the "
            "Indexer account. Search without os_platform, or grant read access to it."
        )
    agents = (data.get("aggregations") or {}).get("agents") or {}
    if agents.get("sum_other_doc_count"):
        completeness.record("os_platform", f"more than {MAX_AGENTS:,} agents run it; only the first were searched")
    return [str(b.get("key")) for b in agents.get("buckets") or []]


def _group_aggregation(group_by: str, f: Dict[str, str], size: int) -> Dict[str, Any]:
    agents = {"cardinality": {"field": f["id"], "precision_threshold": AGENT_PRECISION}}
    order = [{"_count": "desc"}, {"_key": "asc"}]
    if group_by == "package":
        return {
            "terms": {"field": "package.name", "size": size, "order": order},
            "aggs": {
                "agents": agents,
                "versions": {"terms": {"field": "package.version", "size": VERSIONS_PER_PACKAGE}},
            },
        }
    if group_by == "version":
        return {
            "multi_terms": {
                "terms": [{"field": "package.name"}, {"field": "package.version"}],
                "size": size,
                "order": order,
            },
            "aggs": {"agents": agents},
        }
    return {
        "terms": {"field": f["id"], "size": size, "order": order},
        "aggs": {"name": {"terms": {"field": f["name"], "size": 1}}},
    }


def build_body(
    v5: bool,
    scope: List[Dict[str, Any]],
    package: List[Dict[str, Any]],
    group_by: Optional[str],
    limit: int,
    offset: int,
    coverage: bool,
) -> Dict[str, Any]:
    """The search request. `scope` selects agents, `package` selects packages on them."""
    f = _fields(v5)
    aggs: Dict[str, Any] = {
        "agents": {"cardinality": {"field": f["id"], "precision_threshold": AGENT_PRECISION}},
    }
    if coverage:
        aggs["scope"] = scope_aggregation(v5, scope)
    body: Dict[str, Any] = {
        "query": {"bool": {"filter": scope + package}},
        "track_total_hits": True,
        "aggs": aggs,
    }
    if group_by:
        body["size"] = 0
        # One more than the page, to know whether there are further groups
        aggs["groups"] = _group_aggregation(group_by, f, offset + limit + 1)
        if group_by == "package":
            aggs["group_count"] = {"cardinality": {"field": "package.name", "precision_threshold": AGENT_PRECISION}}
    else:
        body["size"] = limit
        body["from"] = offset
        body["sort"] = [
            {"package.name": "asc"},
            {f["id"]: "asc"},
            {"package.version": {"order": "asc", "missing": "_last"}},
            {"package.architecture": {"order": "asc", "missing": "_last"}},
        ]
        body["_source"] = ["package", "state.modified_at", f["id"], f["name"], f["ip"], f["os"]]
    return body


def _get(doc: Any, dotted: str) -> Any:
    for part in dotted.split("."):
        if not isinstance(doc, dict):
            return None
        doc = doc.get(part)
    return doc


def _row(source: Dict[str, Any], f: Dict[str, str]) -> Dict[str, Any]:
    package = source.get("package") or {}
    row: Dict[str, Any] = {
        "agent_id": _get(source, f["id"]),
        "agent_name": _get(source, f["name"]),
        "agent_ip": _get(source, f["ip"]),
        "package_name": package.get("name"),
        "version": package.get("version"),
        "architecture": package.get("architecture"),
        "vendor": package.get("vendor"),
        "format": package.get("type"),
        "install_time": package.get("installed"),
    }
    os_info = _get(source, f["os"])
    if isinstance(os_info, dict) and (os_info.get("name") or os_info.get("platform")):
        row["os"] = " ".join(
            str(v) for v in (os_info.get("name") or os_info.get("platform"), os_info.get("version")) if v
        )
    modified = _get(source, "state.modified_at")
    if modified:
        row["inventory_scan_time"] = modified
    return {k: v for k, v in row.items() if v is not None}


def _groups(group_by: str, buckets: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    for bucket in buckets:
        key = bucket.get("key")
        count = bucket.get("doc_count", 0)
        if group_by == "package":
            versions = (bucket.get("versions") or {}).get("buckets") or []
            row = {
                "package_name": key,
                "installations": count,
                "agents": (bucket.get("agents") or {}).get("value"),
                "versions": {str(v.get("key")): v.get("doc_count", 0) for v in versions},
            }
            if (bucket.get("versions") or {}).get("sum_other_doc_count"):
                row["versions_not_listed"] = True
        elif group_by == "version":
            name, version = (list(key) + [None, None])[:2] if isinstance(key, list) else (key, None)
            row = {
                "package_name": name,
                "version": version,
                "installations": count,
                "agents": (bucket.get("agents") or {}).get("value"),
            }
        else:
            names = (bucket.get("name") or {}).get("buckets") or []
            row = {"agent_id": key, "agent_name": names[0].get("key") if names else None, "matches": count}
        rows.append(row)
    return rows


def _on_platform(agent: Dict[str, Any], wanted: str) -> bool:
    """Whether a Manager agent record matches os_platform the way the search does: platform or OS type."""
    platform = str((agent.get("os") or {}).get("platform") or "").lower()
    if not platform:
        return False
    os_type = _OS_TYPES.get(platform) or ("unix" if platform in _UNIX_PLATFORMS else "linux")
    return wanted in (platform, os_type)


async def _manager_agents(client, agent_id: Optional[str]) -> List[Dict[str, Any]]:
    select = await client._agent_select("id,name,status,version,os.name,os.platform")
    agents: List[Dict[str, Any]] = []
    total = None
    offset = 0
    while offset < MAX_AGENTS:
        params: Dict[str, Any] = {"limit": AGENT_PAGE, "offset": offset, "select": select}
        if agent_id:
            params["agents_list"] = agent_id
        data = (await client._request("GET", "/agents", params=params)).get("data") or {}
        page = data.get("affected_items") or []
        total = data.get("total_affected_items", len(page))
        agents.extend(page)
        offset += len(page)
        if not page or offset >= total:
            break
    if total is not None and total > len(agents):
        completeness.record("inventory coverage", f"compared the first {len(agents):,} of {total:,} agents")
    return agents


async def _coverage(
    client,
    with_inventory: Set[str],
    truncated: bool,
    agent_id: Optional[str],
    os_platform: Optional[str],
    platform_agents: Optional[Set[str]] = None,
) -> Dict[str, Any]:
    """How many agents in scope have a package inventory, and which do not.

    platform_agents are the agents the system inventory puts on os_platform (4.x); an agent
    with no inventory of any kind is only known to the Manager, so its record is matched too.
    """
    coverage: Dict[str, Any] = {"agents_with_inventory": len(with_inventory)}
    if truncated:
        completeness.record(
            "inventory coverage", f"more than {MAX_AGENTS:,} agents have an inventory; coverage is partial"
        )
    try:
        agents = await _manager_agents(client, agent_id)
    except Exception as e:
        completeness.record(
            "inventory coverage",
            f"could not list the agents from the Manager ({type(e).__name__}: {e}), so agents without an "
            "inventory are not known",
        )
        return coverage
    wanted = (os_platform or "").lower()
    expected: Dict[str, Dict[str, Any]] = {}
    for agent in agents:
        aid = str(agent.get("id"))
        if agent.get("status") in NEVER_REPORTED and aid not in with_inventory:
            continue
        if wanted and not (aid in with_inventory or aid in (platform_agents or ()) or _on_platform(agent, wanted)):
            continue
        expected[aid] = agent
    missing = [a for aid, a in expected.items() if aid not in with_inventory]
    coverage["agents_in_scope"] = len(set(expected) | with_inventory)
    coverage["agents_without_inventory"] = len(missing)
    stale = sum(1 for aid, a in expected.items() if aid in with_inventory and a.get("status") == "disconnected")
    if stale:
        coverage["disconnected_agents_with_inventory"] = stale
    if missing:
        coverage["without_inventory"] = [
            {
                "id": str(a.get("id")),
                "name": a.get("name"),
                "status": a.get("status"),
                "version": a.get("version"),
                "os": (a.get("os") or {}).get("name") or (a.get("os") or {}).get("platform"),
            }
            for a in missing[:MISSING_LISTED]
        ]
        if len(missing) > MISSING_LISTED:
            coverage["without_inventory_not_listed"] = len(missing) - MISSING_LISTED
    return coverage


def _interpretation(
    total: int, coverage: Dict[str, Any], scope: Dict[str, Any], what: str = "package", absent: str = "installed"
) -> Optional[str]:
    missing = coverage.get("agents_without_inventory")
    notes: List[str] = []
    if coverage.get("agents_in_scope") == 0:
        asked = ", ".join(f"{k}={v}" for k, v in scope.items()) or "the fleet"
        return (
            f"No agent matches the requested scope ({asked}), so nothing was searched. This is not a statement "
            "about installed software; check the scope values."
        )
    if missing:
        notes.append(
            f"{missing} agent(s) in scope have no {what} inventory (syscollector disabled or not reported yet). "
            f"For them this search says nothing: not found is not the same as not {absent}."
        )
    elif "agents_in_scope" not in coverage:
        notes.append("Agents without an inventory could not be determined; not found may mean not inventoried.")
    stale = coverage.get("disconnected_agents_with_inventory")
    if stale:
        notes.append(f"{stale} agent(s) are disconnected; their inventory is from before they disconnected.")
    if not notes and total == 0:
        notes.append(f"Every agent in scope has a {what} inventory, and none of them has a matching {what}.")
    return " ".join(notes) or None


async def scope_filter(
    indexer, v5: bool, agent_id: Optional[str], os_platform: Optional[str]
) -> Tuple[List[Dict[str, Any]], Optional[Set[str]]]:
    """The clauses that select agents, and on 4.x the agents the system inventory puts on os_platform."""
    f = _fields(v5)
    scope: List[Dict[str, Any]] = []
    platform_agents: Optional[Set[str]] = None
    if agent_id:
        scope.append({"term": {f["id"]: agent_id}})
    if os_platform:
        if v5:
            scope.append(_platform_clause(f["os"], os_platform))
        else:
            platform_agents = set(await _platform_agents_v4(indexer, os_platform))
            scope.append({"terms": {f["id"]: sorted(platform_agents)}})
    return scope, platform_agents


def scope_aggregation(v5: bool, scope: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Agents in scope that have any record in the index, whatever the other filters are."""
    return {
        "global": {},
        "aggs": {
            "in_scope": {
                "filter": {"bool": {"filter": scope}},
                "aggs": {"agents": {"terms": {"field": _fields(v5)["id"], "size": MAX_AGENTS}}},
            }
        },
    }


async def coverage_report(
    client,
    aggs: Dict[str, Any],
    total: int,
    agent_id: Optional[str],
    os_platform: Optional[str],
    platform_agents: Optional[Set[str]],
    what: str = "package",
    absent: str = "installed",
) -> Dict[str, Any]:
    """`coverage`, and `interpretation` when the coverage limits what "not found" means."""
    in_scope = ((aggs.get("scope") or {}).get("in_scope") or {}).get("agents") or {}
    with_inventory = {str(b.get("key")) for b in in_scope.get("buckets") or []}
    report: Dict[str, Any] = {
        "coverage": await _coverage(
            client, with_inventory, bool(in_scope.get("sum_other_doc_count")), agent_id, os_platform, platform_agents
        )
    }
    asked = {k: v for k, v in (("os_platform", os_platform), ("agent_id", agent_id)) if v}
    note = _interpretation(total, report["coverage"], asked, what, absent)
    if note:
        report["interpretation"] = note
    return report


async def search_software(
    client,
    name_contains: Optional[str] = None,
    package_name: Optional[str] = None,
    vendor: Optional[str] = None,
    architecture: Optional[str] = None,
    os_platform: Optional[str] = None,
    agent_id: Optional[str] = None,
    group_by: Optional[str] = None,
    limit: int = 100,
    offset: int = 0,
    coverage: bool = True,
) -> Dict[str, Any]:
    """Search the package inventory of every agent. `client` is a WazuhClient with an Indexer."""
    indexer = client._indexer_client
    v5 = await indexer._is_v5()  # asks the Manager, and the indices while the Manager can't tell
    f = _fields(v5)
    index = wcs.INVENTORY_INDEX["packages"] if v5 else V4_PACKAGES_INDEX

    scope, platform_agents = await scope_filter(indexer, v5, agent_id, os_platform)
    package: List[Dict[str, Any]] = []
    if package_name:
        package.append({"term": {"package.name": package_name}})
    if name_contains:
        package.append(_contains("package.name", name_contains))
    if vendor:
        package.append(_contains("package.vendor", vendor))
    if architecture:
        package.append(_equals("package.architecture", architecture))

    data = await indexer.search_state_index(index, build_body(v5, scope, package, group_by, limit, offset, coverage))
    if data is None:
        raise ValueError(
            f"No package inventory index ({index}) is visible to the Indexer account. Wazuh writes it from 4.13 "
            "on, once syscollector has reported; older 4.x versions keep the inventory on the Manager only, where "
            "get_agent_packages reads it one agent at a time. If the index exists, the account lacks read access."
        )

    aggs = data.get("aggregations") or {}
    hits = data.get("hits") or {}
    total = indexer._total_hits(hits)
    filters = {
        "name_contains": name_contains,
        "package_name": package_name,
        "vendor": vendor,
        "architecture": architecture,
        "os_platform": os_platform,
        "agent_id": agent_id,
    }
    result: Dict[str, Any] = {
        "wazuh_major_version": 5 if v5 else 4,
        "index": index,
        "filters": {k: v for k, v in filters.items() if v},
        "total_matches": total,
        "affected_agents": (aggs.get("agents") or {}).get("value", 0),
        "offset": offset,
    }
    if group_by:
        groups = aggs.get("groups") or {}
        buckets = groups.get("buckets") or []
        page = _groups(group_by, buckets[offset : offset + limit])
        result.update(group_by=group_by, returned=len(page))
        result["has_more"] = len(buckets) > offset + limit or bool(groups.get("sum_other_doc_count") and not page)
        if group_by == "package":
            result["total_groups"] = (aggs.get("group_count") or {}).get("value")
        elif group_by == "version":
            # multi_terms leaves out documents that lack one of the fields
            grouped = sum(b.get("doc_count", 0) for b in buckets) + (groups.get("sum_other_doc_count") or 0)
            if total > grouped:
                result["matches_without_version"] = total - grouped
        elif group_by == "agent":
            result["total_groups"] = result["affected_agents"]
        result["groups"] = page
    else:
        rows = [_row(hit.get("_source") or {}, f) for hit in hits.get("hits") or []]
        result.update(returned=len(rows), has_more=offset + len(rows) < total, packages=rows)

    if coverage:
        result.update(await coverage_report(client, aggs, total, agent_id, os_platform, platform_agents))
    return {"data": result}
