"""Fleet-wide search of the process inventory (#221).

`get_agent_processes` lists the processes of one agent. "Which hosts run w3wp.exe?" asked that
way costs one Manager request per agent and returns every inventory to be filtered by the
caller. This asks the process inventory index once, for all agents.

The data is the syscollector process inventory the Manager writes to the Indexer:
`wazuh-states-inventory-processes-<cluster>` on Wazuh 4.13 and later, and the
`wazuh-states-inventory-processes` alias on 5.x. The fields are the same on both except for
the agent's (`agent.*` on 4.x, `wazuh.agent.*` on 5.x); the documents hold no user. The scope,
OS filter and coverage report are shared with the package search (software_inventory).

It is an inventory, not a live process list: a process started since the last scan is not in
it, and one that has exited may still be.

Sources: wazuh/wazuh v4.14.1 `inventory_harvester/indexer/template/` and wazuh-indexer-plugins
v5.0.0 `templates/states/inventory-processes.json`.
"""

from typing import Any, Dict, List, Optional

from wazuh_mcp_server import software_inventory as inventory
from wazuh_mcp_server.api import wcs

V4_PROCESSES_INDEX = "wazuh-states-inventory-processes-*"
GROUPS = ("process", "agent")
MAX_WINDOW = inventory.MAX_WINDOW
# Agents listed per process name when grouping by process
AGENTS_PER_PROCESS = 50
# A command line can be very long; the record keeps this much of it
COMMAND_LINE_MAX = 500


def build_body(
    v5: bool,
    scope: List[Dict[str, Any]],
    match: List[Dict[str, Any]],
    group_by: Optional[str],
    limit: int,
    offset: int,
    coverage: bool,
) -> Dict[str, Any]:
    """The search request. `scope` selects agents, `match` selects processes on them."""
    f = inventory._fields(v5)
    agents = {"cardinality": {"field": f["id"], "precision_threshold": inventory.AGENT_PRECISION}}
    aggs: Dict[str, Any] = {"agents": agents}
    if coverage:
        aggs["scope"] = inventory.scope_aggregation(v5, scope)
    body: Dict[str, Any] = {"query": {"bool": {"filter": scope + match}}, "track_total_hits": True, "aggs": aggs}
    if group_by:
        body["size"] = 0
        order = [{"_count": "desc"}, {"_key": "asc"}]
        size = offset + limit + 1  # one more than the page, to know whether there are further groups
        if group_by == "process":
            aggs["groups"] = {
                "terms": {"field": "process.name", "size": size, "order": order},
                "aggs": {
                    "agents": agents,
                    "agent_names": {"terms": {"field": f["name"], "size": AGENTS_PER_PROCESS}},
                },
            }
            aggs["group_count"] = {
                "cardinality": {"field": "process.name", "precision_threshold": inventory.AGENT_PRECISION}
            }
        else:
            aggs["groups"] = {
                "terms": {"field": f["id"], "size": size, "order": order},
                "aggs": {"name": {"terms": {"field": f["name"], "size": 1}}},
            }
    else:
        body["size"] = limit
        body["from"] = offset
        body["sort"] = [
            {"process.name": {"order": "asc", "missing": "_last"}},
            {f["id"]: "asc"},
            {"process.pid": {"order": "asc", "missing": "_last"}},
        ]
        body["_source"] = ["process", "state.modified_at", f["id"], f["name"], f["ip"], f["os"]]
    return body


def _row(source: Dict[str, Any], f: Dict[str, str]) -> Dict[str, Any]:
    process = source.get("process") or {}
    command_line = process.get("command_line")
    if isinstance(command_line, str) and len(command_line) > COMMAND_LINE_MAX:
        command_line = command_line[:COMMAND_LINE_MAX] + "..."
    row: Dict[str, Any] = {
        "agent_id": inventory._get(source, f["id"]),
        "agent_name": inventory._get(source, f["name"]),
        "agent_ip": inventory._get(source, f["ip"]),
        "name": process.get("name"),
        "pid": process.get("pid"),
        "ppid": (process.get("parent") or {}).get("pid"),
        "command_line": command_line,
        "state": process.get("state"),
        "start_time": process.get("start"),
    }
    os_info = inventory._get(source, f["os"])
    if isinstance(os_info, dict) and (os_info.get("name") or os_info.get("platform")):
        parts = (os_info.get("name") or os_info.get("platform"), os_info.get("version"))
        row["os"] = " ".join(str(v) for v in parts if v)
    modified = inventory._get(source, "state.modified_at")
    if modified:
        row["inventory_scan_time"] = modified
    return {k: v for k, v in row.items() if v is not None}


def _groups(group_by: str, buckets: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    for bucket in buckets:
        if group_by == "process":
            names = bucket.get("agent_names") or {}
            row = {
                "name": bucket.get("key"),
                "instances": bucket.get("doc_count", 0),
                "agents": (bucket.get("agents") or {}).get("value"),
                "agent_names": [b.get("key") for b in names.get("buckets") or []],
            }
            if names.get("sum_other_doc_count"):
                row["agent_names_not_listed"] = True
        else:
            names = (bucket.get("name") or {}).get("buckets") or []
            row = {
                "agent_id": bucket.get("key"),
                "agent_name": names[0].get("key") if names else None,
                "matches": bucket.get("doc_count", 0),
            }
        rows.append(row)
    return rows


async def search_processes(
    client,
    name: Optional[str] = None,
    name_contains: Optional[str] = None,
    command_line_contains: Optional[str] = None,
    os_platform: Optional[str] = None,
    agent_id: Optional[str] = None,
    group_by: Optional[str] = None,
    limit: int = 100,
    offset: int = 0,
    coverage: bool = True,
) -> Dict[str, Any]:
    """Search the process inventory of every agent. `client` is a WazuhClient with an Indexer."""
    indexer = client._indexer_client
    v5 = await indexer._is_v5()  # asks the Manager, and the indices while the Manager can't tell
    f = inventory._fields(v5)
    index = wcs.INVENTORY_INDEX["processes"] if v5 else V4_PROCESSES_INDEX

    scope, platform_agents = await inventory.scope_filter(indexer, v5, agent_id, os_platform)
    match: List[Dict[str, Any]] = []
    if name:
        match.append({"term": {"process.name": name}})
    if name_contains:
        match.append(inventory._contains("process.name", name_contains))
    if command_line_contains:
        match.append(inventory._contains("process.command_line", command_line_contains))

    data = await indexer.search_state_index(index, build_body(v5, scope, match, group_by, limit, offset, coverage))
    if data is None:
        raise ValueError(
            f"No process inventory index ({index}) is visible to the Indexer account. Wazuh writes it from 4.13 "
            "on, once syscollector has reported; older 4.x versions keep the inventory on the Manager only, where "
            "get_agent_processes reads it one agent at a time. If the index exists, the account lacks read access."
        )

    aggs = data.get("aggregations") or {}
    hits = data.get("hits") or {}
    total = indexer._total_hits(hits)
    filters = {
        "name": name,
        "name_contains": name_contains,
        "command_line_contains": command_line_contains,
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
        result["has_more"] = len(buckets) > offset + limit
        if group_by == "process":
            result["total_groups"] = (aggs.get("group_count") or {}).get("value")
        else:
            result["total_groups"] = result["affected_agents"]
        result["groups"] = page
    else:
        rows = [_row(hit.get("_source") or {}, f) for hit in hits.get("hits") or []]
        result.update(returned=len(rows), has_more=offset + len(rows) < total, processes=rows)

    if coverage:
        result.update(
            await inventory.coverage_report(
                client, aggs, total, agent_id, os_platform, platform_agents, what="process", absent="running"
            )
        )
    return {"data": result}
