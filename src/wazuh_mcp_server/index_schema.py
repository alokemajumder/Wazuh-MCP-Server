"""Check the Indexer mappings against the fields the server filters and aggregates on.

A term query or aggregation on a field an index does not map returns zero hits or no buckets,
not an error. After a renamed index template, a custom index pattern, a partial upgrade or a
mapping conflict, the tools then report "nothing found" for data that exists. This module asks
the Indexer (`GET <pattern>/_field_caps`) about each field the tools rely on, so an operator can
see the problem before an analyst trusts an empty result.

Each search also runs the same check when its result comes back empty (see
WazuhIndexerClient._note_unmapped), so a tool result names an unmapped field itself.
"""

from typing import Any, Dict, List, Tuple

from wazuh_mcp_server.api import wcs
from wazuh_mcp_server.api.wazuh_indexer import ALERTS_INDEX, VULNERABILITY_INDEX, classify_field

FILTER, AGGREGATE = "filter", "aggregate"

# (name, index pattern, required, {field: how the tools use it}). Every field here is one the
# query code in api/wazuh_indexer.py uses; tests/integration/test_index_schema.py checks that.
FAMILIES_V4: List[Tuple[str, str, bool, Dict[str, str]]] = [
    (
        "alerts",
        ALERTS_INDEX,
        True,
        {
            "timestamp": FILTER,
            "agent.id": AGGREGATE,
            "agent.name": AGGREGATE,
            "rule.id": AGGREGATE,
            "rule.level": AGGREGATE,
            "rule.groups": FILTER,
            "data.srcip": FILTER,
            "data.dstip": FILTER,
            "syscheck.path": FILTER,
            "syscheck.event": FILTER,
        },
    ),
    (
        "vulnerabilities",
        VULNERABILITY_INDEX,
        True,
        {
            "agent.id": AGGREGATE,
            "agent.name": AGGREGATE,
            "vulnerability.id": AGGREGATE,
            "vulnerability.severity": AGGREGATE,
            "vulnerability.score.base": AGGREGATE,
            "vulnerability.detected_at": FILTER,
            "package.name": AGGREGATE,
        },
    ),
]

FAMILIES_V5: List[Tuple[str, str, bool, Dict[str, str]]] = [
    (
        "findings",
        wcs.FINDINGS_INDEX,
        True,
        {
            wcs.TIMESTAMP: FILTER,
            wcs.AGENT_ID: AGGREGATE,
            wcs.AGENT_NAME: AGGREGATE,
            wcs.RULE_ID: AGGREGATE,
            wcs.RULE_LEVEL: AGGREGATE,
            "wazuh.rule.tags": FILTER,
            "wazuh.rule.category": FILTER,
            "source.ip": FILTER,
            "destination.ip": FILTER,
        },
    ),
    (
        "vulnerabilities",
        wcs.VULNERABILITY_INDEX,
        True,
        {
            wcs.AGENT_ID: AGGREGATE,
            wcs.AGENT_NAME: AGGREGATE,
            "vulnerability.id": AGGREGATE,
            "vulnerability.severity": AGGREGATE,
            "vulnerability.score.base": AGGREGATE,
            "vulnerability.detected_at": FILTER,
            "package.name": AGGREGATE,
        },
    ),
    ("inventory packages", wcs.INVENTORY_INDEX["packages"], True, {wcs.AGENT_ID: FILTER, "package.name": FILTER}),
    ("inventory processes", wcs.INVENTORY_INDEX["processes"], True, {wcs.AGENT_ID: FILTER, "process.pid": FILTER}),
    ("inventory ports", wcs.INVENTORY_INDEX["ports"], True, {wcs.AGENT_ID: FILTER}),
    ("sca", wcs.SCA_INDEX, True, {wcs.AGENT_ID: FILTER, "policy.id": AGGREGATE, "check.result": AGGREGATE}),
    ("fim files", wcs.FIM_FILES_INDEX, True, {wcs.AGENT_ID: FILTER, "file.path": FILTER}),
    (
        "active responses",
        wcs.ACTIVE_RESPONSES_INDEX,
        False,  # exists only once an Active Response monitor has run
        {
            wcs.TIMESTAMP: FILTER,
            "wazuh.active_response.executable": FILTER,
            "wazuh.active_response.agent_id": FILTER,
            "wazuh.active_response.location": FILTER,
        },
    ),
]


def _field_report(
    name: str, use: str, indices: List[str], caps: Dict[str, Any], templates, assume_templated: bool
) -> Dict[str, Any]:
    mapped, missing, uncovered = classify_field(name, indices, caps, templates, assume_templated)
    row: Dict[str, Any] = {"field": name, "used_for": use, "types": sorted(mapped)}
    if not mapped and len(uncovered) == len(indices):
        row.update(status="missing", detail="not mapped in any matching index: filters on it match nothing")
        return row
    if len(mapped) > 1:
        row.update(
            status="conflict",
            detail=f"mapped as {', '.join(sorted(mapped))} in different indices; queries treat them differently",
        )
    elif uncovered:
        row.update(status="partial", detail=f"missing from {len(uncovered)} of {len(indices)} indices")
    elif not mapped:
        row.update(
            status="not_seen_yet",
            detail="no document has this field yet; the index template maps it when one does",
        )
    elif use == AGGREGATE and not all((c or {}).get("aggregatable", True) for c in mapped.values()):
        row.update(status="not_aggregatable", detail="mapped, but aggregations on it fail (a text field)")
    else:
        row["status"] = "ok"
    return row


async def check_index_schema(indexer, v5: bool) -> Dict[str, Any]:
    """Field capabilities of every index family the tools read, and an overall verdict."""
    families = FAMILIES_V5 if v5 else FAMILIES_V4
    reports = []
    problems = 0
    unknown = 0
    for name, index, required, fields in families:
        report: Dict[str, Any] = {"family": name, "index": index}
        try:
            answer = await indexer.field_caps(index, set(fields))
        except Exception as e:
            answer = None
            report["error"] = str(e)
        if answer is None:
            report["status"] = "unknown"
            report.setdefault("error", "the Indexer did not answer _field_caps (permission or version)")
            unknown += 1
            reports.append(report)
            continue
        indices, caps = answer
        report["matching_indices"] = len(indices)
        if not indices:
            report["status"] = "missing" if required else "absent"
            report["detail"] = (
                "no index matches this pattern; tools reading it return nothing"
                if required
                else "no index yet; it is created when the first active response runs"
            )
            problems += 1 if required else 0
            reports.append(report)
            continue
        templates = None
        if any(classify_field(f, indices, caps, None, False)[2] for f in fields):
            templates = await indexer.dynamic_templates(index)  # only when some index lacks a field
        rows = [_field_report(f, use, indices, caps, templates, v5) for f, use in fields.items()]
        listed = [r for r in rows if r["status"] != "ok"]
        bad = [r for r in listed if r["status"] != "not_seen_yet"]
        report["status"] = "ok" if not bad else "problems"
        report["fields"] = listed
        report["fields_ok"] = len(rows) - len(listed)
        if templates is None and any(classify_field(f, indices, caps, None, False)[2] for f in fields):
            report["templates_read"] = False
        problems += len(bad)
        reports.append(report)
    verdict = "problems" if problems else ("unknown" if unknown else "ok")
    return {
        "data": {
            "verdict": verdict,
            "wazuh_major_version": 5 if v5 else 4,
            "families": reports,
            "note": (
                "Only fields that are not plainly mapped are listed. 'missing' and 'partial' fields make filters and "
                "aggregations on them return nothing or too little without an error; 'not_seen_yet' fields are "
                "fine (the index maps them when a document first has one)."
            ),
        }
    }
