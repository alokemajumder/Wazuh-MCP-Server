"""Rank agents, IPs or users by how far their alerts reach along the MITRE ATT&CK tactics.

One Indexer aggregation groups the alerts that carry an ATT&CK tactic by entity and, per entity,
by tactic with first and last seen, alert count, highest level and techniques. Each entity
gets a score:

    score = sum of the weights of its distinct tactics
          + progression weight x forward steps

A forward step is two tactics, in the order they were first seen, where the later one sits
further along the Enterprise matrix (Initial Access, then Privilege Escalation, then Lateral
Movement ...). A host where Credential Access was followed by Lateral Movement and Exfiltration
outranks one with the same tactics seen in reverse or all at once by unrelated rules.

The score orders entities for review. It is not a verdict: Wazuh tags rules with tactics, and a
noisy rule can put an innocent host high. Every component of the score is returned.

Tactic order and IDs: ATT&CK Enterprise v19 (15 tactics; Defense Evasion became Stealth,
TA0005, and Defense Impairment, TA0112). Wazuh rules still tag "Defense Evasion", which is
placed at Stealth's stage.
"""

import os
from typing import Any, Dict, List, Optional, Tuple

from wazuh_mcp_server.api import wcs
from wazuh_mcp_server.api.wazuh_indexer import ALERTS_INDEX
from wazuh_mcp_server.config import ConfigurationError

# (id, name, default weight), in matrix order
TACTICS: List[Tuple[str, str, float]] = [
    ("TA0043", "Reconnaissance", 1),
    ("TA0042", "Resource Development", 1),
    ("TA0001", "Initial Access", 3),
    ("TA0002", "Execution", 3),
    ("TA0003", "Persistence", 3),
    ("TA0004", "Privilege Escalation", 4),
    ("TA0005", "Stealth", 3),
    ("TA0112", "Defense Impairment", 4),
    ("TA0006", "Credential Access", 4),
    ("TA0007", "Discovery", 2),
    ("TA0008", "Lateral Movement", 5),
    ("TA0009", "Collection", 3),
    ("TA0011", "Command and Control", 5),
    ("TA0010", "Exfiltration", 6),
    ("TA0040", "Impact", 6),
]
LEGACY_NAMES = {"defense evasion": "TA0005"}  # ATT&CK before v19, and the Wazuh rulesets
UNKNOWN_WEIGHT = 1.0
DEFAULT_PROGRESSION_WEIGHT = 2.0
DEFAULT_LIMIT = 20
MAX_LIMIT = 100
TECHNIQUES_PER_TACTIC = 10

_BY_ID = {tid: (i, name) for i, (tid, name, _) in enumerate(TACTICS)}
_BY_NAME = {name.casefold(): tid for tid, name, _ in TACTICS}

# Where each entity type is read from (several fields for ip and user)
ENTITY_FIELDS: Dict[Tuple[int, str], List[str]] = {
    (4, "agent"): ["agent.id"],
    (5, "agent"): [wcs.AGENT_ID],
    (4, "ip"): ["data.srcip", "data.win.eventdata.ipAddress"],
    (5, "ip"): ["source.ip", "client.ip"],
    (4, "user"): ["data.srcuser", "data.dstuser", "data.win.eventdata.targetUserName"],
    (5, "user"): ["user.name", "user.target.name", "source.user.name", "destination.user.name"],
}
SCHEMA = {
    4: {
        "ts": "timestamp",
        "level": "rule.level",
        "tactic": "rule.mitre.tactic",
        "technique": "rule.mitre.id",
        "agent_name": "agent.name",
    },
    5: {
        "ts": wcs.TIMESTAMP,
        "level": wcs.RULE_LEVEL,
        "tactic": "wazuh.rule.mitre.tactic.name",
        "technique": "wazuh.rule.mitre.technique.id",
        "agent_name": wcs.AGENT_NAME,
    },
}
EMPTY_VALUES = frozenset({"", "-"})


def tactic_id(value: Any) -> Optional[str]:
    """The tactic ID for a tactic name or ID as Wazuh stores it, or None if it is not one."""
    text = str(value or "").strip()
    if text.upper() in _BY_ID:
        return text.upper()
    return _BY_NAME.get(text.casefold()) or LEGACY_NAMES.get(text.casefold())


def load_weights(env: Optional[Dict[str, str]] = None) -> Tuple[Dict[str, float], float]:
    """Tactic weights and the progression weight, from the environment.

    WAZUH_ATTACK_TACTIC_WEIGHTS: comma-separated tactic=weight, by name or ID, e.g.
    "Lateral Movement=8,TA0040=10". Unlisted tactics keep their default.
    WAZUH_ATTACK_PROGRESSION_WEIGHT: points per forward step (default 2).
    Weights are numbers from 0 to 100.
    """
    env = os.environ if env is None else env
    weights = {tid: float(w) for tid, _, w in TACTICS}
    raw = (env.get("WAZUH_ATTACK_TACTIC_WEIGHTS") or "").strip()
    for item in filter(None, (part.strip() for part in raw.split(","))):
        name, sep, value = item.rpartition("=")
        tid = tactic_id(name)
        if not sep or tid is None:
            raise ConfigurationError(
                f"WAZUH_ATTACK_TACTIC_WEIGHTS: '{item}' is not tactic=weight with an ATT&CK tactic name or ID"
            )
        weights[tid] = _weight("WAZUH_ATTACK_TACTIC_WEIGHTS", value, item)
    progression_raw = (env.get("WAZUH_ATTACK_PROGRESSION_WEIGHT") or "").strip()
    progression = (
        _weight("WAZUH_ATTACK_PROGRESSION_WEIGHT", progression_raw, progression_raw)
        if progression_raw
        else DEFAULT_PROGRESSION_WEIGHT
    )
    return weights, progression


def _weight(var: str, value: str, item: str) -> float:
    try:
        number = float(value.strip())
    except ValueError:
        number = -1.0
    if not 0 <= number <= 100:
        raise ConfigurationError(f"{var}: '{item}' needs a weight from 0 to 100")
    return number


def build_body(
    major: int, entity_type: str, start: str, end: str, min_level: Optional[int], candidates: int
) -> Dict[str, Any]:
    """Alerts with a tactic in [start, end], grouped by entity, then by tactic."""
    s = SCHEMA[major]
    filters: List[Dict[str, Any]] = [
        {"range": {s["ts"]: {"gte": start, "lte": end}}},
        {"exists": {"field": s["tactic"]}},
    ]
    if min_level:
        if major >= 5:
            filters.append({"terms": {s["level"]: wcs.severities_at_or_above(min_level)}})
        else:
            filters.append({"range": {s["level"]: {"gte": min_level}}})
    per_tactic = {
        "first": {"min": {"field": s["ts"]}},
        "last": {"max": {"field": s["ts"]}},
        "levels": {"terms": {"field": s["level"], "size": 20}},
        "techniques": {"terms": {"field": s["technique"], "size": TECHNIQUES_PER_TACTIC}},
    }
    per_entity = {
        "tactic_count": {"cardinality": {"field": s["tactic"]}},
        "tactics": {"terms": {"field": s["tactic"], "size": 40}, "aggs": per_tactic},
        "agents": {"terms": {"field": s["agent_name"], "size": 5}},
    }
    aggs = {
        f"by:{field}": {
            "terms": {"field": field, "size": candidates, "order": [{"tactic_count": "desc"}, {"_count": "desc"}]},
            "aggs": per_entity,
        }
        for field in ENTITY_FIELDS[(major, entity_type)]
    }
    query: Dict[str, Any] = {"bool": {"filter": filters}}
    return {"size": 0, "track_total_hits": True, "query": query, "aggs": aggs}


def _level(major: int, key: Any) -> Optional[int]:
    if major >= 5:
        return wcs.severity_level(key)
    try:
        return int(key)
    except (TypeError, ValueError):
        return None


def _merge(response: Dict[str, Any], major: int, entity_type: str) -> Dict[str, Dict[str, Any]]:
    """entity value -> {alerts, agents, tactics: {tactic key: {...}}} across the entity's fields.

    When the same value appears in two fields of one alert (a user as both actor and target),
    the alert is in both buckets; counts take the larger of the two, so they are lower bounds
    rather than double counts.
    """
    entities: Dict[str, Dict[str, Any]] = {}
    aggs = response.get("aggregations") or {}
    for field in ENTITY_FIELDS[(major, entity_type)]:
        for bucket in (aggs.get(f"by:{field}") or {}).get("buckets") or []:
            value = str(bucket.get("key_as_string") or bucket.get("key"))
            if value in EMPTY_VALUES:
                continue
            entity = entities.setdefault(value, {"alerts": 0, "agents": {}, "tactics": {}})
            entity["alerts"] = max(entity["alerts"], bucket.get("doc_count", 0))
            for a in (bucket.get("agents") or {}).get("buckets") or []:
                entity["agents"][a.get("key")] = max(entity["agents"].get(a.get("key"), 0), a.get("doc_count", 0))
            for t in (bucket.get("tactics") or {}).get("buckets") or []:
                name = str(t.get("key"))
                key = tactic_id(name) or name
                row = entity["tactics"].setdefault(
                    key, {"names": set(), "alerts": 0, "first": None, "last": None, "max_level": None, "techniques": {}}
                )
                row["names"].add(name)
                row["alerts"] = max(row["alerts"], t.get("doc_count", 0))
                first = (t.get("first") or {}).get("value_as_string")
                last = (t.get("last") or {}).get("value_as_string")
                if first and (row["first"] is None or first < row["first"]):
                    row["first"] = first
                if last and (row["last"] is None or last > row["last"]):
                    row["last"] = last
                for lb in (t.get("levels") or {}).get("buckets") or []:
                    lvl = _level(major, lb.get("key"))
                    if lvl is not None and (row["max_level"] is None or lvl > row["max_level"]):
                        row["max_level"] = lvl
                for tb in (t.get("techniques") or {}).get("buckets") or []:
                    tech = str(tb.get("key"))
                    row["techniques"][tech] = max(row["techniques"].get(tech, 0), tb.get("doc_count", 0))
    return entities


def score_entity(entity: Dict[str, Any], weights: Dict[str, float], progression: float) -> Dict[str, Any]:
    """The chain of one merged entity, ordered by first seen, with its score and components."""
    chain = []
    for key, row in entity["tactics"].items():
        stage = _BY_ID[key][0] if key in _BY_ID else None
        chain.append(
            {
                "tactic": _BY_ID[key][1] if key in _BY_ID else sorted(row["names"])[0],
                "tactic_id": key if key in _BY_ID else None,
                "stage": stage + 1 if stage is not None else None,
                "as_tagged": sorted(row["names"]),
                "first_seen": row["first"],
                "last_seen": row["last"],
                "alerts": row["alerts"],
                "max_level": row["max_level"],
                "techniques": sorted(row["techniques"], key=lambda t: (-row["techniques"][t], t)),
                "weight": weights.get(key, UNKNOWN_WEIGHT),
            }
        )
    chain.sort(key=lambda c: (c["first_seen"] or "", c["stage"] or 99))
    staged = [c["stage"] for c in chain if c["stage"] is not None]
    steps = sum(1 for a, b in zip(staged, staged[1:]) if b > a)
    tactic_points = sum(c["weight"] for c in chain)
    levels = [c["max_level"] for c in chain if c["max_level"] is not None]
    return {
        "score": round(tactic_points + progression * steps, 2),
        "score_parts": {
            "tactic_weights": round(tactic_points, 2),
            "forward_steps": steps,
            "progression_points": round(progression * steps, 2),
        },
        "tactics": len(chain),
        "furthest_stage": TACTICS[max(staged) - 1][1] if staged else None,
        "max_level": max(levels) if levels else None,
        "alerts": entity["alerts"],
        "first_seen": min((c["first_seen"] for c in chain if c["first_seen"]), default=None),
        "last_seen": max((c["last_seen"] for c in chain if c["last_seen"]), default=None),
        "chain": chain,
    }


async def find_chains(
    client,
    entity_type: str,
    start: str,
    end: str,
    min_tactics: int = 2,
    min_level: Optional[int] = None,
    limit: int = DEFAULT_LIMIT,
    weights: Optional[Tuple[Dict[str, float], float]] = None,
) -> Dict[str, Any]:
    """Entities ranked by score. `client` is a WazuhClient with an Indexer configured."""
    tactic_weights, progression = weights or load_weights()
    major = 5 if await client.data_is_v5() else 4
    indexer = client._indexer_client
    index = wcs.FINDINGS_INDEX if major >= 5 else ALERTS_INDEX
    candidates = min(max(limit * 5, 50), 500)
    body = build_body(major, entity_type, start, end, min_level, candidates)
    if major >= 5:
        body["query"] = indexer._without_ar_requests(body["query"])
    response = await indexer._aggregate(index, body)
    total = (response.get("hits") or {}).get("total")
    total = total.get("value", 0) if isinstance(total, dict) else (total or 0)

    ranked = []
    for value, entity in _merge(response, major, entity_type).items():
        if len(entity["tactics"]) < min_tactics:
            continue
        row = {"entity": value, **score_entity(entity, tactic_weights, progression)}
        if entity["agents"]:
            row["agents"] = [k for k, _ in sorted(entity["agents"].items(), key=lambda kv: -kv[1])]
        ranked.append(row)
    ranked.sort(key=lambda r: (-r["score"], -r["tactics"], -(r["max_level"] or 0), r["entity"]))

    data: Dict[str, Any] = {
        "entity_type": entity_type,
        "window": {"start": start, "end": end},
        "wazuh_major_version": major,
        "alerts_with_tactics": total,
        "min_tactics": min_tactics,
        "entities_found": len(ranked),
        "entities": ranked[:limit],
        "scoring": {
            "formula": "sum of distinct tactic weights + progression_weight x forward steps",
            "progression_weight": progression,
            "tactic_weights": {name: tactic_weights[tid] for tid, name, _ in TACTICS},
            "unknown_tactic_weight": UNKNOWN_WEIGHT,
        },
        "note": (
            "A ranking for review, not a verdict: tactics come from the rules that fired. Check the chain and "
            "its first_seen order before acting."
        ),
    }
    if min_level:
        data["min_level"] = min_level
    sampled = any(
        len((((response.get("aggregations") or {}).get(f"by:{f}") or {}).get("buckets")) or []) >= candidates
        for f in ENTITY_FIELDS[(major, entity_type)]
    )
    if sampled:
        data["candidates_examined"] = candidates
        data["note"] += (
            f" Only the {candidates} entities with the most distinct tactics per field were examined; narrow the "
            "window or raise min_level to see the rest."
        )
    return {"data": data}
