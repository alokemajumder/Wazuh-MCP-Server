"""Chronological view of one IP address, agent or user across Wazuh alerts (4.x) or findings (5.x).

One Indexer search matches the entity in every field that can hold it, with aggregations over
all matches (first and last seen, activity over time, top rules, levels, ATT&CK tactics, agents
and the other IPs and users seen with it), and returns the newest events in time order. For an
agent the Manager's record (registration, last keep-alive, status) is added.

Field names come from the Wazuh 4.14 alert template and ruleset (data.srcip, data.win.eventdata.*)
and the Wazuh 5.0 findings template (ECS source/destination/client/server/related fields).
"""

import ipaddress
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from wazuh_mcp_server import completeness
from wazuh_mcp_server.api import wcs
from wazuh_mcp_server.api.wazuh_indexer import ALERTS_INDEX
from wazuh_mcp_server.security import ToolValidationError

ENTITY_TYPES = ("ip", "agent", "user")
MAX_VALUE_LENGTH = 256
DEFAULT_LIMIT = 50
MAX_LIMIT = 500
FULL_LOG_CHARS = 300
RELATED_SIZE = 10
# The agent's own address: not an IP the entity was seen with
AGENT_IP_FIELDS = frozenset({"agent.ip", "wazuh.agent.host.ip"})
# Windows writes "-" where an event has no account or address
EMPTY_VALUES = frozenset({"", "-"})

# Where each entity type can appear, with the role the field gives it in an event
FIELDS: Dict[Tuple[int, str], Dict[str, str]] = {
    (4, "ip"): {
        "data.srcip": "source",
        "data.dstip": "destination",
        "data.win.eventdata.ipAddress": "source",
        "data.office365.ClientIP": "source",
        "agent.ip": "agent",
    },
    (5, "ip"): {
        "source.ip": "source",
        "destination.ip": "destination",
        "client.ip": "source",
        "server.ip": "destination",
        "related.ip": "related",
        "wazuh.agent.host.ip": "agent",
    },
    (4, "user"): {
        "data.srcuser": "actor",
        "data.win.eventdata.subjectUserName": "actor",
        "data.office365.UserId": "actor",
        "data.dstuser": "target",
        "data.win.eventdata.targetUserName": "target",
    },
    (5, "user"): {
        "user.name": "actor",
        "source.user.name": "actor",
        "client.user.name": "actor",
        "destination.user.name": "target",
        "server.user.name": "target",
        "user.target.name": "target",
        "related.user": "related",
    },
    (4, "agent"): {"agent.id": "agent"},
    (5, "agent"): {wcs.AGENT_ID: "agent"},
}

# Histogram intervals, finest first; the first giving at most TARGET_BUCKETS buckets is used
INTERVALS = [
    ("1m", 60),
    ("5m", 300),
    ("10m", 600),
    ("30m", 1800),
    ("1h", 3600),
    ("3h", 10800),
    ("6h", 21600),
    ("12h", 43200),
    ("1d", 86400),
    ("7d", 604800),
]
TARGET_BUCKETS = 48
_DATE_MATH = re.compile(r"^now(?:-(\d+)([smhdwMy]))?(?:/[smhdwMy])?$")
_UNIT_SECONDS = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800, "M": 2592000, "y": 31536000}


def _instant(value: str, now: datetime) -> Optional[datetime]:
    """A window bound as a datetime: ISO 8601 or simple date math (now, now-7d, now-1d/d)."""
    m = _DATE_MATH.match(value)
    if m:
        return now - timedelta(seconds=int(m.group(1)) * _UNIT_SECONDS[m.group(2)]) if m.group(1) else now
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def histogram_interval(start: str, end: str, now: Optional[datetime] = None) -> str:
    """A fixed interval giving about TARGET_BUCKETS buckets over the window (1h if it can't be read)."""
    now = now or datetime.now(timezone.utc)
    a, b = _instant(start, now), _instant(end, now)
    if a is None or b is None or b <= a:
        return "1h"
    span = (b - a).total_seconds()
    for name, seconds in INTERVALS:
        if span / seconds <= TARGET_BUCKETS:
            return name
    return INTERVALS[-1][0]


# Per major version: timestamp, rule id, rule level, rule description, tactic, technique, agent id, agent name
SCHEMA = {
    4: {
        "ts": "timestamp",
        "rule_id": "rule.id",
        "level": "rule.level",
        "title": "rule.description",
        "tactic": "rule.mitre.tactic",
        "technique": "rule.mitre.id",
        "agent_id": "agent.id",
        "agent_name": "agent.name",
    },
    5: {
        "ts": wcs.TIMESTAMP,
        "rule_id": wcs.RULE_ID,
        "level": wcs.RULE_LEVEL,
        "title": "wazuh.rule.title",
        "tactic": "wazuh.rule.mitre.tactic.name",
        "technique": "wazuh.rule.mitre.technique.id",
        "agent_id": wcs.AGENT_ID,
        "agent_name": wcs.AGENT_NAME,
    },
}


def clean_entity(entity_type: Any, value: Any) -> Tuple[str, str]:
    """Validated (entity_type, value). IPs are normalised; agent ids are zero-padded to 3 digits."""
    etype = str(entity_type or "").strip().lower()
    if etype not in ENTITY_TYPES:
        raise ToolValidationError("entity_type", f"invalid value '{entity_type}'", "Use ip, agent or user")
    text = "" if value is None else str(value).strip()
    if not text:
        raise ToolValidationError("value", "is required")
    if etype == "ip":
        try:
            return etype, str(ipaddress.ip_address(text))
        except ValueError:
            raise ToolValidationError("value", f"not an IP address '{text}'") from None
    if etype == "agent":
        if not text.isdigit() or len(text) > 5:
            raise ToolValidationError("value", f"invalid agent id '{text}'", "Use the numeric id, e.g. 001")
        return etype, text.zfill(3)
    if len(text) > MAX_VALUE_LENGTH or any(ord(c) < 32 or ord(c) == 127 for c in text):
        raise ToolValidationError("value", "invalid user name", f"At most {MAX_VALUE_LENGTH} printable characters")
    return etype, text


def _get(doc: Any, dotted: str) -> Any:
    """A dotted field from a document, whether stored nested or with a literal dotted key."""
    if not isinstance(doc, dict):
        return None
    if dotted in doc:
        return doc[dotted]
    head, _, rest = dotted.partition(".")
    return _get(doc.get(head), rest) if rest else doc.get(head)


def _values(doc: Any, dotted: str) -> List[Any]:
    value = _get(doc, dotted)
    if value is None:
        return []
    values = value if isinstance(value, list) else [value]
    return [v for v in values if v is not None and str(v) not in EMPTY_VALUES]


def _same(a: Any, b: str, entity_type: str, case_insensitive: bool) -> bool:
    if entity_type == "ip":
        try:
            return ipaddress.ip_address(str(a)) == ipaddress.ip_address(b)
        except ValueError:
            return False
    if entity_type == "user" and case_insensitive:
        return str(a).casefold() == b.casefold()
    return str(a) == b


def _event(source: Dict[str, Any], major: int, fields: Dict[str, str], entity: Tuple[str, str], ci: bool):
    s = SCHEMA[major]
    etype, value = entity
    roles = sorted({role for f, role in fields.items() if any(_same(v, value, etype, ci) for v in _values(source, f))})
    level = _get(source, s["level"])
    event: Dict[str, Any] = {
        "time": _get(source, s["ts"]),
        "matched_as": roles,
        "rule": {
            "id": _get(source, s["rule_id"]),
            "level": wcs.severity_level(level) if major >= 5 else level,
            "description": _get(source, s["title"]),
        },
        "agent": {"id": _get(source, s["agent_id"]), "name": _get(source, s["agent_name"])},
    }
    if major >= 5:
        event["rule"]["severity"] = level
    tactics = _values(source, s["tactic"])
    techniques = _values(source, s["technique"])
    if tactics or techniques:
        event["mitre"] = {"tactics": tactics, "techniques": techniques}
    ips = {f: _values(source, f) for f in FIELDS[(major, "ip")] if f not in AGENT_IP_FIELDS}
    users = {f: _values(source, f) for f in FIELDS[(major, "user")]}
    seen_ips = sorted({str(v) for vs in ips.values() for v in vs})
    seen_users = sorted({str(v) for vs in users.values() for v in vs})
    if seen_ips:
        event["ips"] = seen_ips
    if seen_users:
        event["users"] = seen_users
    log = _get(source, "full_log") if major < 5 else (_get(source, "event.original") or _get(source, "message"))
    if isinstance(log, str) and log:
        event["log"] = log if len(log) <= FULL_LOG_CHARS else log[:FULL_LOG_CHARS] + "..."
    location = _get(source, "location")
    if location:
        event["location"] = location
    return event


def _source_fields(major: int) -> List[str]:
    s = SCHEMA[major]
    extra = ["full_log", "location"] if major < 5 else ["event.original", "message"]
    names = list(s.values()) + extra
    for etype in ENTITY_TYPES:
        names += list(FIELDS[(major, etype)])
    return sorted(set(names))


def build_body(major: int, entity: Tuple[str, str], start: str, end: str, limit: int, ci: bool) -> Dict[str, Any]:
    """The search body: entity in any of its fields, within [start, end], newest first."""
    s = SCHEMA[major]
    etype, value = entity
    use_ci = etype == "user" and ci  # case_insensitive is for keyword fields; IP fields reject it
    should = [
        {"term": {f: {"value": value, "case_insensitive": True}}} if use_ci else {"term": {f: value}}
        for f in FIELDS[(major, etype)]
    ]
    query: Dict[str, Any] = {
        "bool": {
            "filter": [{"range": {s["ts"]: {"gte": start, "lte": end}}}],
            "should": should,
            "minimum_should_match": 1,
        }
    }
    aggs: Dict[str, Any] = {
        "first_seen": {"min": {"field": s["ts"]}},
        "last_seen": {"max": {"field": s["ts"]}},
        "activity": {
            "date_histogram": {
                "field": s["ts"],
                "fixed_interval": histogram_interval(start, end),
                "min_doc_count": 1,
            }
        },
        "by_rule": {
            "terms": {"field": s["rule_id"], "size": 10},
            "aggs": {"info": {"top_hits": {"size": 1, "_source": [s["title"], s["level"]]}}},
        },
        "by_level": {"terms": {"field": s["level"], "size": 20}},
        "tactics": {"terms": {"field": s["tactic"], "size": 20}},
        "agents": {"terms": {"field": s["agent_name"], "size": RELATED_SIZE}},
    }
    for other in ("ip", "user"):
        for f in FIELDS[(major, other)]:
            if f in AGENT_IP_FIELDS:
                continue
            aggs[f"related:{f}"] = {"terms": {"field": f, "size": RELATED_SIZE + 1}}
    return {
        "query": query,
        "size": limit,
        "sort": [{s["ts"]: {"order": "desc"}}],
        "track_total_hits": True,
        "_source": _source_fields(major),
        "aggs": aggs,
    }


def _buckets(aggs: Dict[str, Any], name: str) -> List[Dict[str, Any]]:
    return ((aggs.get(name) or {}).get("buckets")) or []


def summarise(response: Dict[str, Any], major: int, entity: Tuple[str, str], ci: bool) -> Dict[str, Any]:
    """Timeline data from a search response built by build_body."""
    etype, value = entity
    fields = FIELDS[(major, etype)]
    hits = response.get("hits") or {}
    total = hits.get("total")
    total = total.get("value", 0) if isinstance(total, dict) else (total or 0)
    aggs = response.get("aggregations") or {}
    events = [_event(h.get("_source") or {}, major, fields, entity, ci) for h in hits.get("hits") or []]
    events.reverse()  # fetched newest first so the newest are kept; shown oldest first

    def rule_row(b: Dict[str, Any]) -> Dict[str, Any]:
        top = ((b.get("info") or {}).get("hits") or {}).get("hits") or []
        src = (top[0].get("_source") or {}) if top else {}
        level = _get(src, SCHEMA[major]["level"])
        return {
            "rule_id": b.get("key"),
            "count": b.get("doc_count", 0),
            "description": _get(src, SCHEMA[major]["title"]),
            "level": wcs.severity_level(level) if major >= 5 else level,
        }

    related: Dict[str, Dict[str, int]] = {"ips": {}, "users": {}}
    for other, key in (("ip", "ips"), ("user", "users")):
        for f in FIELDS[(major, other)]:
            for b in _buckets(aggs, f"related:{f}"):
                k = str(b.get("key_as_string") or b.get("key"))
                if k in EMPTY_VALUES or (other == etype and _same(k, value, etype, ci)):
                    continue
                related[key][k] = related[key].get(k, 0) + b.get("doc_count", 0)

    def top(counts: Dict[str, int]) -> List[Dict[str, Any]]:
        rows = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:RELATED_SIZE]
        return [{"value": k, "events": n} for k, n in rows]

    activity = aggs.get("activity") or {}
    interval = activity.get("interval")
    data: Dict[str, Any] = {
        "entity": {"type": etype, "value": value},
        "matched_fields": list(fields),
        "total_events": total,
        "first_seen": (aggs.get("first_seen") or {}).get("value_as_string"),
        "last_seen": (aggs.get("last_seen") or {}).get("value_as_string"),
        "activity": {
            "interval": interval,
            "buckets": [
                {"start": b.get("key_as_string"), "events": b.get("doc_count", 0)}
                for b in activity.get("buckets") or []
                if b.get("doc_count")
            ],
        },
        "top_rules": [rule_row(b) for b in _buckets(aggs, "by_rule")],
        "levels": {
            str(wcs.severity_level(b.get("key")) if major >= 5 else b.get("key")): b.get("doc_count", 0)
            for b in _buckets(aggs, "by_level")
        },
        "tactics": {str(b.get("key")): b.get("doc_count", 0) for b in _buckets(aggs, "tactics")},
        "related": {
            "agents": [{"value": b.get("key"), "events": b.get("doc_count", 0)} for b in _buckets(aggs, "agents")],
            "ips": top(related["ips"]),
            "users": top(related["users"]),
        },
        "events_shown": len(events),
        "events": events,
    }
    if etype == "user":
        data["case_insensitive"] = ci
    if total > len(events):
        data["note"] = (
            f"The {len(events)} newest of {total} events are listed. Counts, activity, rules, tactics and related "
            "entities cover all of them."
        )
    return data


def _agent_record(response: Any) -> Optional[Dict[str, Any]]:
    items = ((response or {}).get("data") or {}).get("affected_items") or []
    if not items:
        return None
    a = items[0]
    keys = ("id", "name", "ip", "status", "version", "dateAdd", "lastKeepAlive", "disconnection_time", "group")
    record = {k: a[k] for k in keys if a.get(k) not in (None, "")}
    os_info = a.get("os") or {}
    if isinstance(os_info, dict) and (os_info.get("name") or os_info.get("platform")):
        record["os"] = " ".join(str(os_info[k]) for k in ("name", "version") if os_info.get(k)) or os_info["platform"]
    return record


async def build_timeline(
    client, entity_type: str, value: str, start: str, end: str, limit: int, case_insensitive: bool = True
) -> Dict[str, Any]:
    """The timeline of one entity. `client` is a WazuhClient with an Indexer configured."""
    entity = (entity_type, value)
    major = 5 if await client.data_is_v5() else 4
    indexer = client._indexer_client
    index = wcs.FINDINGS_INDEX if major >= 5 else ALERTS_INDEX
    body = build_body(major, entity, start, end, limit, case_insensitive)
    interval = body["aggs"]["activity"]["date_histogram"]["fixed_interval"]
    if major >= 5:
        body["query"] = indexer._without_ar_requests(body["query"])
    response = await indexer._aggregate(index, body)
    data = summarise(response, major, entity, case_insensitive)
    data["activity"]["interval"] = interval
    data["window"] = {"start": start, "end": end}
    data["wazuh_major_version"] = major
    if entity_type == "agent":
        try:
            record = _agent_record(await client.get_agents(agent_id=value, limit=1))
            data["agent"] = record if record else {"id": value, "status": "not registered with the Manager"}
        except Exception as e:
            completeness.record("Manager agent record", f"could not be read: {e}")
    return {"data": data}
