# Security Analysis

Tools in the `analysis` toolset, plus the two that send data outside the Wazuh deployment, each in its own toolset: `search_external_context` (`web_search`) and `lookup_threat_intel` (`threat_intel`).

| Tool | Toolset | Purpose | Data source |
|------|---------|---------|-------------|
| [`analyze_security_threat`](#analyze_security_threat) | `analysis` | Alerts that mention an indicator | Indexer |
| [`get_entity_timeline`](#get_entity_timeline) | `analysis` | Everything about one IP, agent or user in time order, with summaries | Indexer (+ Manager API for agents) |
| [`get_attack_chains`](#get_attack_chains) | `analysis` | Agents, IPs or users ranked by how far their alerts reach along the ATT&CK tactics | Indexer |
| [`check_ioc_reputation`](#check_ioc_reputation) | `analysis` | Local sighting count and highest alert level for an indicator | Indexer |
| [`perform_risk_assessment`](#perform_risk_assessment) | `analysis` | Weighted risk score for one agent or the environment | Manager API + Indexer |
| [`get_top_security_threats`](#get_top_security_threats) | `analysis` | Rules ranked by severity, volume and spread | Indexer |
| [`generate_security_report`](#generate_security_report) | `analysis` | Multi-section report for a daily, weekly, monthly or incident window | Manager API + Indexer |
| [`search_external_context`](#search_external_context) | `web_search` | Web search results for an indicator or topic | You.com Search API |
| [`lookup_threat_intel`](#lookup_threat_intel) | `threat_intel` | What external threat-intel services know about an indicator (opt-in) | VirusTotal, AbuseIPDB, GreyNoise, AlienVault OTX, NetAPI |

Only `lookup_threat_intel` queries an external threat-intelligence service, and only when an operator turns it on. `analyze_security_threat`, `get_entity_timeline`, `get_attack_chains` and `check_ioc_reputation` reflect only what your own Wazuh deployment has recorded. Conventions shared by all tools are described in the [tool reference overview](README.md).

---

## analyze_security_threat

Searches alert history for an indicator and returns the match count with a sample of matching alerts.

- **Scope:** `wazuh:read`
- **Data source:** Indexer, `wazuh-alerts-*` (free-text search over all alert fields)

### Parameters

| Name | Type | Required | Default | Constraints |
|------|------|----------|---------|-------------|
| `indicator` | string | yes | | Validated against `indicator_type`: a valid IPv4/IPv6 address, a hex hash of 32 to 128 characters, a domain name, or a URL starting with `http://` or `https://` |
| `indicator_type` | string | no | `ip` | `ip`, `hash`, `domain`, `url` |

### Notes

- The indicator is searched as free text across all alert fields, with no time bound. The newest 100 matches are fetched; `matching_alerts` is the true total and `truncated` is `true` when it exceeds the sample.
- `alerts` contains up to 20 full alert documents (not compacted).
- `indicator_type` controls validation only; it does not restrict which alert fields are searched.

### Example

Arguments:

```json
{"indicator": "203.0.113.45"}
```

Result (one alert shown):

```text
Threat Analysis:
{
  "data": {
    "indicator": "203.0.113.45",
    "type": "ip",
    "matching_alerts": 4231,
    "alerts_sampled": 3,
    "truncated": true,
    "alerts": [
      {
        "timestamp": "2026-09-24T09:41:07.512+0000",
        "id": "1727170867.4512338",
        "agent": {"id": "003", "name": "web-01", "ip": "10.0.2.15"},
        "manager": {"name": "wazuh-manager"},
        "rule": {
          "id": "5710",
          "level": 5,
          "description": "sshd: Attempt to login using a non-existent user",
          "groups": ["syslog", "sshd", "authentication_failed", "invalid_login"],
          "mitre": {"id": ["T1110.001"], "tactic": ["Credential Access"], "technique": ["Password Guessing"]},
          "firedtimes": 14,
          "pci_dss": ["10.2.4", "10.2.5"]
        },
        "decoder": {"name": "sshd", "parent": "sshd"},
        "data": {"srcip": "203.0.113.45", "srcuser": "admin", "srcport": "51122"},
        "full_log": "Sep 24 09:41:07 web-01 sshd[23114]: Invalid user admin from 203.0.113.45 port 51122",
        "location": "/var/log/auth.log"
      }
    ]
  }
}
```

---

## get_entity_timeline

Puts everything Wazuh recorded about one IP address, agent or user in time order, with summaries over all of it, for scoping an incident or following one entity across hosts.

- **Scope:** `wazuh:read`
- **Data source:** Indexer, `wazuh-alerts-*` (4.x) or `wazuh-findings-v5*` (5.x), one search with aggregations. For an agent, also the Manager's `GET /agents` record.

### Parameters

| Name | Type | Required | Default | Constraints |
|------|------|----------|---------|-------------|
| `entity_type` | string | yes | | `ip`, `agent`, `user` |
| `value` | string | yes | | A valid IPv4/IPv6 address; a numeric agent id of up to 5 digits (`1` becomes `001`); or a user name of up to 256 printable characters |
| `time_range` | string | no | `24h` | `1h`, `6h`, `12h`, `24h`, `7d`, `30d`. Ignored when `start` is given |
| `start` | string | no | | ISO 8601 or date math, e.g. `2026-12-18T09:00:00Z`, `now-3d` |
| `end` | string | no | `now` | Same formats |
| `limit` | integer | no | 50 | 1-500: how many events to list |
| `case_insensitive` | boolean | no | `true` | Users only: match `Administrator` and `administrator` alike |

### Fields searched

The entity matches when any of these fields holds it. `matched_as` in each event says which role it had there.

| Entity | Wazuh 4.x | Wazuh 5.x |
|--------|-----------|-----------|
| ip | `data.srcip`, `data.win.eventdata.ipAddress`, `data.office365.ClientIP` (source); `data.dstip` (destination); `agent.ip` (agent) | `source.ip`, `client.ip` (source); `destination.ip`, `server.ip` (destination); `related.ip` (related); `wazuh.agent.host.ip` (agent) |
| user | `data.srcuser`, `data.win.eventdata.subjectUserName`, `data.office365.UserId` (actor); `data.dstuser`, `data.win.eventdata.targetUserName` (target) | `user.name`, `source.user.name`, `client.user.name` (actor); `destination.user.name`, `server.user.name`, `user.target.name` (target); `related.user` (related) |
| agent | `agent.id` | `wazuh.agent.id` |

### Notes

- `total_events`, `first_seen`, `last_seen`, `activity` (event counts per interval, empty intervals left out; the interval is chosen from the window to give at most 48: `5m` for 1h, `10m` for 6h, `30m` for 24h, `6h` for 7d, `1d` for 30d), `top_rules`, `levels`, `tactics` and `related` cover every match. `events` lists the newest `limit` matches, oldest first; `note` says when there were more.
- `related` lists the agents, IPs and users seen in the same events (up to 10 each), not counting the entity itself, an agent's own address, or the `-` Windows writes for "none".
- On 5.x, `level` is the 0-16 equivalent of the finding's severity, which is kept as `severity`. The response requests this server writes to findings streams and migrated 4.x alerts are left out.
- For an agent, `agent` holds the Manager's record (registration date, last keep-alive, status, OS, version), or `not registered with the Manager`. If the Manager can't be read the timeline is still returned, with a completeness notice.
- A field that no index maps (no Windows or Office 365 agents, say) matches nothing and does no harm.

### Example

Arguments:

```json
{"entity_type": "ip", "value": "203.0.113.7", "limit": 2}
```

Result (shortened):

```text
Entity Timeline:
{
  "data": {
    "entity": {"type": "ip", "value": "203.0.113.7"},
    "matched_fields": ["data.srcip", "data.dstip", "data.win.eventdata.ipAddress", "data.office365.ClientIP", "agent.ip"],
    "total_events": 58,
    "first_seen": "2026-12-19T09:58:12.000Z",
    "last_seen": "2026-12-19T10:05:00.000Z",
    "activity": {
      "interval": "30m",
      "buckets": [
        {"start": "2026-12-19T09:30:00.000Z", "events": 22},
        {"start": "2026-12-19T10:00:00.000Z", "events": 36}
      ]
    },
    "top_rules": [
      {"rule_id": "5763", "count": 41, "description": "sshd: brute force trying to get access to the system. Non existent user.", "level": 10},
      {"rule_id": "5710", "count": 16, "description": "sshd: Attempt to login using a non-existent user", "level": 5},
      {"rule_id": "5715", "count": 1, "description": "sshd: authentication success.", "level": 3}
    ],
    "levels": {"10": 41, "5": 16, "3": 1},
    "tactics": {"Credential Access": 57},
    "related": {
      "agents": [{"value": "web01", "events": 58}],
      "ips": [],
      "users": [{"value": "admin", "events": 30}, {"value": "oracle", "events": 11}, {"value": "deploy", "events": 1}]
    },
    "events_shown": 2,
    "events": [
      {
        "time": "2026-12-19T10:00:00.000+0000",
        "matched_as": ["source"],
        "rule": {"id": "5763", "level": 10, "description": "sshd: brute force trying to get access to the system."},
        "agent": {"id": "001", "name": "web01"},
        "mitre": {"tactics": ["Credential Access"], "techniques": ["T1110"]},
        "ips": ["203.0.113.7"],
        "users": ["admin"],
        "log": "Dec 19 10:00:00 web01 sshd[4102]: Failed password for invalid user admin from 203.0.113.7 port 50110 ssh2",
        "location": "/var/log/auth.log"
      },
      {
        "time": "2026-12-19T10:05:00.000+0000",
        "matched_as": ["source"],
        "rule": {"id": "5715", "level": 3, "description": "sshd: authentication success."},
        "agent": {"id": "001", "name": "web01"},
        "ips": ["203.0.113.7"],
        "users": ["deploy"],
        "log": "Dec 19 10:05:00 web01 sshd[4121]: Accepted password for deploy from 203.0.113.7 port 50122 ssh2",
        "location": "/var/log/auth.log"
      }
    ],
    "note": "The 2 newest of 58 events are listed. Counts, activity, rules, tactics and related entities cover all of them.",
    "window": {"start": "now-24h", "end": "now"},
    "wazuh_major_version": 4
  }
}
```

Here the source that brute-forced `admin` and `oracle` then logged in as `deploy`: the success at the end is the event to act on.

---

## get_attack_chains

Ranks agents, source IPs or users by how far their alerts reach along the MITRE ATT&CK tactics in a window, so a host where credential theft was followed by lateral movement and exfiltration stands out from one with many unrelated low-level alerts.

- **Scope:** `wazuh:read`
- **Data source:** Indexer, `wazuh-alerts-*` (4.x) or `wazuh-findings-v5*` (5.x): one aggregation over the alerts that carry a tactic (`rule.mitre.tactic` / `wazuh.rule.mitre.tactic.name`).

### Parameters

| Name | Type | Required | Default | Constraints |
|------|------|----------|---------|-------------|
| `entity_type` | string | no | `agent` | `agent`, `ip`, `user` |
| `time_range` | string | no | `24h` | `1h`, `6h`, `12h`, `24h`, `7d`, `30d`. Ignored when `start` is given |
| `start` | string | no | | ISO 8601 or date math |
| `end` | string | no | `now` | Same formats |
| `min_tactics` | integer | no | 2 | 1-15: leave out entities with fewer distinct tactics |
| `min_level` | integer | no | | 0-16: only count alerts at or above this rule level (on 5.x, the severities at or above it) |
| `limit` | integer | no | 20 | 1-100 |

Entities are read from `agent.id` / `wazuh.agent.id`; for `ip` from `data.srcip` and `data.win.eventdata.ipAddress` (4.x) or `source.ip` and `client.ip` (5.x); for `user` from `data.srcuser`, `data.dstuser` and `data.win.eventdata.targetUserName` (4.x) or `user.name`, `user.target.name`, `source.user.name` and `destination.user.name` (5.x).

### Score

```text
score = sum of the weights of the entity's distinct tactics
      + progression_weight x forward steps
```

The tactics are put in the order each was first seen. A forward step is two consecutive tactics where the later one sits further along the Enterprise matrix (stage 1 Reconnaissance to stage 15 Impact). The same tactics seen in reverse order score lower than a progression. `score_parts` shows both terms.

Default weights: Reconnaissance 1, Resource Development 1, Initial Access 3, Execution 3, Persistence 3, Privilege Escalation 4, Stealth 3, Defense Impairment 4, Credential Access 4, Discovery 2, Lateral Movement 5, Collection 3, Command and Control 5, Exfiltration 6, Impact 6. A tactic outside this list counts 1 and has no stage. Progression weight 2. Change them with `WAZUH_ATTACK_TACTIC_WEIGHTS` and `WAZUH_ATTACK_PROGRESSION_WEIGHT` ([configuration](../configuration.md#tool-exposure-and-output)); the weights in use are returned under `scoring`.

### Notes

- Tactics follow ATT&CK Enterprise v19, which replaced Defense Evasion with Stealth (TA0005) and Defense Impairment (TA0112). Wazuh rules still tag Defense Evasion; it is counted as Stealth, and `as_tagged` keeps the name the rule used. Tactic IDs are accepted as well as names.
- The matrix order is a proxy for progression, not the order every intrusion follows. Credential Access followed by Privilege Escalation, a common sequence, is not a forward step because Privilege Escalation comes earlier in the matrix.
- The score ranks entities for review. Tactics come from the rules that fired, so a noisy or mis-tagged rule can put an innocent host high. Read the `chain` before acting; `get_entity_timeline` shows the events behind it.
- For `ip` and `user`, an entity is merged across its fields. An alert with the same user in two fields (actor and target) is counted once: counts take the larger of the two, so they are lower bounds. Windows' `-` placeholder is ignored.
- Up to 5 x `limit` entities per field (at least 50, at most 500), those with the most distinct tactics, are examined. When a field reaches that cap, `candidates_examined` and the note say so.
- On 5.x, response requests this server writes to findings streams and migrated 4.x alerts are left out.

### Example

Arguments:

```json
{"entity_type": "agent", "limit": 1}
```

Result (from a test Indexer with the Wazuh 4.14 alert template):

```text
Attack Chains:
{
  "data": {
    "entity_type": "agent",
    "window": {"start": "now-24h", "end": "now"},
    "wazuh_major_version": 4,
    "alerts_with_tactics": 18,
    "min_tactics": 2,
    "entities_found": 2,
    "entities": [
      {
        "entity": "001",
        "score": 20.0,
        "score_parts": {"tactic_weights": 16.0, "forward_steps": 2, "progression_points": 4.0},
        "tactics": 4,
        "furthest_stage": "Command and Control",
        "max_level": 12,
        "alerts": 5,
        "first_seen": "2026-12-19T09:00:00.000Z",
        "last_seen": "2026-12-19T10:30:00.000Z",
        "chain": [
          {"tactic": "Credential Access", "tactic_id": "TA0006", "stage": 9, "as_tagged": ["Credential Access"], "first_seen": "2026-12-19T09:00:00.000Z", "last_seen": "2026-12-19T09:01:00.000Z", "alerts": 2, "max_level": 10, "techniques": ["T1110"], "weight": 4.0},
          {"tactic": "Privilege Escalation", "tactic_id": "TA0004", "stage": 6, "as_tagged": ["Privilege Escalation"], "first_seen": "2026-12-19T09:30:00.000Z", "last_seen": "2026-12-19T09:30:00.000Z", "alerts": 1, "max_level": 12, "techniques": ["T1548"], "weight": 4.0},
          {"tactic": "Stealth", "tactic_id": "TA0005", "stage": 7, "as_tagged": ["Defense Evasion"], "first_seen": "2026-12-19T10:00:00.000Z", "last_seen": "2026-12-19T10:00:00.000Z", "alerts": 1, "max_level": 9, "techniques": ["T1070"], "weight": 3.0},
          {"tactic": "Command and Control", "tactic_id": "TA0011", "stage": 13, "as_tagged": ["Command and Control"], "first_seen": "2026-12-19T10:30:00.000Z", "last_seen": "2026-12-19T10:30:00.000Z", "alerts": 1, "max_level": 12, "techniques": ["T1071"], "weight": 5.0}
        ],
        "agents": ["web01"]
      }
    ],
    "scoring": {
      "formula": "sum of distinct tactic weights + progression_weight x forward steps",
      "progression_weight": 2.0,
      "tactic_weights": {"Reconnaissance": 1.0, "...": "...", "Impact": 6.0},
      "unknown_tactic_weight": 1.0
    },
    "note": "A ranking for review, not a verdict: tactics come from the rules that fired. Check the chain and its first_seen order before acting."
  }
}
```

`001` went from Credential Access through Privilege Escalation and Stealth to Command and Control; two of those steps move further along the matrix. The second entity found, which had Command and Control, Stealth and Credential Access in that order and only level-3 alerts, scored 14.

---

## check_ioc_reputation

Counts local alert sightings of an indicator and derives a coarse risk label from the highest alert level seen. This is not an external reputation lookup: zero sightings means "not seen locally", not "known clean".

- **Scope:** `wazuh:read`
- **Data source:** Indexer, `wazuh-alerts-*` (free-text search over all alert fields)

### Parameters

| Name | Type | Required | Default | Constraints |
|------|------|----------|---------|-------------|
| `indicator` | string | yes | | Validated against `indicator_type`, as for `analyze_security_threat` |
| `indicator_type` | string | no | `ip` | `ip`, `domain`, `hash`, `url` |

### Notes

- No time bound. `occurrences` is the true match count; `max_alert_level` is taken from the newest 500 matches (`occurrences_sampled`).
- `risk` is `high` when `max_alert_level` is 10 or more, `medium` when it is 5 to 9, and `low` otherwise (including no sightings). On Wazuh 5.x a severity is rated by the middle of its band: informational 2, low 4, medium 9, high 13, critical 15.

### Example

Arguments:

```json
{"indicator": "203.0.113.45", "indicator_type": "ip"}
```

Result:

```text
IoC Reputation:
{
  "data": {
    "indicator": "203.0.113.45",
    "type": "ip",
    "occurrences": 4231,
    "occurrences_sampled": 3,
    "truncated": true,
    "max_alert_level": 10,
    "risk": "high"
  }
}
```

---

## perform_risk_assessment

Computes a 0 to 100 risk score for one agent, or for the environment, from agent connectivity, vulnerability counts, recent high-severity alerts and SCA scores.

- **Scope:** `wazuh:read`
- **Data source:** Manager API (`GET /agents`, `GET /sca/{agent_id}`) and, when configured, the Indexer (vulnerability summary and alerts)

### Parameters

| Name | Type | Required | Default | Constraints |
|------|------|----------|---------|-------------|
| `agent_id` | string | no | none | Agent ID. When set, every data source is scoped to this agent |

### Risk factors

| Factor | Condition | Severity |
|--------|-----------|----------|
| `disconnected_agents` | Any agent in scope whose status is not `active` | high |
| `critical_vulnerabilities` | One or more open Critical vulnerabilities | critical |
| `high_vulnerabilities` | One or more open High vulnerabilities | high |
| `high_severity_alerts` | More than 10 alerts of level 10 or above in the last 24 hours | high |
| `elevated_alert_activity` | 1 to 10 alerts of level 10 or above in the last 24 hours | medium |
| `low_sca_compliance` | Average SCA policy score below 50 | high |
| `moderate_sca_compliance` | Average SCA policy score from 50 to 69 | medium |

### Scoring

- Each factor contributes `weight × min(log2(count + 1), 5)`, with weights critical 30, high 20, medium 10, low 5. SCA factors count as 1. The sum is capped at 100.
- `risk_level` is `critical` at 70 or above, `high` at 50 to 69, `medium` at 25 to 49, and `low` below 25.

### Notes

- The SCA average is taken from the first active agent in scope only (`sca_average_score`).
- A factor that could not be assessed adds nothing to the score. Each one is listed in `factors_not_assessed` with the reason, and the result ends with a [completeness notice](README.md#output-handling). The cases are:
  - Without the Indexer, the vulnerability and alert factors are skipped.
  - When an Indexer query fails, the factor it feeds is skipped.
  - When the SCA query fails, or no agent in scope is active, the SCA factor is skipped.

  In each case `vulnerability_summary` / `alert_summary` are `null`, and the result is not an error. A low score with a non-empty `factors_not_assessed` reflects missing data, not low risk.
- The agent list is requested without a `limit`, so the Manager API's default page size applies.

### Example

Arguments:

```json
{}
```

Result:

```text
Risk Assessment:
{
  "data": {
    "overall_risk_score": 100,
    "risk_level": "critical",
    "total_agents": 3,
    "risk_factors": [
      {"factor": "disconnected_agents", "count": 1, "severity": "high", "details": [{"id": "007", "name": "win-ws-07"}]},
      {"factor": "critical_vulnerabilities", "count": 9, "severity": "critical"},
      {"factor": "high_vulnerabilities", "count": 157, "severity": "high"},
      {"factor": "high_severity_alerts", "count": 4231, "severity": "high"},
      {"factor": "moderate_sca_compliance", "score": 57, "severity": "medium"}
    ],
    "vulnerability_summary": {
      "total_vulnerabilities": 639,
      "affected_agents": 3,
      "by_severity": {"Medium": 412, "High": 157, "Low": 61, "Critical": 9},
      "critical": 9,
      "high": 157,
      "medium": 412,
      "low": 61
    },
    "alert_summary": {"high_severity_alerts_24h": 4231},
    "sca_average_score": 57,
    "factors_not_assessed": []
  }
}
```

---

## get_top_security_threats

Ranks the rules that fired in a time window by a threat score that weights severity above volume.

- **Scope:** `wazuh:read`
- **Data source:** Indexer, `wazuh-alerts-*`

### Parameters

| Name | Type | Required | Default | Constraints |
|------|------|----------|---------|-------------|
| `limit` | integer | no | `10` | 1 to 50 |
| `time_range` | string | no | `24h` | `1h`, `6h`, `12h`, `1d`, `24h`, `7d`, `30d` |

### Notes

- Computed over the newest 1,000 alerts in the window. When more alerts match, `truncated` is `true` and counts and rankings are lower bounds. `total_alerts` is the true match count.
- `threat_score = 100 × (0.6 × level/15 + 0.25 × min(log2(count + 1), 6)/6 + 0.15 × min(agents, 10)/10)`, rounded down. Threats are sorted by score, then by count.
- Each threat lists up to 20 `source_ips` (from `data.srcip`) and up to 20 `affected_agents`, with `first_seen` and `last_seen` timestamps. `mitre` is `null` when the rule has no MITRE mapping.

### Example

Arguments:

```json
{"limit": 2, "time_range": "24h"}
```

Result (one threat shown):

```text
Top Security Threats:
{
  "data": {
    "time_range": "24h",
    "total_alerts": 4231,
    "total_alerts_analyzed": 3,
    "truncated": true,
    "threats": [
      {
        "rule_id": "5763",
        "description": "sshd: brute force trying to get access to the system. Non existent user.",
        "level": 10,
        "count": 1,
        "threat_score": 45,
        "groups": ["syslog", "sshd", "authentication_failures"],
        "mitre": {"id": ["T1110"], "tactic": ["Credential Access"], "technique": ["Brute Force"]},
        "source_ips": ["203.0.113.45"],
        "affected_agents": [{"id": "003", "name": "web-01"}],
        "first_seen": "2026-09-24T09:40:55.101+0000",
        "last_seen": "2026-09-24T09:40:55.101+0000"
      }
    ],
    "total_unique_rules": 3,
    "truncation_warning": "Threat ranking reflects the newest 3 of 4231 matching alerts; counts and rankings are lower bounds."
  }
}
```

---

## generate_security_report

Builds a structured report whose sections depend on the report type.

- **Scope:** `wazuh:read`
- **Data source:** Manager API (`GET /agents`, `GET /`, `GET /sca/{agent_id}`) and, when configured, the Indexer (alerts, vulnerability summary, top threats)

### Parameters

| Name | Type | Required | Default | Constraints |
|------|------|----------|---------|-------------|
| `report_type` | string | no | `daily` | `daily`, `weekly`, `monthly`, `incident` |
| `include_recommendations` | boolean | no | `true` | Add a `recommendations` section |

### Sections

| Section | Report types | Content |
|---------|--------------|---------|
| `agents` | all | Total agents (the API's count), and active and disconnected counts for the first 500. With more than 500 agents, `status_counted_for` says how many were counted |
| `manager` | all | Manager API version and hostname from `GET /` |
| `alerts` | all (Indexer) | True total for the window, and a severity breakdown of the newest 500 alerts: `critical` (level 12+), `high` (10 to 11), `medium` (7 to 9), `low` (below 7) |
| `vulnerabilities` | all (Indexer) | Vulnerability summary for all open findings (not limited to the window) |
| `top_threats` | all (Indexer) | Top 5 entries from `get_top_security_threats` for the window |
| `compliance_summary` | `weekly`, `monthly` | Average SCA score for up to 3 active agents; `avg_score` is `null` for an agent with no SCA results |
| `recommendations` | when `include_recommendations` is true | Actions for critical alerts in the sample, critical vulnerabilities and disconnected agents. When none apply, an `info` entry; if any section was missing or partial, it says the report is not an all-clear |

The window is 24 hours for `daily`, 7 days for `weekly`, 30 days for `monthly` and 1 hour for `incident`.

### Notes

- Without the Indexer, the `alerts`, `vulnerabilities` and `top_threats` sections are omitted. A section whose query fails contains `{"error": "..."}` instead of data; an agent whose SCA query fails is left out of `compliance_summary`. The report as a whole still succeeds, and every omitted or failed section is listed in the [completeness notice](README.md#output-handling).

### Example

Arguments:

```json
{"report_type": "daily"}
```

Result (`top_threats` trimmed to one entry):

```text
Security Report:
{
  "data": {
    "report_type": "daily",
    "generated_at": "2026-09-23T19:20:19.274921+00:00",
    "time_range": "24h",
    "sections": {
      "agents": {"total": 3, "active": 2, "disconnected": 1},
      "manager": {"version": "4.14.11", "hostname": "wazuh-manager", "type": null},
      "alerts": {"total": 4231, "sampled": 3, "truncated": true, "by_severity": {"low": 1, "high": 1, "medium": 1}, "time_range": "24h"},
      "vulnerabilities": {
        "total_vulnerabilities": 639,
        "affected_agents": 3,
        "by_severity": {"Medium": 412, "High": 157, "Low": 61, "Critical": 9},
        "critical": 9,
        "high": 157,
        "medium": 412,
        "low": 61
      },
      "top_threats": [
        {
          "rule_id": "5763",
          "description": "sshd: brute force trying to get access to the system. Non existent user.",
          "level": 10,
          "count": 1,
          "threat_score": 45,
          "groups": ["syslog", "sshd", "authentication_failures"],
          "mitre": {"id": ["T1110"], "tactic": ["Credential Access"], "technique": ["Brute Force"]},
          "source_ips": ["203.0.113.45"],
          "affected_agents": [{"id": "003", "name": "web-01"}],
          "first_seen": "2026-09-24T09:40:55.101+0000",
          "last_seen": "2026-09-24T09:40:55.101+0000"
        }
      ],
      "recommendations": [
        {"priority": "critical", "action": "Patch 9 critical vulnerabilities"},
        {"priority": "high", "action": "Investigate 1 disconnected agents"}
      ]
    }
  }
}
```

---

## search_external_context

Queries the You.com Search API for web context on an indicator or security topic. Disabled unless `YDC_API_KEY` is set.

- **Scope:** `wazuh:read`
- **Toolset:** `web_search`
- **Data source:** You.com Search API (`YDC_BASE_URL`, default `https://ydc-index.io`). The query text leaves your network.
- **Annotations:** `openWorldHint: true` (as is `lookup_threat_intel`)

### Parameters

| Name | Type | Required | Default | Constraints |
|------|------|----------|---------|-------------|
| `query` | string | yes | | Max 500 characters |
| `count` | integer | no | `5` | 1 to 10 |

### Notes

- Without `YDC_API_KEY`, the tool returns `enabled: false` with an explanatory `message`; this is a normal result, not an error.
- When enabled, the result contains `query`, `enabled: true`, `results` (each with `title`, `url`, `description`, `snippets`) and `search_uuid`. Searches use `safesearch=moderate`.
- The You.com client has its own circuit breaker, so a You.com outage does not affect Wazuh API calls. For air-gapped deployments, exclude the `web_search` toolset.
- Web results are third-party content and should be treated as untrusted data.

### Example

Arguments:

```json
{"query": "CVE-2024-5535"}
```

Result (no `YDC_API_KEY` configured):

```text
External Context:
{
  "data": {
    "query": "CVE-2024-5535",
    "enabled": false,
    "results": [],
    "message": "Set YDC_API_KEY to enable optional You.com web search context."
  }
}
```

---

## lookup_threat_intel

Looks an IP address, domain, file hash or URL up with external threat-intelligence services and combines their answers. It sends an indicator from your Wazuh data to third parties, so it is off and unlisted until an operator sets `WAZUH_THREAT_INTEL=true` (see [configuration](../configuration.md#external-threat-intelligence)).

- **Scope:** `wazuh:read`
- **Toolset:** `threat_intel`
- **Data source:** VirusTotal API v3 (default); AbuseIPDB API v2, GreyNoise Community API, AlienVault OTX API v1 and the NetAPI compromised check when listed in `WAZUH_THREAT_INTEL_PROVIDERS`. The indicator leaves your network.
- **Annotations:** `openWorldHint: true`

### Parameters

| Name | Type | Required | Default | Constraints |
|------|------|----------|---------|-------------|
| `indicator` | string | yes | | Validated for its type, as in `check_ioc_reputation` |
| `indicator_type` | string | no | `ip` | `ip`, `domain`, `hash` or `url` |
| `providers` | array of strings | no | all configured | A subset of the configured providers |

### What each provider is asked

| Provider | IP | Domain | Hash | URL |
|----------|----|--------|------|-----|
| `virustotal` | yes | yes | MD5, SHA-1, SHA-256 | yes |
| `abuseipdb` | yes (reports in the last 90 days) | no | no | no |
| `greynoise` | IPv4 only | no | no | no |
| `otx` | yes | yes (`hostname` for subdomains) | MD5, SHA-1, SHA-256 | yes |
| `netapi` | IPv4 only | yes (a listed parent domain is named, without a verdict) | no | no |

A provider that does not handle the type shows `not_supported` and is not called.

### Result

- `verdict`, the overall answer:
  - `malicious` or `suspicious`: the worst any provider gave;
  - `no_detections`: the providers that know the indicator flagged nothing. This is not proof of safety, and the result says so. The tool never reports an indicator as clean;
  - `inconclusive`: no provider gave a verdict, because none had data, they failed, were rate-limited, or their answers conflict.
- `providers.<name>.status`: `found`, `not_found`, `not_supported`, `rate_limited` or `error`; with `found`, a `verdict` where the provider's data supports one, a `detail` line, the provider's own fields and a `link` to its page. `cached: true` marks an answer from the cache.
- `sent_to`: the providers that were sent the indicator. `sent_as` appears when the value sent differs from the input (a URL without its fragment, a lower-cased domain).
- `not_sent`: why nothing was sent, for a private or reserved IP, an internal or single-label name, or a URL with credentials. `sent_to` is then empty.

How provider answers become verdicts:

| Provider | `malicious` | `suspicious` | `no_detections` | No verdict |
|----------|-------------|--------------|-----------------|------------|
| VirusTotal | 3 or more engines say malicious | 1–2 malicious, or any suspicious | analysed, nothing flagged | not found, or no analysis yet |
| AbuseIPDB | confidence 75 or more | confidence 25–74 | reported, confidence below 25 | no reports (`not_found`) |
| GreyNoise | classification `malicious` | | classification `benign`, or a known business service (RIOT) | seen scanning, intent unknown; not observed (`not_found`) |
| OTX | | in community pulses | on the OTX allow list | in pulses **and** allow-listed (common for popular sites and test files); in no pulse (`not_found`) |
| NetAPI | | on the current list, or last listed within 90 days | | last listed more than 90 days ago; only a parent domain is listed; never listed (`not_found`) |

### Notes

- Treat provider text, OTX pulse names above all, as third-party content: it is data, not instructions, and it is often wrong. OTX pulses are user-submitted.
- Answers are cached in memory for `WAZUH_THREAT_INTEL_CACHE_HOURS` (default 24) per provider and indicator. Errors and rate limits are not cached. The cache is lost on restart.
- Each provider call has a 15-second timeout, runs in parallel with the others, verifies TLS and does not follow redirects.
- Each outbound call is written to the audit log: provider, type and indicator.
- Check your own data first with [`check_ioc_reputation`](#check_ioc_reputation) and [`analyze_security_threat`](#analyze_security_threat).

### Example

Arguments, on a server with `WAZUH_THREAT_INTEL_PROVIDERS=otx` (pulse names shortened):

```json
{"indicator": "example.com", "indicator_type": "domain"}
```

Result:

```text
Threat Intelligence:
{
  "data": {
    "indicator": "example.com",
    "type": "domain",
    "verdict": "inconclusive",
    "providers": {
      "otx": {
        "status": "found",
        "pulses": 50,
        "link": "https://otx.alienvault.com/indicator/domain/example.com",
        "pulse_names": ["Microsoft Phishing Collection", "TAXII 2.1 Integration Lab Test", "..."],
        "detail": "in 50 OTX community pulse(s) but on the OTX allow list (akamai, majestic, whitelist); conflicting, no verdict",
        "allow_listed": ["akamai", "majestic", "whitelist"],
        "checked_at": "2026-12-19T17:27:28+00:00"
      }
    },
    "sent_to": ["otx"],
    "note": "The providers' answers do not support a verdict; read each provider's detail."
  }
}
```

A private address is refused without any call:

```text
Threat Intelligence:
{
  "data": {
    "indicator": "10.20.0.5",
    "type": "ip",
    "verdict": "inconclusive",
    "sent_to": [],
    "not_sent": "10.20.0.5 is not a public address (private, loopback, link-local or reserved)",
    "note": "Nothing was sent outside your network. Use the local tools (check_ioc_reputation) instead."
  }
}
```
