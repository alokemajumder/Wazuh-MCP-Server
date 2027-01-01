# Security Analysis

Tools in the `analysis` toolset, plus the three that send data outside the Wazuh deployment, in toolsets of their own: `search_external_context` (`web_search`), and `lookup_threat_intel` and `lookup_credential_exposure` (`threat_intel`).

| Tool | Toolset | Purpose | Data source |
|------|---------|---------|-------------|
| [`analyze_security_threat`](#analyze_security_threat) | `analysis` | Alerts that mention an indicator | Indexer |
| [`get_entity_timeline`](#get_entity_timeline) | `analysis` | Everything about one IP, agent or user in time order, with summaries | Indexer (+ Manager API for agents) |
| [`get_targeted_accounts`](#get_targeted_accounts) | `analysis` | Accounts under login attack: failures per account, their sources, and whether a login then succeeded | Indexer |
| [`get_attack_chains`](#get_attack_chains) | `analysis` | Agents, IPs or users ranked by how far their alerts reach along the ATT&CK tactics | Indexer |
| [`get_alert_trends`](#get_alert_trends) | `analysis` | Alert volume: timeline, comparison with the window before, baseline and weekday by hour heatmap | Indexer |
| [`get_alert_geo_distribution`](#get_alert_geo_distribution) | `analysis` | Source countries of alerts, and the cities, IPs and rules of one country | Indexer |
| [`detect_beaconing`](#detect_beaconing) | `analysis` | Addresses whose alerts arrive at regular intervals | Indexer |
| [`run_threat_hunt`](#run_threat_hunt) | `analysis` | Named hunts for the traces of common attack techniques | Indexer |
| [`draft_sigma_rule`](#draft_sigma_rule) | `analysis` | A Sigma rule drafted from the alerts one rule produced | Indexer |
| [`test_sigma_rule`](#test_sigma_rule) | `analysis` | Validate a Sigma rule, convert it, and run it over a time window | Indexer |
| [`save_sigma_rule`](#save_sigma_rule) | `analysis` | Write a valid rule to the staging directory for review (`wazuh:write`) | Server file system |
| [`export_stix_indicators`](#export_stix_indicators) | `analysis` | Write indicators to a STIX 2.1 bundle file to share (`wazuh:write`, opt-in) | Server file system |
| [`check_ioc_reputation`](#check_ioc_reputation) | `analysis` | Local sighting count and highest alert level for an indicator | Indexer |
| [`perform_risk_assessment`](#perform_risk_assessment) | `analysis` | Weighted risk score for one agent or the environment | Manager API + Indexer |
| [`get_top_security_threats`](#get_top_security_threats) | `analysis` | Rules ranked by severity, volume and spread | Indexer |
| [`generate_security_report`](#generate_security_report) | `analysis` | Multi-section report for a daily, weekly, monthly or incident window | Manager API + Indexer |
| [`search_external_context`](#search_external_context) | `web_search` | Web search results for an indicator or topic | You.com Search API |
| [`lookup_threat_intel`](#lookup_threat_intel) | `threat_intel` | What external threat-intel services know about an indicator (opt-in) | VirusTotal, AbuseIPDB, GreyNoise, AlienVault OTX, NetAPI, ThreatFox, URLhaus, CrowdSec, InternetData, IP2Location.io, your MISP |
| [`lookup_credential_exposure`](#lookup_credential_exposure) | `threat_intel` | Whether your own users' credentials were in a breach or stealer logs (opt-in) | Have I Been Pwned |

On Wazuh 4.x the counting tools on this page leave out the alerts Wazuh raises for its own active responses; see [Active-response alerts are not counted](alerts.md#active-response-alerts-are-not-counted).

Only `lookup_threat_intel` queries an external threat-intelligence service, and only `lookup_credential_exposure` a breach-notification service, each only when an operator turns it on. `analyze_security_threat`, `get_entity_timeline`, `get_attack_chains`, `get_alert_trends`, `get_alert_geo_distribution`, `detect_beaconing`, `run_threat_hunt` and `check_ioc_reputation` reflect only what your own Wazuh deployment has recorded. Conventions shared by all tools are described in the [tool reference overview](README.md).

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

## get_targeted_accounts

Groups every authentication failure in a window by the account it was aimed at, and puts next to each account what an analyst asks next: how many sources, which ones, on which hosts, and whether the same account then logged in. Use it to turn a flood of failed-login alerts into a short list. For the events of one account in order, follow up with [`get_entity_timeline`](#get_entity_timeline).

- **Scope:** `wazuh:read`
- **Data source:** Indexer, `wazuh-alerts-*` (4.x) or `wazuh-findings-v5*` (5.x). Two aggregations, no documents fetched: failures by account and by source, then successes for the accounts found.
- **What counts as a failure:** alerts in the rule groups `authentication_failed`, `authentication_failures`, `invalid_login` or `win_authentication_failed`. **A success:** `authentication_success`. On 5.x the same names are looked for in `wazuh.rule.tags` and `wazuh.rule.category`, together with `event.category: authentication` and `event.outcome`.
- **Where the account is read from:** 4.x `data.dstuser`, `data.srcuser`, `data.win.eventdata.targetUserName`; 5.x `user.name`, `user.target.name`, `source.user.name`, `destination.user.name`. **The source:** 4.x `data.srcip`, `data.win.eventdata.ipAddress`; 5.x `source.ip`, `client.ip`.

### Parameters

| Name | Type | Required | Constraints |
|------|------|----------|-------------|
| `time_range` | string | no | `1h`, `6h`, `12h`, `24h` (default), `7d`, `30d`. Ignored when `start` is given |
| `start`, `end` | string | no | ISO 8601 or date math. `end` defaults to now |
| `agent_id` | string | no | Only logins on this agent |
| `min_failures` | integer | no | 1 to 100,000. Default 5. Accounts with fewer failure alerts are left out |
| `only_with_success` | boolean | no | Only accounts that also logged in successfully in the window |
| `include_machine_accounts` | boolean | no | Include Windows computer accounts (names ending in `$`). Default false |
| `limit` | integer | no | 1 to 100. Default 20 |

### Result

Each account has an `assessment`, and accounts are ordered by it, then by failures:

| `assessment` | Meaning |
|--------------|---------|
| `success_from_failing_source` | The account logged in from an address that also failed against it in the window. `success_sources_that_also_failed` lists the addresses |
| `success_after_failures` | The account logged in after its first failure in the window, from another address or one not among the most active |
| `failures_only` | No successful login for the account in the window, or only before the first failure |

`top_sources` at the end ranks source IPs by the number of distinct accounts they failed against. One address against many accounts is password spraying; many addresses against one account is a distributed guess, and shows as a high `sources` on that account.

### Reading it

- **A ranking, not a verdict.** A person who mistypes a password and then gets it right is `success_from_failing_source` too. Look at the number of failures, the sources and the hosts.
- **Counts are alerts, not attempts.** A rule that fires once for eight failures counts once.
- **Lower bounds.** An alert that names the account in two fields is counted once, by the larger of the two counts. `sources` adds the distinct addresses of the two source fields.
- **Addresses are compared over the most active ones**: the top 10 failing sources and the top 20 successful sources of each account. An address can be missed, not invented.
- **Candidates.** The 5 × `limit` accounts (at least 50, at most 500) with the most failures per field are examined. When that cap is reached the result has `candidates_examined` and says so.
- Accounts with an empty name or `-` are left out. So are names ending in `$` unless `include_machine_accounts` is set.
- It only sees what Wazuh alerted on. A source that never produced an authentication alert, or a decoder that does not extract the user, is not here.

### Example

```json
{ "name": "get_targeted_accounts", "arguments": { "time_range": "24h", "limit": 2 } }
```

```json
{
  "data": {
    "window": { "start": "now-24h", "end": "now" },
    "wazuh_major_version": 4,
    "failed_logins": 1005,
    "min_failures": 5,
    "accounts_found": 3,
    "accounts_with_success": 2,
    "accounts": [
      {
        "user": "alice",
        "assessment": "success_from_failing_source",
        "failures": 40,
        "first_failure": "2026-12-30T09:00:00.000Z",
        "last_failure": "2026-12-30T09:30:00.000Z",
        "sources": 1,
        "top_sources": [{ "ip": "45.155.205.7", "failures": 40 }],
        "agents": ["web01"],
        "agent_count": 1,
        "successes": 1,
        "first_success": "2026-12-30T09:31:00.000Z",
        "last_success": "2026-12-30T09:31:00.000Z",
        "success_sources": [{ "ip": "45.155.205.7", "logins": 1 }],
        "success_agents": ["web01"],
        "success_sources_that_also_failed": ["45.155.205.7"]
      },
      {
        "user": "svc-backup",
        "assessment": "success_after_failures",
        "failures": 12,
        "first_failure": "2026-12-30T10:00:00.000Z",
        "last_failure": "2026-12-30T10:05:00.000Z",
        "sources": 1,
        "top_sources": [{ "ip": "45.155.205.9", "failures": 12 }],
        "agents": ["web01"],
        "agent_count": 1,
        "successes": 4,
        "first_success": "2026-12-30T00:30:00.000Z",
        "last_success": "2026-12-30T12:00:00.000Z",
        "success_sources": [{ "ip": "45.155.205.50", "logins": 4 }],
        "success_agents": ["web01"]
      }
    ],
    "top_sources": [
      { "ip": "45.155.205.7", "failures": 640, "accounts": 2 },
      { "ip": "45.155.205.9", "failures": 15, "accounts": 2 }
    ],
    "note": "A ranking for review, not a verdict. ..."
  }
}
```

## get_alert_trends

Alert volume over time. Every view is computed by the Indexer over all alerts in the window, so nothing is sampled. On 5.x the alerts are findings.

- **Scope:** `wazuh:read`
- **Data source:** Indexer, `wazuh-alerts-*` (4.x) or `wazuh-findings-v5*` (5.x)

### Parameters

| Name | Type | Required | Default | Constraints |
|------|------|----------|---------|-------------|
| `view` | string | yes | | `timeline`, `compare`, `baseline` or `heatmap` |
| `time_range` | string | no | `24h`; `7d` for `baseline` and `heatmap` | `1h`, `6h`, `12h`, `24h`, `7d`, `30d`. `baseline` and `heatmap` need at least `24h` |
| `start` | string | no | none | `timeline` only. ISO 8601 or date math |
| `end` | string | no | `now` | `timeline` only; needs `start` |
| `interval` | string | no | `hour` | `baseline` only: `hour` or `day` |
| `agent_id` | string | no | none | Only this agent |
| `rule_id` | string | no | none | Only this rule |
| `min_level` | integer | no | none | 1 to 16. On 5.x, selects the severities whose level reaches it |
| `srcip` | string | no | none | Only this source IP |

### Views

| View | Answers | Result |
|------|---------|--------|
| `timeline` | When did it happen? | `timeline`: up to 48 buckets of `{start, alerts}`; the Indexer picks the bucket size and reports it as `interval`. `busiest` is the largest bucket |
| `compare` | Is it getting worse? | `current` and `previous` counts (the window and the equal window before it), `change`, `change_percent`, `direction`, and for rules, agents and source IPs the ten that rose most and fell most. `new_rules` and `source_ips.new` were absent from the previous window, whether or not they are among the top ten. `not_compared` appears when alerts fell outside the comparison |
| `baseline` | What is normal, and what was not? | `mean`, `standard_deviation`, `median`, `min`, `max` per hour or day, `outliers` (buckets with a `z_score` of 3.5 or more), `latest_complete` with its `z_score`, and `in_progress` |
| `heatmap` | Is it scheduled? | `rows`: for each weekday, 24 counts by hour of day; `by_weekday`, `by_hour`, the five `peaks` and `weekend_share_percent` |

### Example

```json
{ "name": "get_alert_trends", "arguments": { "view": "compare", "time_range": "24h" } }
```

```json
{
  "data": {
    "view": "compare",
    "filters": {},
    "current": { "window": "last 24h", "alerts": 213 },
    "previous": { "window": "the 24h before", "alerts": 80 },
    "change": 133,
    "change_percent": 166.2,
    "direction": "rising",
    "rules": {
      "rising": [
        { "rule_id": "87101", "current": 70, "previous": 0, "name": "C2 callback", "change": 70 },
        { "rule_id": "5710", "current": 102, "previous": 40, "name": "sshd: non-existent user", "change": 62 }
      ],
      "falling": [{ "rule_id": "1002", "current": 0, "previous": 30, "name": "Unknown problem", "change": -30 }]
    },
    "new_rules": ["87101"],
    "agents": { "rising": [], "falling": [] },
    "source_ips": { "rising": [{ "ip": "198.51.100.7", "current": 70, "previous": 0, "change": 70 }], "new": ["198.51.100.7"] },
    "wazuh_major_version": 4
  }
}
```

### Notes

- `direction` is `rising` or `falling` when the count changed by 25% or more, otherwise `steady`. With nothing in the previous window it is `new activity` and `change_percent` is `null`.
- `compare` ranks movers among the 50 most frequent rules, agents and source IPs of the two windows together. Something rarer than those is not listed; when that happens, `not_compared` gives the number of alerts left out for each kind.
- `baseline` leaves the first bucket (cut short by the start of the window) and the last (still filling, shown as `in_progress`) out of the statistics. With fewer than four complete buckets it returns a note instead, so `interval=day` needs `time_range=7d` or `30d`.
- `z_score` is the modified z-score: the distance from the median in units of the median absolute deviation, scaled to a standard deviation. Unlike a z-score from the mean, one extreme bucket does not hide itself by widening the spread, so a single bad day in a week is flagged. A flat series has no scores.
- `heatmap` hours are UTC. It reads hourly counts, so a `30d` heatmap is 720 buckets folded into the grid.

---

## get_alert_geo_distribution

Source countries of alerts, from the location Wazuh attaches to an alert's source IP.

- **Scope:** `wazuh:read`
- **Data source:** Indexer. 4.x: `GeoLocation.country_name` and `GeoLocation.city_name` in `wazuh-alerts-*`. 5.x: `source.geo.*` and `source.as.organization.name` in `wazuh-findings-v5*`

### Parameters

| Name | Type | Required | Default | Constraints |
|------|------|----------|---------|-------------|
| `country` | string | no | none | A country name exactly as a previous result lists it. Returns that country's cities, IPs and rules |
| `top` | integer | no | `20` | 1 to 100 countries, or cities and IPs of one country |
| `time_range` | string | no | `24h` | `1h`, `6h`, `12h`, `24h`, `7d`, `30d`. Ignored when `start` is given |
| `start` | string | no | none | ISO 8601 or date math, e.g. `now-3d` |
| `end` | string | no | `now` | ISO 8601 or date math |
| `agent_id` | string | no | none | Only this agent |
| `rule_id` | string | no | none | Only this rule |
| `min_level` | integer | no | none | 1 to 16. On 5.x, selects the severities whose level reaches it |

### Example

```json
{ "name": "get_alert_geo_distribution", "arguments": { "time_range": "24h" } }
```

```json
{
  "data": {
    "window": { "start": "now-24h", "end": "now" },
    "filters": {},
    "total_alerts": 213,
    "coverage": { "alerts_with_source_ip": 198, "alerts_with_location": 178, "countries": 3 },
    "countries": [
      { "country": "Brazil", "alerts": 102, "share_percent": 57.3, "source_ips": 2, "agents": 1, "top_ips": ["203.0.113.9", "203.0.113.10"] },
      { "country": "Netherlands", "alerts": 70, "share_percent": 39.3, "source_ips": 1, "agents": 1, "top_ips": ["198.51.100.7"] }
    ],
    "interpretation": "20 of 198 alerts with a source IP have no location (private or unlisted addresses); they are not in the country counts.",
    "wazuh_major_version": 4
  }
}
```

### Notes

- `share_percent` is the share of alerts that have a location, not of all alerts. `coverage` shows how many do.
- A location exists only where GeoIP enrichment is set up. On 4.x that is the `geoip` processor of the Wazuh Filebeat pipeline, which locates `data.srcip` (and a few other source fields); private addresses never get one. When no alert has a location the result says so.
- With `country`, the result has `country.cities`, `country.top_ips`, `country.top_rules` and, on 5.x, `country.networks` (the AS organizations).
- A source country is where an address is registered. It says little about who is behind a VPN, proxy or compromised host.

---

## detect_beaconing

Scores how regular the gaps between an address's alerts are. Software that checks in on a timer, as command-and-control implants do, leaves evenly spaced events.

- **Scope:** `wazuh:read`
- **Data source:** Indexer, `wazuh-alerts-*` (4.x) or `wazuh-findings-v5*` (5.x)

### Parameters

| Name | Type | Required | Default | Constraints |
|------|------|----------|---------|-------------|
| `ip` | string | no | none | IPv4 or IPv6 address to score. Without it, the ten busiest addresses of the window with at least 8 alerts are scored |
| `ip_field` | string | no | `srcip` | `srcip` or `dstip`: which side of the alert the address is on |
| `min_score` | number | no | `0.6` | 0 to 1. Without `ip`, only addresses scoring at least this are listed |
| `time_range` | string | no | `24h` | `1h`, `6h`, `12h`, `24h`, `7d`, `30d`. Ignored when `start` is given |
| `start` | string | no | none | ISO 8601 or date math, e.g. `now-3d` |
| `end` | string | no | `now` | ISO 8601 or date math |
| `agent_id` | string | no | none | Only this agent |
| `rule_id` | string | no | none | Only this rule |
| `min_level` | integer | no | none | 1 to 16. On 5.x, selects the severities whose level reaches it |

### Example

```json
{ "name": "detect_beaconing", "arguments": { "ip": "198.51.100.7", "time_range": "24h" } }
```

```json
{
  "data": {
    "window": { "start": "now-24h", "end": "now" },
    "ip_field": "srcip",
    "filters": {},
    "result": {
      "ip": "198.51.100.7",
      "alerts": 70,
      "score": 0.9,
      "verdict": "regular",
      "events": 70,
      "period_seconds": 300.0,
      "jitter_percent": 1.0,
      "shortest_gap_seconds": 293.0,
      "longest_gap_seconds": 306.0,
      "duration_seconds": 20703,
      "first_seen": "2026-12-28T10:58:28Z",
      "last_seen": "2026-12-28T16:43:31Z"
    },
    "how_to_read": "score is 0 to 1: how evenly spaced the events are. 0.8 or more is timer-like. A high score means automation, not malice: monitoring probes, cron jobs and health checks are regular too.",
    "wazuh_major_version": 4
  }
}
```

### How the score is computed

Alerts in the same second count as one event. From the gaps between consecutive events:

- dispersion = 1 − (median absolute deviation ÷ median gap): how tightly the gaps cluster around one period;
- symmetry = 1 − |Bowley skewness| of the gaps: a timer's jitter falls evenly either side of its period, bursts and idle stretches do not.

`score` is the mean of the two. `verdict` is `regular` from 0.8, `somewhat regular` from 0.6, otherwise `irregular`. `period_seconds` is the median gap and `jitter_percent` the median absolute deviation as a share of it.

### Notes

- Fewer than 8 separate events are not scored (`score: null`).
- At most the first 5,000 alerts of an address in the window are read; when there are more, `note` says how many were scored.
- Without `ip`, the result lists `candidates` (highest score first) and `not_regular`, the number of scanned addresses below `min_score`.
- An address whose alerts are less than 5 seconds apart on median gets score 0 and the verdict `too dense to time`. Alert times are compared to the second, so a flood or a burst would otherwise look like a perfect one-second timer.
- The score sees only what Wazuh alerted on. A beacon that triggers no rule leaves nothing to measure, and a rule that fires on a schedule (a cron job, a health check) scores as high as an implant. Use `agent_id` or `rule_id` to narrow what is measured, then look at the events with [`get_entity_timeline`](#get_entity_timeline).

---

## run_threat_hunt

Runs a named hunt: a fixed search for the traces a common attack technique leaves in command lines and raw logs, whatever rule raised the alert. It answers "did anything that looks like this run anywhere?" without writing a query. The patterns are part of the server; a caller picks a hunt by name and cannot supply query text.

- **Scope:** `wazuh:read`
- **Data source:** Indexer. Wazuh 4.8 to 4.14: `wazuh-alerts-*`. Wazuh 5.x: `wazuh-findings-v5*`, or `wazuh-events-v5*` with `source: "events"`

### Parameters

| Name | Type | Required | Default | Constraints |
|------|------|----------|---------|-------------|
| `hunt` | string | no | none | One of the names below. Without it, the hunts are listed and nothing is searched |
| `agent_id` | string | no | none | Only this agent |
| `source` | string | no | `alerts` | `alerts`, or `events` on Wazuh 5.x: every stored event, whether or not a rule matched it |
| `time_range` | string | no | `24h` | `1h`, `6h`, `12h`, `24h`, `7d`, `30d`. Ignored when `start` is given |
| `start` | string | no | none | ISO 8601 or date math, e.g. `now-3d` |
| `end` | string | no | `now` | ISO 8601 or date math |
| `limit` | integer | no | `10` | 1 to 50 example events (the newest) |

### Hunts

| Name | Title | ATT&CK | Platform | Looks for |
|------|-------|--------|----------|-----------|
| `encoded_powershell` | Encoded or obfuscated PowerShell | T1059.001 | windows | PowerShell started with an encoded command or decoding a Base64 payload in memory |
| `lsass_credential_dumping` | LSASS credential dumping | T1003.001 | windows | Tools and commands that read the memory of lsass.exe |
| `download_cradle` | Download and run from the command line | T1105 | any | Built-in tools fetching a remote file, or a download piped straight into a shell |
| `log_clearing` | Log clearing | T1070.001 | any | Event logs cleared, shell history wiped or log files truncated |
| `shadow_copy_deletion` | Backup and shadow copy deletion | T1490 | windows | Volume shadow copies deleted or recovery disabled, as ransomware does before encrypting |
| `new_local_account` | New local account | T1136.001 | any | A local user created or added to an administrators group |
| `scheduled_task_persistence` | Scheduled task or cron persistence | T1053 | any | Scheduled tasks, cron entries or at jobs created from the command line |
| `reverse_shell` | Reverse shell one-liners | T1059.004 | linux | Shell commands that connect a shell's input and output to a remote host |
| `lolbin_proxy_execution` | Signed binary proxy execution | T1218 | windows | Windows binaries used to fetch or run remote code: mshta, regsvr32, rundll32, msiexec |
| `kerberoasting` | Kerberoasting | T1558.003 | windows | Service tickets requested with RC4 encryption, and tools that request them in bulk |
| `defense_tampering` | Security tool tampering | T1562.001 | any | Antivirus, auditing, SELinux or the firewall being switched off |
| `account_discovery_burst` | Account and domain discovery | T1087 | any | Commands that enumerate users, groups, domain admins and trusts |

### Where it looks

| Wazuh | Command lines (substring, any case) | Raw log (phrase) | Event ID |
|-------|-------------------------------------|------------------|----------|
| 4.8 to 4.14 | `data.win.eventdata.commandLine`, `parentCommandLine`, `scriptBlockText`, `data.command`, `data.audit.command`, `data.audit.execve.a0` to `a3` | `full_log` | `data.win.system.eventID` |
| 5.x | `process.command_line`, `process.parent.command_line` | `message` | `event.code` |

A 4.x auditd alert holds a command as separate arguments, so for hunts that cover Linux each word of a pattern is also looked for across `data.audit.command` and the `execve` arguments. On 5.x `event.original` is stored but not indexed, so it cannot be searched; it is shown in the examples.

### Example

```json
{ "name": "run_threat_hunt", "arguments": { "hunt": "encoded_powershell", "time_range": "7d" } }
```

```json
{
  "data": {
    "hunt": "encoded_powershell",
    "title": "Encoded or obfuscated PowerShell",
    "technique": "T1059.001",
    "looks_for": "PowerShell started with an encoded command or decoding a Base64 payload in memory",
    "window": { "start": "now-7d", "end": "now" },
    "searched": "wazuh-alerts-*",
    "total_matches": 2,
    "agents_with_matches": 1,
    "agents": [{ "agent_id": "002", "agent_name": "WIN-A", "matches": 2, "first": "2026-12-28T16:49:47.000Z", "last": "2026-12-28T16:50:47.000Z" }],
    "users": [{ "user": "CORP\\alice", "matches": 2 }],
    "rules": [{ "rule_id": "92000", "name": "rule win", "matches": 2 }],
    "timeline": { "interval": "1s", "buckets": [{ "start": "2026-12-28T16:49:47.000Z", "matches": 1 }, { "start": "2026-12-28T16:50:47.000Z", "matches": 1 }] },
    "examples": [
      {
        "timestamp": "2026-12-28T16:50:47.000+0000",
        "agent_id": "002",
        "agent_name": "WIN-A",
        "rule_id": "92000",
        "rule": "rule win",
        "level": 7,
        "user": "CORP\\alice",
        "process": "powershell.exe",
        "command_line": "powershell.exe -NoP -W Hidden -enc SQBFAFgAIAAoAE4AZQB3AC0A",
        "event_code": "1"
      }
    ],
    "interpretation": "Matches are candidates to review, not confirmed attacks: administrators and software run some of these commands legitimately.",
    "wazuh_major_version": 4
  }
}
```

### Notes

- A hunt sees only what the agents log and Wazuh stores. Command lines need process auditing: Sysmon or event 4688 with command-line logging on Windows, auditd `execve` rules on Linux. On Wazuh 4.x only events that raised an alert are indexed (`wazuh-archives-*` is not read), so a command no rule matched is not found; on 5.x `source: "events"` covers those.
- No match is reported as "no match in this window", not as proof the technique was not used.
- Matches are candidates. `net user /add`, `schtasks /create`, `systemctl enable` and several others are everyday administration; the agents, users and times in the result are there to tell the two apart.
- Command lines and logs in the examples are cut at 500 characters.
- The patterns are substring matches on unanalysed fields, which is slower than a term query. Keep long windows for when they are needed.

---

## Sigma rule drafts

Three tools for working on detections without touching detection: `draft_sigma_rule` writes a rule from alerts that already fired, `test_sigma_rule` checks a rule and shows what it would have matched, and `save_sigma_rule` puts a finished draft in a directory for an operator. None of them installs anything. Wazuh keeps running exactly the rules it had.

What a rule means here:

- **Field names are index field names, used as written.** On Wazuh 4.x that is `wazuh-alerts-*` (`data.srcip`, `data.srcuser`, `syscheck.path`, `data.win.eventdata.image`). On 5.x it is the WCS schema of `wazuh-findings-v5*` and `wazuh-events-v5*` (`source.ip`, `process.command_line`, `user.name`). A rule taken from the public Sigma repository uses that repository's field names (`Image`, `CommandLine`) and has to be mapped to yours first; `test_sigma_rule` names every field that does not exist in the index.
- **On 4.x a Sigma rule is a search, not an engine rule.** The Wazuh 4.x analysis engine reads its own XML rules. A Sigma rule here runs as an Indexer query over alerts that Wazuh has already raised, so it can narrow or combine them but cannot see events that raised no alert. On 5.x, `source: "events"` runs it over every stored event.
- **Supported:** the `detection` section with field/value maps, lists of maps (or), value lists (or), keyword lists, the modifiers `contains`, `startswith`, `endswith`, `all`, `re` (with `i`), `cidr`, `exists`, `gt`, `gte`, `lt`, `lte`, the wildcards `*` and `?` with `\*`, `\?`, `\\` as literals, and conditions with `and`, `or`, `not`, parentheses, `1 of name*`, `all of them` and `N of ...`.
- **Rejected by name, never ignored:** correlation rules, `timeframe`, aggregations in a condition (`| count() > 5`), and other modifiers (`base64`, `windash`, `fieldref`, ...).

How values are matched:

| In the rule | Query | Notes |
|---|---|---|
| a string | `term`, case-insensitive | Sigma compares without regard to case |
| a string with `*` or `?`, `contains`, `endswith` | `wildcard`, case-insensitive | a leading wildcard scans every value; the result warns |
| `startswith` | `prefix`, case-insensitive | |
| a number or boolean | `term` | |
| `null`, `exists: false` | field absent | |
| `re` | `regexp` | Lucene syntax: the pattern must match the whole value; no `\d`, `\w`, `^`, `$` or lookarounds |
| `cidr` on an `ip` field (5.x) | `term` with the network | any prefix length, IPv4 and IPv6 |
| `cidr` on a keyword field (4.x `data.srcip`) | `prefix` on the text | only `/8`, `/16`, `/24`, `/32`; anything else is an error, not an approximation |
| any of these on an analysed text field (`rule.description`, `full_log`, `message`) | `match_phrase` | wildcards and anchors are dropped with a warning |
| a keyword list | `match_phrase` on `full_log` (4.x) or `message` (5.x) | |

## draft_sigma_rule

Reads the alerts one Wazuh rule produced in a window (up to 200, newest first) and drafts a Sigma rule from what they share.

- **Scope:** `wazuh:read`
- **Toolset:** `analysis`
- **Data source:** Indexer (`wazuh-alerts-*`, or `wazuh-findings-v5*` on 5.x)
- **Wazuh versions:** 4.8.0 and later, and 5.x

### Parameters

| Name | Type | Required | Default | Constraints |
|------|------|----------|---------|-------------|
| `rule_id` | string | yes | | The rule whose alerts are the pattern |
| `agent_id` | string | no | all agents | |
| `fields` | array of strings | no | the constant fields | 1 to 20 field names: build the selection from exactly these |
| `time_range` | string | no | `24h` | `1h`, `6h`, `12h`, `24h`, `7d`, `30d` |
| `start` | string | no | | ISO 8601 or date math; overrides `time_range` |
| `end` | string | no | `now` | ISO 8601 or date math |

### Result

- `rule`: the draft as YAML, or `null` when there is no alert or nothing in common. It has `status: experimental`, a `level` taken from the highest alert level seen, ATT&CK tags from the alerts, and an `id` derived from its content, so the same alerts give the same rule. `\`, `*` and `?` in alert values are escaped with a backslash, because they are special in Sigma.
- `based_on`: the rule, window, total alerts and how many were sampled.
- `fields.constant`: every field with one value in all sampled alerts. `fields.varying`: fields present in all of them with 2 to 20 values, with counts. Use these to choose `fields` on a second call.
- `notes`: what was left out and why.

How the selection is chosen: the fields with the same value in every sampled alert, at most 8. If nothing is constant, the fields that took at most 5 values, as value lists. Fields that say who or when rather than what are never used: agent, manager, rule and decoder fields, timestamps, IDs, the raw log line and GeoIP data.

The draft describes what the alerts had in common. Whether that is what makes them worth detecting is a judgement: a field can be constant because of the attack or because of how one host is configured. Run the draft through `test_sigma_rule` and read the matches before going further.

```json
{ "name": "draft_sigma_rule", "arguments": { "rule_id": "5710", "time_range": "7d", "fields": ["data.srcuser", "data.srcip"] } }
```

## test_sigma_rule

Validates a Sigma rule, converts its detection to an Indexer query for this deployment, and runs it over a time window.

- **Scope:** `wazuh:read`
- **Toolset:** `analysis`
- **Data source:** Indexer. Without `WAZUH_INDEXER_HOST` the rule is still validated and converted, with a warning that field names were not checked and it was not run
- **Wazuh versions:** 4.8.0 and later, and 5.x

### Parameters

| Name | Type | Required | Default | Constraints |
|------|------|----------|---------|-------------|
| `rule` | string | yes | | The rule as YAML, one document, at most 20,000 characters, no YAML aliases |
| `run` | boolean | no | `true` | `false` validates and converts only |
| `source` | string | no | `alerts` | `events` is Wazuh 5.x only |
| `time_range` | string | no | `24h` | The window to run over: `1h`, `6h`, `12h`, `24h`, `7d`, `30d` |
| `start` | string | no | | ISO 8601 or date math; overrides `time_range` |
| `end` | string | no | `now` | ISO 8601 or date math |
| `limit` | integer | no | `3` | 0 to 10 example matches |
| `monitor_interval_minutes` | integer | no | | 1 to 1440: also return an Alerting monitor definition |

### Result

- `valid`, with `errors` when it is not. An invalid rule is neither converted nor run. Wildcards, `contains`, `startswith`, `endswith` and `re` on an `ip` field are errors: use one address, or a network with `|cidr`.
- `warnings`: fields that exist in no index searched (that part of the rule cannot match), approximations on text fields, slow patterns, selections the condition does not use.
- `index`, `fields` and `query`: what would be searched and the query DSL.
- `run`: `matches`, `agents_with_matches`, the top agents, a timeline and `examples` showing the rule's fields in each match.
- `monitor`: with `monitor_interval_minutes`, an OpenSearch Alerting query-level monitor for the rule. It is a definition only. It is `enabled: false` and has no actions; an operator creates it and adds a notification.

Zero matches does not prove a rule wrong, and many matches do not prove it right. The run shows what the rule would have caught in data that already exists.

```json
{ "name": "test_sigma_rule", "arguments": { "rule": "title: SSH logins as admin from one network\nid: 6f2c1a0e-5d1b-4f6e-9a57-0c3d2b1e4f90\nlevel: medium\nlogsource:\n  product: wazuh\ndetection:\n  selection:\n    data.srcuser: admin\n    data.srcip|cidr: 45.155.205.0/24\n  condition: selection\n", "time_range": "7d" } }
```

## save_sigma_rule

Writes a valid rule to the server's staging directory as `<title>-<first 8 of id>.yml`, and with `monitor_interval_minutes` the monitor definition next to it as `.monitor.json`.

- **Scope:** `wazuh:write`. With `WAZUH_REQUIRE_ACTION_CONFIRMATION` on it also needs `confirm: true`, like the other write tools
- **Toolset:** `analysis`
- **Listed only when** `WAZUH_SIGMA_STAGING_DIR` is set (see [configuration](../configuration.md#tool-exposure-and-output))
- **Annotations:** `readOnlyHint: false`, `destructiveHint: false`

### Parameters

| Name | Type | Required | Constraints |
|------|------|----------|-------------|
| `rule` | string | yes | The rule as YAML. It must be valid and carry a UUID `id` |
| `monitor_interval_minutes` | integer | no | 1 to 1440: also save the monitor definition |

### What it does and does not do

- Writes inside the staging directory only. The file name is built from the title's letters and digits and the rule ID, so it cannot contain a path.
- Never overwrites. Saving the same rule again answers `unchanged`; a different rule with the same title and ID is refused.
- Refuses a rule that does not validate or convert, and refuses when the directory already holds 1,000 files.
- Does not run the rule, and does not contact the Manager or the Indexer to install anything. What happens to a staged file is an operator's decision.
- Each save is written to the audit log with the rule ID and file names.

## export_stix_indicators

Writes indicators to a STIX 2.1 bundle in the server's export directory. Use it at the end of an investigation, to pass what was found hostile to another team or load it into MISP, OpenCTI or any other STIX 2.1 consumer. The server sends the file nowhere: the result is its name, counts and SHA-256, and passing it on is your step.

- **Scope:** `wazuh:write`. With `WAZUH_REQUIRE_ACTION_CONFIRMATION` on it also needs `confirm: true`, like the other write tools
- **Listed only when** `WAZUH_EXPORT_DIR` and `WAZUH_STIX_IDENTITY_NAME` are both set (see [configuration](../configuration.md#tool-exposure-and-output))
- **Data source:** the indicators in the call. Nothing is read from Wazuh and no external service is contacted
- **Annotations:** `readOnlyHint: false`, `destructiveHint: false`. It changes nothing in Wazuh

### Parameters

| Name | Type | Required | Constraints |
|------|------|----------|-------------|
| `title` | string | yes | Name of the report in the bundle. Up to 200 characters |
| `indicators` | array | yes | 1 to 500 objects: `type` (`ip`, `domain`, `url`, `hash`), `value` (a URL up to 2,048 characters), and optionally `description` (up to 300 characters) |
| `description` | string | no | What was observed. Up to 2,000 characters |
| `tlp` | string | no | `clear`, `green`, `amber` (default) or `red` |
| `confidence` | integer | no | 0 to 100, on the report and every indicator |
| `valid_days` | integer | no | 1 to 3650. Sets `valid_until` on every indicator. Default: no end |
| `attack_techniques` | array | no | Up to 10 ATT&CK technique IDs (`T1110`, `T1110.001`) the indicators point to |

There is no parameter for the path or the file name. The server names the file `wazuh-stix-<UTC time>-<random>.json`. Hashes are MD5, SHA-1, SHA-256 or SHA-512.

### What never goes into the file

A bundle is made to leave the organisation, so values that describe your own environment are left out of it:

- private, loopback, link-local, carrier-NAT and reserved addresses, including IPv6 forms that carry such an IPv4 address, and addresses with a zone (`%eth0`);
- single-label names and names under an internal suffix (`.local`, `.corp`, `.internal`, the others in the built-in list, and `WAZUH_THREAT_INTEL_INTERNAL_DOMAINS`);
- addresses inside `WAZUH_MASK_NETWORKS` and names under `WAZUH_MASK_DOMAINS` or `WAZUH_EXPOSURE_DOMAINS`. These settings are read whether or not output masking and exposure lookups are on;
- URLs with a user name or password, URLs whose host is any of the above, and URLs whose path or query holds any of the above, such as a phishing link with the recipient's address in it;
- URLs that are not plain ASCII, or contain a space, a backslash, or a percent-encoded host. Clients disagree about how to read those, so the host check cannot be trusted on them. Percent-encode the path and write an international host in its `xn--` form;
- with `WAZUH_MASK_OUTPUT=internal`, anything the server masks. A model that was shown `masked-host-…` writes that token; the server turns tokens in arguments back into the real name, and the real name is what would be written.

Each one is reported in `dropped` with its position in `indicators`, its type and the reason. The value is not repeated, and a value that is not a valid indicator of its type is refused by position as well. An indicator whose `description` contains such an address or name is dropped too. A `title` or `description` that contains one stops the export, because that text goes into the file as written: reword it and call again. When every indicator is dropped, no file is written.

Free text is checked for addresses and dotted host names, including defanged (`10[.]0[.]0[.]5`), zero-padded and full-width spellings. It errs on the side of refusing: a version number that reads as a private address stops the export. What it cannot recognise is a bare host name (`db01`), a user name, a person or a ticket number, unless output masking is on and the server has seen that name in a result. Read the `title` and `description` before approving the call.

### The file

| Object | Count | Notes |
|--------|-------|-------|
| `identity` | 1 | `WAZUH_STIX_IDENTITY_NAME`, class from `WAZUH_STIX_IDENTITY_CLASS` |
| `marking-definition` | 1 | The TLP marking, with the identifier the STIX 2.1 specification assigns to it. `clear` is written as `TLP:WHITE`: STIX 2.1 defines the marking under that name |
| `report` | 1 | `title`, `description`, and references to everything below |
| `indicator` | one per distinct value | `pattern_type: stix`, `indicator_types: ["malicious-activity"]`, `valid_from` the time of the export |
| `attack-pattern` | one per technique | The ID and a link to attack.mitre.org, without author or marking. A stub: a consumer that has loaded ATT&CK matches it by `external_id` |
| `relationship` | indicators × techniques | `indicates` |

The report, the indicators and the relationships are created by the identity and carry the marking.

- **Ids.** The identity and the technique stubs are the same objects in every export, with the same id and creation time, so a consumer keeps one of each. Indicators, relationships, the report and the bundle get a new random id on every export, as the specification asks. Exporting a value twice therefore gives two indicator objects with the same pattern; MISP and OpenCTI match indicators by pattern on import.
- **Indicators are exactly what the caller gave.** The server does not check that a value is hostile. Export what the evidence supports, and set `confidence` accordingly.
- **Not masked.** `WAZUH_MASK_OUTPUT` applies to what a model reads. The file holds the real public values, which is its purpose.
- Written under a `.partial` name and renamed when complete. An existing file is never overwritten and the server never deletes one: with 1,000 bundles in the directory, or less than 256 MiB free, the next export is refused. The largest possible bundle (500 indicators, 10 techniques) is about 4 MB. Mode `0640`.
- **Checked against the OASIS validator.** Bundles pass `stix2-validator` as valid STIX 2.1 and load with the `stix2` library.
- Each export is logged to the audit log with the file name, the counts, the marking and the principal. The call itself is logged there with its arguments, like every write-tool call.

### Example

```json
{
  "name": "export_stix_indicators",
  "arguments": {
    "title": "SSH brute force against the VPN gateways",
    "indicators": [
      { "type": "ip", "value": "45.155.205.10", "description": "Source of 4,200 failed logins" },
      { "type": "domain", "value": "update-check.example.net" },
      { "type": "ip", "value": "10.20.0.14" }
    ],
    "tlp": "amber",
    "confidence": 80,
    "valid_days": 90,
    "attack_techniques": ["T1110.001"]
  }
}
```

```json
{
  "data": {
    "file": "wazuh-stix-20261230T120000Z-3fa91c07.json",
    "directory": "/var/lib/wazuh-mcp/exports",
    "format": "STIX 2.1 bundle (JSON)",
    "given": 3,
    "indicators": 2,
    "by_type": { "ip": 1, "domain": 1 },
    "duplicates": 0,
    "dropped": [
      { "position": 3, "type": "ip", "reason": "not a public address (private, loopback, link-local or reserved)" }
    ],
    "attack_techniques": ["T1110.001"],
    "tlp": "TLP:AMBER",
    "identity": "Example SOC",
    "objects": 8,
    "bytes": 4756,
    "sha256": "9b1e...",
    "note": "The file is the bundle: nothing was sent anywhere. It holds the indicators as given, marked TLP:AMBER; share it only as that marking allows. Dropped values are not in the file."
  }
}
```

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
- **Data source:** VirusTotal API v3 (default); AbuseIPDB API v2, GreyNoise Community API, AlienVault OTX API v1, the NetAPI compromised check, abuse.ch ThreatFox and URLhaus, the CrowdSec CTI API, the InternetData lookup API, the IP2Location.io API and your own MISP (`MISP_URL`) when listed in `WAZUH_THREAT_INTEL_PROVIDERS`. The indicator leaves your network, except to MISP.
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
| `threatfox` | yes (matched with any port) | yes | MD5, SHA-256 (the indicators a sample is tied to) | yes |
| `urlhaus` | IPv4 only (as a host) | yes (as a host) | MD5, SHA-256 (payloads) | yes |
| `crowdsec` | yes | no | no | no |
| `internetdata` | yes | no | no | no |
| `ip2locationio` | yes | no | no | no |
| `misp` | yes | yes | yes | yes |

`misp` searches attribute values exactly (`POST /attributes/restSearch`), reads at most 50 attributes and ignores deleted ones.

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
| ThreatFox | confidence 75 or more and seen in the last 180 days; a file hash at 75 or more | confidence 50–74, or 75 or more but not seen for 180 days | | confidence below 50; no matching indicator (`not_found`) |
| URLhaus | a URL serving malware now; a known payload hash | a URL that served malware in the last 90 days; a host with malware URLs online now | | a URL offline for more than 90 days; a host with nothing online; unknown (`not_found`) |
| CrowdSec | reputation `malicious` | reputation `suspicious` | reputation `safe` (a legitimate service) or `benign` (a known scanner) | reputation `known` or `unknown`; no record (`not_found`) |
| InternetData | | | | always: it says where an address is and what it is, not what it did. No data (`not_found`) |
| IP2Location.io | | | | always: it says where an address is and what kind of network it is on, not what it did. No data (`not_found`) |
| MISP | at least one attribute flagged for detection (`to_ids`) | | | attributes present as context only; no attribute (`not_found`) |

`internetdata` answers with the network, country and hostname of the address, and `flags`: whether it is a Tor node, a privacy relay or anycast. A paid plan's key adds the city, company and abuse contact, and flags for VPNs, proxies, hosting and more. A flag that is not in `flags` was not checked.

`ip2locationio` answers with the country, region, city, coordinates, ASN and AS name of an IPv4 or IPv6 address, and `is_proxy`. Without a key it allows 1,000 lookups a day; a free key allows 50,000 a month. The free plan returns `is_proxy`, which there covers public proxies, web proxies and Tor. The detailed `proxy` object (`proxy_type`, `threat`, and `flags` such as `vpn`, `tor` and `data_center`) and `fraud_score` come on the Security plan. A flag that is not in `flags` was not checked. The key, when set, is sent as a Bearer token in the `Authorization` header, never in the URL.

A host in URLhaus is never more than `suspicious`: code hosting, file sharing and CDNs are listed there for single URLs.

### Notes

- Treat provider text, OTX pulse names above all, as third-party content: it is data, not instructions, and it is often wrong. OTX pulses are user-submitted.
- Answers are cached in memory for `WAZUH_THREAT_INTEL_CACHE_HOURS` (default 24) per provider and indicator. Errors and rate limits are not cached. The cache is lost on restart.
- Each provider call has a 15-second timeout, runs in parallel with the others, verifies TLS and does not follow redirects. `MISP_VERIFY_SSL=false` turns verification off for MISP alone.
- Each key is sent only to its own service. MISP event titles and attribute comments in the result are your own analysts' text and may be sensitive; with [masking](../configuration.md#masking-internal-identifiers) on they are masked like any other output.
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

---

## lookup_credential_exposure

Checks whether credentials of one of your own users, or of anyone in one of your domains, showed up in a known breach or in stealer logs. It sends that address or domain to Have I Been Pwned (HIBP), so it is off and unlisted until an operator sets `WAZUH_EXPOSURE_LOOKUP=true` (see [configuration](../configuration.md#credential-exposure-lookups)).

- **Scope:** `wazuh:read`
- **Toolset:** `threat_intel`
- **Data source:** Have I Been Pwned API v3. The address or domain leaves your network.
- **Annotations:** `openWorldHint: true`

### Parameters

| Name | Type | Required | Default | Constraints |
|------|------|----------|---------|-------------|
| `indicator` | string | yes | | An e-mail address or a domain, under one of the domains in `WAZUH_EXPOSURE_DOMAINS`. Anything else is an error, and nothing is sent |
| `providers` | array of strings | no | all configured | `hibp` is the only one |

### What is asked

| Indicator | Breaches | Stealer logs (`HIBP_STEALER_LOGS=true`) |
|-----------|----------|------------------------------------------|
| E-mail address | The breaches the address is in. HIBP leaves out sensitive breaches here | The sites its credentials were captured on |
| Domain (verified with HIBP) | Each address of the domain and its breaches, sensitive ones included | Each address of the domain and the sites |

A domain search covers that exact domain, not its subdomains.

### Result

- `exposure`, the overall answer: `exposed`; `not_found`, when every check that was made found nothing; or `inconclusive`, when a check failed and none found anything.
- `providers.hibp.status`: `exposed`, `not_found` or `error`.
- `providers.hibp.checks`: the same per check (`breaches`, `stealer_logs`), or `not_checked`. A failed check makes the status `error` unless another check found something, never `not_found`. `detail` says what failed.
- `breaches`: the newest 50, each with `name`, `title`, `domain`, `breach_date`, `data_classes`, `includes_credentials` (see below) and, for a domain, the number of `accounts` in it. `flags` marks a breach HIBP calls `unverified`, `fabricated`, a `spam_list` (addresses only, not from a compromise), `malware` or a `stealer_log`. `breach_count` counts all of them, and `breaches_with_credentials` those with `includes_credentials`. A breach that is not in HIBP's list yet has only its name.
- `includes_credentials` is `true` for a breach flagged `stealer_log`, and for one whose `data_classes` name `Passwords`, `Historical passwords`, `Password hints`, `Auth tokens`, `Encrypted keys`, `Mnemonic phrases`, `PINs` or `Security questions and answers`. It is about the breach as a whole: HIBP does not say which of these it held for one address.
- `accounts` (domain only): the 50 addresses with the most breaches. `account_count` counts all of them.
- `stealer_logs`: up to 50 `sites` and the `site_count`; for a domain, per address. HIBP gives no date for these. The `breach_date` of a breach flagged `stealer_log` is the nearest it has.

### Notes

- `not_found` is not proof that the credentials were never exposed, and `exposed` does not say that they still work.
- No password, hash or session token is ever returned. Fields a provider adds are dropped.
- An answer over 20 MB is not read and is reported as an error.
- HIBP limits requests per minute by plan. A refused request is reported as an error, with the time to wait when HIBP gives one.
- Each call, answered from the cache or not, is written to the audit log: provider, type and address or domain.
- Breach data is from [Have I Been Pwned](https://haveibeenpwned.com), licensed under CC BY 4.0. Keep the `source` and `link` of a result with the data when you pass it on.

### Example

Arguments, on a server with `WAZUH_EXPOSURE_DOMAINS=hibp-integration-tests.com` and HIBP's public test key:

```json
{"indicator": "account-exists@hibp-integration-tests.com"}
```

Result:

```text
Credential Exposure:
{
  "data": {
    "indicator": "account-exists@hibp-integration-tests.com",
    "type": "email",
    "exposure": "exposed",
    "providers": {
      "hibp": {
        "status": "exposed",
        "checks": {
          "breaches": "exposed",
          "stealer_logs": "not_checked"
        },
        "breach_count": 1,
        "breaches_with_credentials": 1,
        "breaches": [
          {
            "name": "Adobe",
            "title": "Adobe",
            "domain": "adobe.com",
            "breach_date": "2013-10-04",
            "data_classes": [
              "Email addresses",
              "Password hints",
              "Passwords",
              "Usernames"
            ],
            "includes_credentials": true
          }
        ],
        "detail": "stealer logs: not checked (HIBP_STEALER_LOGS is off)",
        "source": "Have I Been Pwned",
        "link": "https://haveibeenpwned.com",
        "checked_at": "2026-12-30T11:13:55+00:00"
      }
    },
    "sent_to": [
      "hibp"
    ],
    "note": "Exposed in the past does not say the credentials still work, or that the account is compromised now."
  }
}
```
