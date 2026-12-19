# Vulnerabilities

Tools in the `vulnerabilities` toolset. All four read vulnerability state on the Wazuh Indexer: `wazuh-states-vulnerabilities-*` on Wazuh 4.x, the `wazuh-states-vulnerabilities` alias on 5.x (agent fields under `wazuh.agent`, returned as `agent` as on 4.x). The Manager API's `/vulnerability` endpoint was removed in Wazuh 4.8.0, so these tools require Wazuh 4.8.0 – 4.14.11 or 5.0.0 with the vulnerability detection module enabled, and `WAZUH_INDEXER_HOST` configured. Without the Indexer they return an `isError` result.

| Tool | Purpose |
|------|---------|
| [`get_wazuh_vulnerabilities`](#get_wazuh_vulnerabilities) | Vulnerability records with agent and severity filters |
| [`get_wazuh_critical_vulnerabilities`](#get_wazuh_critical_vulnerabilities) | Critical-severity records only |
| [`get_wazuh_vulnerability_summary`](#get_wazuh_vulnerability_summary) | Counts by severity (aggregation) |
| [`get_vulnerability_priorities`](#get_vulnerability_priorities) | Every open CVE ranked by exploitation evidence (CISA KEV, FIRST EPSS) |

Conventions shared by all tools are described in the [tool reference overview](README.md).

## Vulnerability intelligence

Wazuh rates a finding by CVSS, which says how bad exploitation would be, not how likely it is. With `WAZUH_VULN_INTEL=true` the server adds two public sources that answer the second question:

- **CISA Known Exploited Vulnerabilities (KEV):** CVEs with evidence of exploitation in the wild, with CISA's remediation due date and whether ransomware campaigns are known to use them.
- **FIRST EPSS:** for each published CVE, the probability that exploitation activity is seen in the next 30 days, and its percentile among all scored CVEs.

The server downloads both feeds whole, at most once per `WAZUH_VULN_INTEL_REFRESH_HOURS` (default 24), and looks CVEs up locally. No CVE id or anything else from your Wazuh is sent to CISA or FIRST. Sites without internet access can point `WAZUH_VULN_KEV_URL` and `WAZUH_VULN_EPSS_URL` at an internal mirror or a mounted file; see [configuration](../configuration.md#optional-integrations).

Each CVE gets a priority from that evidence only:

| Priority | Rule |
|----------|------|
| `act` | Listed in KEV |
| `attend` | Not in KEV; EPSS at or above `WAZUH_VULN_EPSS_THRESHOLD` (default `0.1`) |
| `track` | Not in KEV; EPSS below the threshold |
| `unknown` | A feed needed to decide is unavailable, the CVE has no EPSS score, or the id is not a CVE |

- The names follow CISA's SSVC outcomes, but this is not an SSVC decision: SSVC also weighs automatability, technical impact and mission prevalence, which these feeds do not carry. The priority does not know how exposed an asset is or what it is worth to you.
- A missing feed never lowers a priority. Without KEV, a CVE below the threshold is `unknown`, not `track`, and a CVE listed in KEV can only reach `attend` (on its EPSS score). Without EPSS, only KEV entries are ranked.
- When a feed cannot be downloaded, the result carries a [completeness notice](README.md#output-handling) naming it. If an earlier copy is loaded, it is used and the notice says how old it is. A failed download is retried after 15 minutes, not on every call.
- The first tool call after start-up, and the first after each refresh interval, downloads the feeds (about 5 MB together) and parses them, which takes a few seconds.

With the feature on, `get_wazuh_vulnerabilities` and `get_wazuh_critical_vulnerabilities` add `exploit_intel` to each record and to each `group_by: "cve"` group:

```json
"exploit_intel": {
  "kev": {"vulnerability_name": "Apache Log4j2 Remote Code Execution Vulnerability", "date_added": "2021-12-10", "due_date": "2021-12-24", "known_ransomware_campaign_use": "Known"},
  "epss": {"score": 0.99999, "percentile": 1.0},
  "priority": "act",
  "priority_reason": "listed in CISA KEV (known exploited), due 2021-12-24"
}
```

`kev` is `false` when the catalog was checked and the CVE is not in it, and `null` when the catalog is unavailable. `epss` is `null` when the CVE has no score or the EPSS feed is unavailable. Package and agent groups have no single CVE and get no `exploit_intel`. With the feature off, results are unchanged.

---

## get_wazuh_vulnerabilities

Returns vulnerability records, optionally filtered by agent and severity.

- **Scope:** `wazuh:read`
- **Data source:** Indexer, `wazuh-states-vulnerabilities-*`

### Parameters

| Name | Type | Required | Default | Constraints |
|------|------|----------|---------|-------------|
| `agent_id` | string | no | none | Agent ID, exact match on `agent.id` |
| `severity` | string | no | none | `low`, `medium`, `high`, `critical` (case-insensitive; matched against `vulnerability.severity`) |
| `group_by` | string | no | none | `cve`, `package`, `agent`. Return aggregated counts instead of records |
| `min_score` | number | no | none | 0 to 10, minimum `vulnerability.score.base` |
| `package_name` | string | no | none | Exact, case-sensitive match on `package.name`, max 256 characters |
| `limit` | integer | no | `100` | 1 to 500. Number of groups with `group_by` |
| `compact` | boolean | no | `true` | Return essential fields only |

### Notes

- Records are not sorted by severity or date.
- Full records (`compact: false`) contain `id`, `cve`, `severity`, `description`, `reference`, `cvss_score` (CVSS base score), `under_evaluation`, `detected_at`, `published_at`, `agent` (`id`, `name`) and `package` (`name`, `version`, `architecture`).
- `under_evaluation` is null before Wazuh 4.10.0, which does not index it.
- In Wazuh 4.14.10 and later a full re-scan covers only connected agents and those the Manager's start disconnected; findings of other disconnected agents may be out of date.
- Compact records keep `id`, `cve`, `severity`, `description` (first 120 characters), `reference`, `published_at`, `package` (`name`, `version`) and `agent` (`id`, `name`). They omit `cvss_score`, `under_evaluation`, `detected_at` and `package.architecture`.
- A `_warning` is added when the match count reaches `limit`.
- With `group_by`, the result covers every matching finding, not just `limit` documents: `total_findings`, `affected_agents`, `total_groups` and `groups`. Each group has `findings` and `max_score`, plus `cve`, `severity`, `affected_agents`, `top_packages` (`cve`); `package`, `affected_agents`, `unique_cves` (`package`); or `agent`, `unique_cves`, `top_packages` (`agent`). CVE and package groups are ordered by affected agents, agent groups by findings. Distinct counts are approximate on large sets, and so is the ranking when the index has several shards and more than 5000 groups. With a CCS `*` cluster, equal agent IDs from different clusters count as one agent. A `_warning` is added when there are more groups than `limit`. Grouped results are always JSON, also with `RESPONSE_FORMAT=gcf`.

### Example

Arguments:

```json
{"severity": "high", "limit": 10, "compact": false}
```

Result:

```text
Vulnerabilities:
{
  "data": {
    "affected_items": [
      {
        "id": "CVE-2024-25062",
        "cve": "CVE-2024-25062",
        "severity": "High",
        "description": "An issue was discovered in libxml2 before 2.11.7 and 2.12.x before 2.12.5.",
        "reference": "https://nvd.nist.gov/vuln/detail/CVE-2024-25062",
        "cvss_score": 7.5,
        "under_evaluation": false,
        "detected_at": "2026-09-18T03:14:22.000Z",
        "published_at": "2024-02-04T23:15:08Z",
        "agent": {"id": "005", "name": "db-01"},
        "package": {"name": "libxml2", "version": "2.9.13+dfsg-1ubuntu0.3", "architecture": "amd64"}
      }
    ],
    "total_affected_items": 1,
    "total_failed_items": 0,
    "failed_items": []
  }
}
```

---

## get_wazuh_critical_vulnerabilities

Returns vulnerability records whose severity is `Critical`, across all agents.

- **Scope:** `wazuh:read`
- **Data source:** Indexer, `wazuh-states-vulnerabilities-*`

### Parameters

| Name | Type | Required | Default | Constraints |
|------|------|----------|---------|-------------|
| `agent_id` | string | no | none | Agent ID, exact match on `agent.id` |
| `group_by` | string | no | none | `cve`, `package`, `agent`. Return aggregated counts instead of records |
| `min_score` | number | no | none | 0 to 10, minimum `vulnerability.score.base` |
| `package_name` | string | no | none | Exact, case-sensitive match on `package.name`, max 256 characters |
| `limit` | integer | no | `50` | 1 to 500. Number of groups with `group_by` |
| `compact` | boolean | no | `true` | Return essential fields only |

### Notes

- Equivalent to `get_wazuh_vulnerabilities` with `severity: "critical"`. Record fields, `group_by` and compact behaviour are the same.

### Example

Arguments:

```json
{"limit": 1}
```

Result (compact, pretty-printed):

```text
Critical Vulnerabilities:
{
  "data": {
    "affected_items": [
      {
        "id": "CVE-2024-5535",
        "severity": "Critical",
        "cve": "CVE-2024-5535",
        "description": "Issue summary: Calling the OpenSSL API function SSL_select_next_proto with an empty supported client protocols buffer ma...",
        "reference": "https://nvd.nist.gov/vuln/detail/CVE-2024-5535",
        "published_at": "2024-06-27T11:15:00Z",
        "package": {"name": "openssl", "version": "3.0.2-0ubuntu1.10"},
        "agent": {"id": "003", "name": "web-01"}
      }
    ],
    "total_affected_items": 1,
    "total_failed_items": 0,
    "failed_items": []
  },
  "_warning": "Results may be truncated (1 items returned, limit was 1). Use more specific filters (time_range, agent_id, rule_id, level) or increase limit for complete results."
}
```

---

## get_wazuh_vulnerability_summary

Returns vulnerability counts by severity using an Indexer aggregation, so the counts cover every matching record.

- **Scope:** `wazuh:read`
- **Data source:** Indexer, `wazuh-states-vulnerabilities-*` (aggregation query)

### Parameters

| Name | Type | Required | Default | Constraints |
|------|------|----------|---------|-------------|
| `time_range` | string | no | none | `1d`, `7d`, `30d`. Counts only vulnerabilities whose `vulnerability.detected_at` falls within the window |
| `agent_id` | string | no | none | Counts only vulnerabilities on this agent |

### Notes

- Without `time_range`, the summary covers every vulnerability currently present in the index (all open findings), regardless of when it was detected. With it, only findings first detected inside the window are counted.
- `by_severity` uses the severity values as stored in the index (`Critical`, `High`, `Medium`, `Low`, and any others present). `critical`, `high`, `medium` and `low` repeat those four counts, with `0` when absent.
- `total_vulnerabilities` counts records; `affected_agents` is the number of distinct agent IDs among them.

### Example

Arguments:

```json
{"time_range": "7d"}
```

Result:

```text
Vulnerability Summary:
{
  "data": {
    "total_vulnerabilities": 639,
    "affected_agents": 3,
    "by_severity": {"Medium": 412, "High": 157, "Low": 61, "Critical": 9},
    "critical": 9,
    "high": 157,
    "medium": 412,
    "low": 61
  }
}
```

---

## get_vulnerability_priorities

Ranks every CVE open in the environment by exploitation evidence: CVEs in CISA KEV first, then CVEs whose EPSS score is at or above the threshold. Each comes with the number of affected agents, some of their names, and the packages it was found in. Requires `WAZUH_VULN_INTEL=true`; without it the tool returns an `isError` result explaining how to enable it.

- **Scope:** `wazuh:read`
- **Data source:** Indexer, `wazuh-states-vulnerabilities-*` (composite aggregation), plus the downloaded KEV and EPSS feeds

### Parameters

| Name | Type | Required | Default | Constraints |
|------|------|----------|---------|-------------|
| `agent_id` | string | no | none | Only rank CVEs open on this agent |
| `limit` | integer | no | `20` | 1 to 200. CVEs listed per priority band; `priority_counts` covers all of them |

### Notes

- The tool pages through every distinct CVE in the index, not a top-N sample, so a KEV entry on a single agent is not missed. It stops after 50,000 distinct CVEs, sets `cves_truncated` and adds a completeness notice.
- `act` is ordered by affected agents, then EPSS; `attend` by EPSS, then affected agents. `track` and `unknown` are counted, not listed.
- `affected_agents` is a distinct count, exact below 1000 agents per CVE and approximate above. `agents` lists up to five names, `packages` up to three.
- `feeds` shows where each feed came from, when it was downloaded, its version (KEV `catalog_version`, EPSS `model_version` and `score_date`), whether it is older than the refresh interval (`stale`), and the last download error.
- Priority comes from exploitation evidence only; see [vulnerability intelligence](#vulnerability-intelligence).

### Example

Arguments:

```json
{"limit": 2}
```

Result (shortened):

```text
Vulnerability Priorities:
{
  "data": {
    "scope": "all agents",
    "total_findings": 1873,
    "distinct_cves": 412,
    "cves_truncated": false,
    "priority_counts": {"act": 3, "attend": 17, "track": 380, "unknown": 12},
    "act": [
      {
        "cve": "CVE-2021-44228",
        "findings": 4,
        "affected_agents": 4,
        "agents": ["app-01", "app-02", "build-01", "web-01"],
        "packages": ["liblog4j2-java"],
        "severity": "Critical",
        "max_score": 10.0,
        "kev": {"vulnerability_name": "Apache Log4j2 Remote Code Execution Vulnerability", "date_added": "2021-12-10", "due_date": "2021-12-24", "known_ransomware_campaign_use": "Known"},
        "epss": {"score": 0.99999, "percentile": 1.0},
        "priority": "act",
        "priority_reason": "listed in CISA KEV (known exploited), due 2021-12-24"
      }
    ],
    "attend": [ ... ],
    "act_not_listed": 1,
    "attend_not_listed": 15,
    "feeds": {
      "kev": {"source": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", "available": true, "entries": 1861, "downloaded_at": "2026-12-19T13:02:11+00:00", "stale": false, "catalog_version": "2026.12.18"},
      "epss": {"source": "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz", "available": true, "entries": 430779, "downloaded_at": "2026-12-19T13:02:13+00:00", "stale": false, "model_version": "v2026.06.15", "score_date": "2026-12-19T12:00:20Z"},
      "epss_threshold": 0.1
    },
    "note": "Priority comes from exploitation evidence only (CISA KEV, FIRST EPSS), not from asset exposure or business impact. 'unknown' means a feed was unavailable or the CVE has no EPSS score; it is not low risk."
  }
}
```
