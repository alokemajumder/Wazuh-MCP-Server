# Agents

Tools in the `agents` toolset. On Wazuh 4.x they read from the Wazuh Manager API and do not need the Indexer, except `search_installed_software` and `search_process_inventory`, which read the inventory indices on both versions. On Wazuh 5.x the process, port, service, hotfix, OS and package inventories come from the Indexer (`wazuh-states-inventory-*`), because 5.0 removed the syscollector endpoints.

| Tool | Purpose | Manager API endpoint |
|------|---------|----------------------|
| [`get_wazuh_agents`](#get_wazuh_agents) | List agents, optionally filtered | `GET /agents` |
| [`get_wazuh_running_agents`](#get_wazuh_running_agents) | List active agents | `GET /agents?status=active` |
| [`check_agent_health`](#check_agent_health) | Status summary for one agent | `GET /agents` |
| [`get_agent_processes`](#get_agent_processes) | Process inventory for one agent | `GET /syscollector/{agent_id}/processes` |
| [`get_agent_ports`](#get_agent_ports) | Open-port inventory for one agent | `GET /syscollector/{agent_id}/ports` |
| [`get_agent_services`](#get_agent_services) | Service inventory for one agent | `GET /syscollector/{agent_id}/services` |
| [`get_agent_hotfixes`](#get_agent_hotfixes) | Installed Windows updates for one agent | `GET /syscollector/{agent_id}/hotfixes` |
| [`get_agent_os`](#get_agent_os) | Operating system of one agent | `GET /syscollector/{agent_id}/os` |
| [`get_agent_packages`](#get_agent_packages) | Installed version of one package on one agent | `GET /syscollector/{agent_id}/packages` |
| [`search_installed_software`](#search_installed_software) | Which agents have a package, across the fleet | none (Indexer); `GET /agents` for coverage |
| [`search_process_inventory`](#search_process_inventory) | Which agents run a process, across the fleet | none (Indexer); `GET /agents` for coverage |
| [`get_agent_configuration`](#get_agent_configuration) | Agent group configuration | `GET /agents`, `GET /groups/{group}/configuration` |

Agent IDs are 1 to 5 digits and are zero-padded to three digits (`"3"` becomes `"003"`). Conventions shared by all tools are described in the [tool reference overview](README.md).

---

## get_wazuh_agents

Returns agents from the Manager API, optionally filtered by ID, status, OS platform, group or name, one page at a time.

- **Scope:** `wazuh:read`
- **Data source:** Manager API, `GET /agents`

### Parameters

| Name | Type | Required | Default | Constraints |
|------|------|----------|---------|-------------|
| `agent_id` | string | no | none | Agent ID; sent as `agents_list` |
| `status` | string | no | none | `active`, `disconnected`, `never_connected`, `pending` |
| `os_platform` | string | no | none | Platform as the Manager reports it (`windows`, `ubuntu`, `centos`, `darwin`); letters, digits, `. - _` |
| `group` | string | no | none | Agent group name |
| `name` | string | no | none | Exact agent name |
| `limit` | integer | no | `100` | 1 to 1000 |
| `offset` | integer | no | `0` | Records to skip |
| `select` | array of strings | no | all fields | Field names, e.g. `["id", "name", "status", "os.name"]` |

### Notes

- `page` is added to the Manager response: `total_matches`, `returned`, `offset`, `has_more` and `next_offset` (`null` on the last page). Filters apply before paging, so `total_matches` counts the matching records, not the whole inventory. To read everything, repeat the call with `offset` set to `page.next_offset` while `has_more` is true.
- `select` returns only the named fields (at most 20; dotted names such as `scan.time` for nested ones), which keeps large pages small. The 4.x Manager adds `agent_id` to every record whatever is selected.
- Otherwise the Manager API response is returned unchanged: `data.affected_items` holds full agent records (`id`, `name`, `ip`, `status`, `os`, `version`, `lastKeepAlive`, `dateAdd`, `group`, `node_name` and other fields reported by the Manager), and `data.total_affected_items` is the Manager's total.

### Example

Arguments:

```json
{"status": "disconnected"}
```

Result:

```text
Wazuh Agents:
{
  "data": {
    "affected_items": [
      {
        "id": "007",
        "name": "win-ws-07",
        "ip": "10.0.4.37",
        "status": "disconnected",
        "os": {"name": "Microsoft Windows 11 Pro", "version": "10.0.22631", "platform": "windows"},
        "version": "Wazuh v4.14.11",
        "lastKeepAlive": "2026-09-22T17:03:44+00:00",
        "dateAdd": "2026-03-02T10:21:09+00:00",
        "group": ["default", "windows"],
        "node_name": "node01"
      }
    ],
    "total_affected_items": 1,
    "total_failed_items": 0,
    "failed_items": []
  },
  "message": "All selected items were returned",
  "error": 0
}
```

---

## get_wazuh_running_agents

Returns agents whose status is `active`.

- **Scope:** `wazuh:read`
- **Data source:** Manager API, `GET /agents?status=active`

### Parameters

None.

### Notes

- No `limit` is sent, so the Manager API's default page size applies. Use `get_wazuh_agents` with `status: "active"` and an explicit `limit` for larger fleets.
- The response has the same shape as `get_wazuh_agents`, under the label `Running Agents:`.

### Example

Arguments:

```json
{}
```

Result (one record shown):

```text
Running Agents:
{
  "data": {
    "affected_items": [
      {
        "id": "001",
        "name": "mail-01",
        "ip": "10.0.1.10",
        "status": "active",
        "os": {"name": "Ubuntu", "version": "22.04.4 LTS", "platform": "ubuntu"},
        "version": "Wazuh v4.14.11",
        "lastKeepAlive": "2026-09-24T09:42:10+00:00",
        "group": ["default", "linux"],
        "node_name": "node01"
      }
    ],
    "total_affected_items": 2,
    "total_failed_items": 0,
    "failed_items": []
  },
  "message": "All selected items were returned",
  "error": 0
}
```

---

## check_agent_health

Returns a status summary for one agent.

- **Scope:** `wazuh:read`
- **Data source:** Manager API, `GET /agents` with `agents_list` and a field selection

### Parameters

| Name | Type | Required | Default | Constraints |
|------|------|----------|---------|-------------|
| `agent_id` | string | yes | | Agent ID |

### Notes

- `health` is `healthy` when the agent's status is `active` and `unhealthy` for any other status. No other checks are performed.
- An unknown agent ID returns an `isError` result: `Agent <id> not found`.

### Example

Arguments:

```json
{"agent_id": "1"}
```

Result:

```text
Agent Health:
{
  "data": {
    "agent_id": "001",
    "name": "mail-01",
    "status": "active",
    "health": "healthy",
    "ip": "10.0.1.10",
    "os": {"name": "Ubuntu", "version": "22.04.4 LTS", "platform": "ubuntu"},
    "version": "Wazuh v4.14.11",
    "last_keep_alive": "2026-09-24T09:42:10+00:00",
    "date_add": "2026-01-12T08:00:03+00:00",
    "group": ["default", "linux"],
    "node_name": "node01"
  }
}
```

---

## get_agent_processes

Returns the syscollector process inventory for one agent, one page at a time, optionally filtered.

- **Scope:** `wazuh:read`
- **Data source:** Manager API, `GET /syscollector/{agent_id}/processes` (Wazuh 4.x); Indexer, `wazuh-states-inventory-processes` (Wazuh 5.x)

### Parameters

| Name | Type | Required | Default | Constraints |
|------|------|----------|---------|-------------|
| `agent_id` | string | yes | | Agent ID |
| `name` | string | no | | Exact process name, e.g. `w3wp.exe`. Letters, digits, spaces and `, - . + : _` |
| `name_contains` | string | no | | Part of the name, any case. Letters, digits, spaces and `. - _` |
| `pid` | integer | no | | Process ID |
| `ppid` | integer | no | | Parent process ID |
| `state` | string | no | | State as recorded, e.g. `S`, `R` |
| `euser` | string | no | | Effective user. Wazuh 4.x only; 5.x does not record it and the call is refused |
| `limit` | integer | no | `100` | 1 to 1000 |
| `offset` | integer | no | `0` | Records to skip. On 5.x `offset + limit` may not exceed 10,000 |
| `select` | array of strings | no | all fields | Field names, e.g. `["name", "pid", "ppid", "cmd", "scan.time"]` |

### Notes

- `page` is added to the Manager response: `total_matches`, `returned`, `offset`, `has_more` and `next_offset` (`null` on the last page). Filters apply before paging, so `total_matches` counts the matching records, not the whole inventory. To read everything, repeat the call with `offset` set to `page.next_offset` while `has_more` is true.
- `select` returns only the named fields (at most 20; dotted names such as `scan.time` for nested ones), which keeps large pages small. The 4.x Manager adds `agent_id` to every record whatever is selected.
- A busy server can hold more processes than one call returns (the limit is 1000). Without paging the rest was unreachable; `page.total_matches` shows how many there are.
- The character limits on `name` and `name_contains` are the ones the 4.x Manager API accepts. For a name with other characters, such as parentheses, search for a part of it with `name_contains`.
- To find which agents run a process, this tool needs one call per agent.
- Syscollector is a periodic inventory, not a live process list. Each record's `scan.time` shows when it was collected.
- The syscollector module must be enabled on the agent. On 4.x the Manager API response is returned unchanged. On 5.x the records are built from `wazuh-states-inventory-processes` with the same field names where 5.0 has the data (no `euser`, `vm_size` or `resident`).

### Example

Arguments:

```json
{"agent_id": "003", "limit": 2}
```

Result (one record shown):

```text
Agent Processes:
{
  "data": {
    "affected_items": [
      {
        "pid": "2207",
        "name": "nginx",
        "state": "S",
        "ppid": 1,
        "euser": "www-data",
        "cmd": "nginx: worker process",
        "vm_size": 57680,
        "resident": 6104,
        "start_time": 1727100100,
        "scan": {"id": 0, "time": "2026-09-24T09:30:02+00:00"},
        "agent_id": "003"
      }
    ],
    "total_affected_items": 2,
    "total_failed_items": 0,
    "failed_items": []
  },
  "message": "All selected items were returned",
  "error": 0
}
```

---

## get_agent_ports

Returns the syscollector network-port inventory for one agent, one page at a time, optionally filtered.

- **Scope:** `wazuh:read`
- **Data source:** Manager API, `GET /syscollector/{agent_id}/ports` (Wazuh 4.x); Indexer, `wazuh-states-inventory-ports` (Wazuh 5.x)

### Parameters

| Name | Type | Required | Default | Constraints |
|------|------|----------|---------|-------------|
| `agent_id` | string | yes | | Agent ID |
| `protocol` | string | no | | e.g. `tcp`, `udp`, `tcp6` |
| `local_port` | integer | no | | 0 to 65535 |
| `state` | string | no | | e.g. `listening` |
| `process` | string | no | | Exact name of the owning process |
| `limit` | integer | no | `100` | 1 to 1000 |
| `offset` | integer | no | `0` | Records to skip. On 5.x `offset + limit` may not exceed 10,000 |
| `select` | array of strings | no | all fields | Field names, e.g. `["local.port", "protocol", "process"]` |

### Notes

- `page` is added to the Manager response: `total_matches`, `returned`, `offset`, `has_more` and `next_offset` (`null` on the last page). Filters apply before paging, so `total_matches` counts the matching records, not the whole inventory. To read everything, repeat the call with `offset` set to `page.next_offset` while `has_more` is true.
- `select` returns only the named fields (at most 20; dotted names such as `scan.time` for nested ones), which keeps large pages small. The 4.x Manager adds `agent_id` to every record whatever is selected.
- Like processes, ports come from the periodic syscollector inventory. On 4.x the Manager API response is returned unchanged; on 5.x the records are built from `wazuh-states-inventory-ports` in the same shape.

### Example

Arguments:

```json
{"agent_id": "003", "limit": 2}
```

Result (one record shown):

```text
Agent Ports:
{
  "data": {
    "affected_items": [
      {
        "protocol": "tcp",
        "local": {"ip": "0.0.0.0", "port": 22},
        "remote": {"ip": "0.0.0.0", "port": 0},
        "state": "listening",
        "pid": 1123,
        "process": "sshd",
        "tx_queue": 0,
        "rx_queue": 0,
        "inode": 23114,
        "scan": {"id": 0, "time": "2026-09-24T09:30:05+00:00"},
        "agent_id": "003"
      }
    ],
    "total_affected_items": 2,
    "total_failed_items": 0,
    "failed_items": []
  },
  "message": "All selected items were returned",
  "error": 0
}
```

---

## get_agent_services

Returns the syscollector service inventory for one agent: Windows services, systemd units on Linux, launchd jobs on macOS.

- **Scope:** `wazuh:read`
- **Data source:** Manager API, `GET /syscollector/{agent_id}/services` (Wazuh 4.14.0 and later); Indexer, `wazuh-states-inventory-services` (Wazuh 5.x)

### Parameters

| Name | Type | Required | Default | Constraints |
|------|------|----------|---------|-------------|
| `agent_id` | string | yes | | Agent ID |
| `name` | string | no | | Exact service name, e.g. `W3SVC`, `ssh.service`. Letters, digits, spaces and `. - _` |
| `name_contains` | string | no | | Part of the name. Same characters |
| `state` | string | no | | State as recorded, e.g. `RUNNING`, `STOPPED` (Windows), `active`, `inactive` (systemd) |
| `limit` | integer | no | `100` | 1 to 1000 |
| `offset` | integer | no | `0` | Records to skip. On 5.x `offset + limit` may not exceed 10,000 |
| `select` | array of strings | no | all fields | Field names, e.g. `["service.name", "service.state", "service.start_type"]` |

### Notes

- Wazuh collects services from 4.14.0. On an older 4.x Manager the endpoint does not exist and the tool returns an error that says so. The agent must also be 4.14 or later to report them.
- Records are nested: `service` (`name`, `description`, `state`, `sub_state`, `start_type`, `enabled`, `type`, `exit_code` and others), `process` (`pid`, `executable`, `user_name`) and `file.path`. Which fields are filled depends on the operating system.
- On 4.x the endpoint has no filter parameters, so the filters are sent as a `q` query (`service.name=W3SVC;service.state=RUNNING`). The tool accepts letters, digits, spaces and `. - _` in these filters, the characters every supported Manager takes in `q`; for a name with others, such as `user@1000.service`, search for a part of it.
- `name_contains` ignores case on 5.x. On 4.x it is the Manager's `~` operator.
- `page` and `select` work as in [`get_agent_processes`](#get_agent_processes).
- It is the periodic inventory: a service stopped since the last scan still shows its old state. `scan.time` is when the record was taken.

### Example

```json
{"agent_id": "012", "name": "W3SVC", "select": ["service.name", "service.state", "service.start_type", "process.pid"]}
```

```text
Agent Services:
{
  "data": {
    "affected_items": [
      {"service": {"name": "W3SVC", "state": "RUNNING", "start_type": "AUTO_START"}, "process": {"pid": 2456}}
    ],
    "total_affected_items": 1,
    "total_failed_items": 0,
    "failed_items": []
  },
  "page": {"total_matches": 1, "returned": 1, "offset": 0, "has_more": false, "next_offset": null}
}
```

---

## get_agent_hotfixes

Returns the Windows updates (KB numbers) installed on one agent.

- **Scope:** `wazuh:read`
- **Data source:** Manager API, `GET /syscollector/{agent_id}/hotfixes` (Wazuh 4.x); Indexer, `wazuh-states-inventory-hotfixes` (Wazuh 5.x)

### Parameters

| Name | Type | Required | Default | Constraints |
|------|------|----------|---------|-------------|
| `agent_id` | string | yes | | Agent ID |
| `hotfix` | string | no | | One update, e.g. `KB5034441`. Letters, digits and `. - _` |
| `limit` | integer | no | `100` | 1 to 1000 |
| `offset` | integer | no | `0` | Records to skip |

### Notes

- Only Windows agents report hotfixes. For any other agent the result is an empty list, which does not mean that updates are missing.
- With `hotfix`, an empty result on a Windows agent means that update is not in the inventory. Check `page.total_matches` without the filter first if the agent may have no inventory at all.
- A cumulative update replaces earlier ones, so a host can be patched against a CVE without listing the KB an advisory names. For "is this host vulnerable to CVE-x" use [`get_wazuh_vulnerabilities`](vulnerabilities.md#get_wazuh_vulnerabilities), which Wazuh computes from the same inventory.
- Each record is `hotfix` and `scan.time`.

### Example

```json
{"agent_id": "012", "hotfix": "KB5034441"}
```

```text
Agent Hotfixes:
{
  "data": {
    "affected_items": [
      {"hotfix": "KB5034441", "scan": {"id": 1795862734, "time": "2026-12-28T06:12:09+00:00"}}
    ],
    "total_affected_items": 1,
    "total_failed_items": 0,
    "failed_items": []
  },
  "page": {"total_matches": 1, "returned": 1, "offset": 0, "has_more": false, "next_offset": null}
}
```

---

## get_agent_os

Returns the operating system of one agent as its last syscollector scan recorded it.

- **Scope:** `wazuh:read`
- **Data source:** Manager API, `GET /syscollector/{agent_id}/os` (Wazuh 4.x); Indexer, `wazuh-states-inventory-system` (Wazuh 5.x)

### Parameters

| Name | Type | Required | Default | Constraints |
|------|------|----------|---------|-------------|
| `agent_id` | string | yes | | Agent ID |
| `select` | array of strings | no | all fields | Field names, e.g. `["os.name", "os.version", "os.build"]` |

### Notes

- [`get_wazuh_agents`](#get_wazuh_agents) also returns an `os` object, taken from the agent's registration. This tool reads the inventory, which adds the build number (the Windows patch level), the hostname and `scan.time`.
- 4.x returns `hostname`, `architecture`, `os` (`name`, `version`, `major`, `minor`, `build`, `platform`, `codename`), and the kernel fields `sysname`, `release` and `version`. On 5.x the record is `hostname`, `architecture` and `os` (the same names plus `type`, `full`, `kernel`, `patch`, `display_version` where recorded); 5.x has no `sysname`, `release` or `version`.
- One record, so there is no `page`. An empty list means the agent has no inventory yet.

### Example

```json
{"agent_id": "012"}
```

```text
Agent OS:
{
  "data": {
    "affected_items": [
      {
        "agent_id": "012",
        "hostname": "WEB-01",
        "architecture": "x86_64",
        "os": {"name": "Microsoft Windows Server 2019 Standard", "version": "10.0.17763.5329", "major": "10", "minor": "0", "build": "17763.5329"},
        "scan": {"id": 1795862734, "time": "2026-12-28T06:12:09+00:00"}
      }
    ],
    "total_affected_items": 1,
    "total_failed_items": 0,
    "failed_items": []
  }
}
```

---

## get_agent_packages

Returns the installed version of one package on one agent from the syscollector inventory, for
checking whether an advisory applies to a host when there is no vulnerability finding for it.

- **Scope:** `wazuh:read`
- **Data source:** Manager API, `GET /syscollector/{agent_id}/packages` (Wazuh 4.x); Indexer,
  `wazuh-states-inventory-packages` (Wazuh 5.x)

### Parameters

| Name | Type | Required | Default | Constraints |
|------|------|----------|---------|-------------|
| `agent_id` | string | yes | | Agent ID |
| `package_name` | string | yes | | Exact name, case-sensitive, at most 256 printable characters |
| `architecture` | string | no | all | Letters, digits, `_ . + -`, at most 32 characters |

### Notes

- `status` is `installed` when the inventory has the package and `not_found` when it doesn't.
  A failed inventory query (no permission, agent unknown, Indexer down) is returned as an error,
  not as `not_found`.
- A package installed for more than one architecture (for example `libc6` amd64 and i386) is
  listed once per architecture.
- `version` is the full string the package manager reports, including the distribution revision.
- `inventory_scan_time` is the newest syscollector scan time of the matches. The inventory is
  periodic, so a package changed since then may not be reflected.
- Names that only contain `package_name` (`bash-completion` for `bash`) are not returned.

### Example

Arguments:

```json
{"agent_id": "008", "package_name": "bash"}
```

Result:

```text
Agent Package:
{
  "data": {
    "agent_id": "008",
    "package_name": "bash",
    "architecture": null,
    "status": "installed",
    "packages": [
      {"name": "bash", "version": "5.1-6ubuntu1.1", "architecture": "amd64", "format": "deb", "vendor": "Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>"}
    ],
    "inventory_scan_time": "2026-12-15T09:12:44+00:00",
    "note": "From the periodic syscollector inventory, not a live query of the host."
  }
}
```

---

## search_installed_software

Searches the package inventory of every agent in one Indexer query: which hosts have software
matching a name, vendor, architecture or operating system. Use it for fleet questions ("which
hosts still have Office 2016?"); for one known package on one agent use
[`get_agent_packages`](#get_agent_packages).

- **Scope:** `wazuh:read`
- **Data source:** Indexer, `wazuh-states-inventory-packages-*` (Wazuh 4.13 and later) or
  `wazuh-states-inventory-packages` (Wazuh 5.x); on 4.x with `os_platform` also
  `wazuh-states-inventory-system-*`. Manager API `GET /agents` for the coverage figures.
- **Requires:** `WAZUH_INDEXER_HOST`. Wazuh 4.12 and older have no inventory index; the tool
  returns an error there instead of asking the Manager once per agent.

### Parameters

| Name | Type | Required | Default | Constraints |
|------|------|----------|---------|-------------|
| `name_contains` | string | no | | Part of the package name, any case. At most 256 printable characters; `*` and `?` are matched literally |
| `package_name` | string | no | | Exact name, case-sensitive |
| `vendor` | string | no | | Part of the vendor name, any case |
| `architecture` | string | no | all | Exact, any case. Letters, digits, `_ . + -`, at most 32 characters |
| `os_platform` | string | no | all | A platform as Wazuh reports it (`windows`, `ubuntu`, `centos`, `darwin`) or an OS type (`windows`, `linux`, `macos`, `unix`), any case |
| `agent_id` | string | no | all agents | Agent ID |
| `group_by` | string | no | | `package`, `version` or `agent` |
| `limit` | integer | no | 100 | 1–500 |
| `offset` | integer | no | 0 | `offset + limit` at most 10,000 |
| `coverage` | boolean | no | `true` | `false` skips the coverage figures and the Manager request |

All filters are combined with AND. Without any filter the whole inventory is listed, in pages.

### Result

| Field | Meaning |
|-------|---------|
| `total_matches` | Matching inventory records in the whole fleet (one per package, architecture and agent) |
| `affected_agents` | Distinct agents with at least one match |
| `returned`, `offset`, `has_more` | The page returned |
| `packages` | Records sorted by package name, then agent: `agent_id`, `agent_name`, `agent_ip`, `package_name`, `version`, `architecture`, `vendor`, `format`, `install_time`; on 5.x also `os` and `inventory_scan_time` |
| `groups` | With `group_by`, instead of `packages`, sorted by count. `package`: `installations`, `agents` and up to 20 `versions` with their counts. `version`: one row per name and version. `agent`: `matches` per agent. Counts cover the whole fleet, not the page |
| `total_groups` | Number of groups (`package` and `agent` only) |
| `coverage` | `agents_in_scope`, `agents_with_inventory`, `agents_without_inventory`, the first 25 of those in `without_inventory` (`id`, `name`, `status`, `version`, `os`), and `disconnected_agents_with_inventory` |
| `interpretation` | Present when the coverage limits what "not found" means |

### Notes

- **Not found is not the same as not installed.** An agent with syscollector disabled, or one that
  has not reported yet, has no inventory and can never match. `coverage` counts those agents within
  the scope set by `agent_id` and `os_platform`, and names the first 25. Agents that never
  connected are not expected to have an inventory and are left out. With an OS type in
  `os_platform`, agents known only to the Manager are placed by their platform: `windows`,
  `darwin` as `macos`, Solaris, AIX, HP-UX and the BSDs as `unix`, anything else as `linux`.
  When no agent matches the scope at all, `interpretation` says so instead of reporting an
  empty search. If the Manager cannot be
  reached the search still runs; `coverage` then has `agents_with_inventory` only and the result
  ends with a [completeness notice](README.md#output-handling).
- **Versions are not compared.** Version strings do not sort ("16.0.10" comes before "16.0.9"), and
  product years are part of the name on Windows ("Microsoft Office Professional Plus 2016"). The
  tool returns names and versions as recorded; group by `package` or `version` to see what exists,
  then decide which are too old.
- **The inventory is periodic**, not a live query of the host. On 5.x `inventory_scan_time` is when
  the record last changed. The 4.x index has no time field, and its records carry no operating
  system, so `os` is absent and `os_platform` is resolved through the system inventory index.
  Agents listed as disconnected keep the inventory from before they disconnected.
- Above 40,000 agents `affected_agents` and the per-group `agents` are estimates. With
  `group_by: "version"`, records without a version are not grouped; `matches_without_version`
  counts them.
- Partial name and vendor matches are wildcard queries on keyword fields. An Indexer with
  `search.allow_expensive_queries: false` refuses them, and the error says so.

### Example

Arguments:

```json
{"name_contains": "office", "vendor": "microsoft", "os_platform": "windows", "limit": 2}
```

Result:

```text
Installed Software:
{
  "data": {
    "wazuh_major_version": 4,
    "index": "wazuh-states-inventory-packages-*",
    "filters": {"name_contains": "office", "vendor": "microsoft", "os_platform": "windows"},
    "total_matches": 42,
    "affected_agents": 18,
    "offset": 0,
    "returned": 2,
    "has_more": true,
    "packages": [
      {"agent_id": "014", "agent_name": "fin-ws-03", "agent_ip": "192.0.2.14", "package_name": "Microsoft Office LTSC Professional Plus 2021", "version": "16.0.14332.20706", "architecture": "x86_64", "vendor": "Microsoft Corporation", "format": "win"},
      {"agent_id": "002", "agent_name": "hr-ws-01", "agent_ip": "192.0.2.2", "package_name": "Microsoft Office Professional Plus 2016", "version": "16.0.4266.1001", "architecture": "x86_64", "vendor": "Microsoft Corporation", "format": "win"}
    ],
    "coverage": {
      "agents_with_inventory": 168,
      "agents_in_scope": 171,
      "agents_without_inventory": 3,
      "without_inventory": [
        {"id": "031", "name": "lab-ws-07", "status": "active", "version": "Wazuh v4.14.12", "os": "Microsoft Windows 10 Pro"}
      ]
    },
    "interpretation": "3 agent(s) in scope have no package inventory (syscollector disabled or not reported yet). For them this search says nothing: not found is not the same as not installed."
  }
}
```

The same question as counts, to see which products and versions exist before listing hosts:

```json
{"name_contains": "office", "vendor": "microsoft", "group_by": "package"}
```

```text
    "groups": [
      {"package_name": "Microsoft Office Professional Plus 2016", "installations": 11, "agents": 11, "versions": {"16.0.4266.1001": 9, "16.0.4849.1000": 2}},
      {"package_name": "Microsoft Office LTSC Professional Plus 2021", "installations": 7, "agents": 7, "versions": {"16.0.14332.20706": 7}}
    ]
```

---

## search_process_inventory

Searches the process inventory of every agent in one Indexer query: which hosts run a process
matching a name or a command line. Use it for fleet questions ("which servers run w3wp.exe?");
for the full process list of one agent use [`get_agent_processes`](#get_agent_processes).

- **Scope:** `wazuh:read`
- **Data source:** Indexer, `wazuh-states-inventory-processes-*` (Wazuh 4.13 and later) or
  `wazuh-states-inventory-processes` (Wazuh 5.x); on 4.x with `os_platform` also
  `wazuh-states-inventory-system-*`. Manager API `GET /agents` for the coverage figures.
- **Requires:** `WAZUH_INDEXER_HOST`. Wazuh 4.12 and older have no inventory index; the tool
  returns an error there instead of asking the Manager once per agent.

### Parameters

| Name | Type | Required | Default | Constraints |
|------|------|----------|---------|-------------|
| `name` | string | no | | Exact process name, case-sensitive, e.g. `w3wp.exe` |
| `name_contains` | string | no | | Part of the name, any case |
| `command_line_contains` | string | no | | Part of the command line, any case, e.g. `-EncodedCommand` |
| `os_platform` | string | no | | Platform as Wazuh reports it (`windows`, `ubuntu`, `darwin`) or OS type (`linux`, `macos`) |
| `agent_id` | string | no | all agents | Agent ID |
| `group_by` | string | no | | `process` or `agent`: counts for the whole fleet instead of records |
| `limit` | integer | no | `100` | 1 to 500 |
| `offset` | integer | no | `0` | `offset + limit` at most 10,000 |
| `coverage` | boolean | no | `true` | Report agents in scope without a process inventory |

Text filters take up to 256 characters without control characters. All filters are combined with AND; with none, the tool lists the whole inventory.

### Notes

- **It is an inventory, not a live view.** Syscollector scans on an interval (one hour by default). A process started since the last scan is missing, and one that has exited is still listed. A short-lived process may never appear. For "is it running now" on one host, this is the last scan's answer.
- `coverage` works as in [`search_installed_software`](#search_installed_software): `agents_in_scope`, `agents_with_inventory` and up to 25 agents without one. For those agents nothing was searched, so "not found" does not mean "not running"; `interpretation` says so in words.
- `group_by: "process"` returns, per process name, the number of instances and agents and up to 50 agent names (`agent_names_not_listed` when there are more). Names differing only in case (`w3wp.exe`, `W3WP.EXE`) are separate groups.
- `group_by: "agent"` returns the number of matching processes per agent, which is the short answer to "which hosts run it".
- Records carry `agent_id`, `agent_name`, `agent_ip`, `name`, `pid`, `ppid`, `command_line` (first 500 characters), `state` and `start_time` where recorded. On 5.x also `os` and `inventory_scan_time`. The index holds no user.
- The 4.x index does not limit the length of `process.command_line`; the 5.x one does not index command lines longer than 4,096 characters, so `command_line_contains` cannot find those.
- Partial matches are wildcard queries (`*text*`) and cost more than exact ones on a large fleet. Prefer `name` when the exact name is known.

### Example

Which Windows hosts run IIS worker processes:

```json
{"name_contains": "w3wp", "os_platform": "windows", "group_by": "agent"}
```

```text
Process Inventory:
{
  "data": {
    "wazuh_major_version": 4,
    "index": "wazuh-states-inventory-processes-*",
    "filters": {"name_contains": "w3wp", "os_platform": "windows"},
    "total_matches": 54,
    "affected_agents": 7,
    "offset": 0,
    "group_by": "agent",
    "returned": 7,
    "has_more": false,
    "total_groups": 7,
    "groups": [
      {"agent_id": "012", "agent_name": "WEB-01", "matches": 14},
      {"agent_id": "013", "agent_name": "WEB-02", "matches": 12}
    ],
    "coverage": {"agents_in_scope": 172, "agents_with_inventory": 170, "agents_without_inventory": 2, "without_inventory": [{"id": "044", "name": "WIN-OLD", "status": "disconnected"}, {"id": "171", "name": "WIN-NEW", "status": "never_connected"}]},
    "interpretation": "2 agent(s) in scope have no process inventory (syscollector disabled or not reported yet). For them this search says nothing: not found is not the same as not running."
  }
}
```

---

## get_agent_configuration

Returns an agent's identity and configuration checksums, plus the shared configuration of its first group.

- **Scope:** `wazuh:read`
- **Data source:** Manager API, `GET /agents` (fields `id`, `name`, `group`, `configSum`, `mergedSum`, `status`, `version`) and `GET /groups/{group}/configuration`

### Parameters

| Name | Type | Required | Default | Constraints |
|------|------|----------|---------|-------------|
| `agent_id` | string | yes | | Agent ID |

### Notes

- Only the first group in the agent's `group` list is read. If that request fails, `group_configuration` is `null`, `group_configuration_error` holds the error, and the result ends with a [completeness notice](README.md#output-handling). An empty list means the group has no shared configuration.
- This is the centrally managed group configuration (`agent.conf`), not the agent's local `ossec.conf`.
- An unknown agent ID returns an `isError` result: `Agent <id> not found`.

### Example

Arguments:

```json
{"agent_id": "001"}
```

Result:

```text
Agent Configuration:
{
  "data": {
    "agent": {
      "id": "001",
      "name": "mail-01",
      "status": "active",
      "version": "Wazuh v4.14.11",
      "group": ["default", "linux"],
      "configSum": "ab73af41699f13fdd81903b5f23d8d00",
      "mergedSum": "4a8724b20dee0124ff9656783c490c4e"
    },
    "group_configuration": [
      {
        "filters": {},
        "config": {
          "syscheck": {"frequency": 43200, "directories": ["/etc", "/usr/bin"]},
          "sca": {"enabled": "yes", "interval": "12h"}
        }
      }
    ]
  }
}
```
