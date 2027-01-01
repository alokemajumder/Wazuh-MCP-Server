# Upgrading

## Upgrading to 5.4.0

No configuration changes are required: a 5.3.0 configuration starts unchanged.

**More tools**, in the `agents`, `alerts`, `analysis` and `system` toolsets. All are read-only (`wazuh:read`) except `save_sigma_rule` and `export_wazuh_alerts`; hide any of them with `WAZUH_DISABLED_TOOLS`. Triage verdicts, STIX export, `get_targeted_accounts` and credential exposure lookups are covered at the end of this section.

| Tool | Needs |
|------|-------|
| `search_installed_software`, `search_process_inventory` | `WAZUH_INDEXER_HOST` and the inventory indices (Wazuh 4.13.0 or later, or 5.x) |
| `get_agent_services` | Wazuh 4.14.0 or later, or 5.x |
| `get_agent_hotfixes`, `get_agent_os` | Nothing new |
| `get_fim_events`, `get_alert_trends`, `get_alert_geo_distribution`, `detect_beaconing`, `run_threat_hunt`, `draft_sigma_rule` | `WAZUH_INDEXER_HOST` |
| `test_sigma_rule` | Nothing to validate and convert; `WAZUH_INDEXER_HOST` to check field names and run the rule |
| `save_sigma_rule` | `WAZUH_SIGMA_STAGING_DIR` and the `wazuh:write` scope. Not listed otherwise |
| `export_wazuh_alerts` | `WAZUH_EXPORT_DIR`, the `wazuh:write` scope and `WAZUH_INDEXER_HOST`. Not listed otherwise. The Indexer account needs scroll permission (`indices:data/read/scroll` and `indices:data/read/scroll/clear`), which the `read` action group includes |
| `search_wazuh_rules` | Nothing new on 4.x; on 5.x, Indexer read access to `wazuh-threatintel-rules` (as `get_wazuh_rules_summary`) |
| `search_wazuh_decoders` | 4.x: `decoders:read` for the Manager API user. 5.x: Indexer read access to `wazuh-threatintel-decoders` |

The catalogue grows from 61 to 77 tools (about 64 KB). If a small model struggles with it, trim it with `WAZUH_TOOLSETS` or `WAZUH_DISABLED_TOOLS`.

**Permissions.** The Manager API user needs `decoders:read` for `search_wazuh_decoders` and nothing else new. The Indexer user needs read access to `wazuh-states-inventory-packages-*`, `wazuh-states-inventory-processes-*` and `wazuh-states-inventory-system-*` on 4.x for the two fleet searches; on 5.x `wazuh-states-*` already covers the indices the new tools read.

**New transport, optional.** `wazuh-mcp-server --stdio` serves a client over stdin/stdout ([stdio transport](docs/configuration.md#stdio-transport)). The HTTP server is unchanged and remains the default. `MCP_TRANSPORT`, which earlier releases ignored, now selects stdio when it is exactly `stdio`; check old `.env` files for that value. Any other value still means HTTP.

**New settings**, all optional:

- `WAZUH_API_MAX_REQUESTS_PER_MINUTE`: the limit on requests to the Wazuh Manager, separate from `RATE_LIMIT_REQUESTS`. The default is still 100 a minute.
- `netapi` as a value in `WAZUH_THREAT_INTEL_PROVIDERS`. It needs no API key and is not used unless listed.
- `threatfox`, `urlhaus`, `crowdsec` and `misp` as values in `WAZUH_THREAT_INTEL_PROVIDERS`, with `ABUSECH_AUTH_KEY`, `CROWDSEC_CTI_API_KEY`, and `MISP_URL`, `MISP_API_KEY`, `MISP_VERIFY_SSL`. None is used unless listed.
- `internetdata` as a value in `WAZUH_THREAT_INTEL_PROVIDERS`, with an optional `INTERNETDATA_API_KEY`. Not used unless listed.
- `ip2locationio` as a value in `WAZUH_THREAT_INTEL_PROVIDERS`, with an optional `IP2LOCATION_IO_API_KEY`. Not used unless listed.
- `WAZUH_SIGMA_STAGING_DIR`: an existing directory the server may write Sigma rule drafts to. Unset, `save_sigma_rule` is not listed.
- `WAZUH_EXPORT_DIR`: an existing directory the server may write alert exports to. Unset, `export_wazuh_alerts` is not listed.
- `WAZUH_MASK_OUTPUT=internal` with `WAZUH_MASK_DOMAINS`, `WAZUH_MASK_NETWORKS` and `WAZUH_MASK_KEY`: masks internal addresses, hosts, users and your domains in tool results. Off unless set.

**Output.**

| Tool | Change |
|------|--------|
| `get_agent_processes`, `get_agent_ports`, `get_wazuh_agents` | The result has a new top-level `page` object next to `data`. `data` is unchanged, and so is a call without the new parameters |
| `get_agent_processes`, `get_agent_ports` on Wazuh 5.x | Records are now sorted (by PID, by port) so that pages do not overlap. Before, the order was the Indexer's |
| `run_compliance_check`, `get_iso27001_dashboard` | Scores count applicable SCA checks only (passed + failed), as Wazuh does. A policy with many not-applicable checks scores higher than before |
| `generate_security_report` | A period with more than 500 alerts is reported as partial instead of being summarised from the newest 500 |
| `get_wazuh_alert_summary`, `get_alerts_aggregated`, `analyze_alert_patterns`, `get_alert_trends`, `get_alert_geo_distribution`, `detect_beaconing`, `run_threat_hunt`, `analyze_security_threat`, `check_ioc_reputation`, `get_top_security_threats`, `generate_security_report` on Wazuh 4.x | Totals no longer include the alerts Wazuh raises for its own active responses (rule group `active_response`), so they are lower than before on a deployment that uses active response. The result has an `excluded` field saying so. Dashboards built on these numbers will show a step down |
| `lookup_threat_intel` | The "do not support a verdict" note appears only on `inconclusive` results |
| `/ready` | Returns `503` when Redis goes down after startup (it stayed `200`) |

**Deployment examples.** `deploy/kubernetes/` (Kustomize manifests) and `deploy/grafana/wazuh-mcp-server.json` (dashboard) are new and optional; see [Operations](docs/OPERATIONS.md).

**Optional: triage verdicts.** `WAZUH_TRIAGE_STORE=indexer` lists two new tools in a new `cases` toolset, `get_triage_history` (`wazuh:read`) and `record_triage_verdict` (`wazuh:write`), and makes the server keep records of its own in the index `wazuh-mcp-triage` on the Wazuh Indexer. Before setting it, give the server's Indexer account the `read`, `index` and `create_index` action groups on that index and the cluster permission `indices:data/write/bulk`; see [configuration](docs/configuration.md#triage-verdicts). If you set `WAZUH_TOOLSETS`, add `cases` to it.

**STIX export, off by default.** `export_stix_indicators` writes indicators to a STIX 2.1 bundle file. It is listed only when `WAZUH_EXPORT_DIR` and the new `WAZUH_STIX_IDENTITY_NAME` are both set, and needs the `wazuh:write` scope. Setting `WAZUH_STIX_IDENTITY_NAME` without `WAZUH_EXPORT_DIR` stops startup. See [`export_stix_indicators`](docs/api/security-analysis.md#export_stix_indicators).

**Settings for it**, both optional: `WAZUH_STIX_IDENTITY_NAME` and `WAZUH_STIX_IDENTITY_CLASS` (default `organization`).

**`get_targeted_accounts`**, a read tool in the `analysis` toolset, needs `WAZUH_INDEXER_HOST` and nothing new in the Indexer account: it reads the alert indices the other analysis tools read.

**Credential exposure lookups, off by default.** `lookup_credential_exposure` (`threat_intel` toolset, `wazuh:read`) is listed only when `WAZUH_EXPOSURE_LOOKUP=true`. Its settings are all optional: `WAZUH_EXPOSURE_LOOKUP`, `WAZUH_EXPOSURE_DOMAINS`, `HIBP_API_KEY`, `HIBP_STEALER_LOGS` and `WAZUH_EXPOSURE_CACHE_HOURS`. With `WAZUH_EXPOSURE_LOOKUP=true`, a missing domain list or key stops startup. Read [the notes on what is sent](docs/configuration.md#credential-exposure-lookups) before turning it on.

**New tokens in masked output, once lookups are on.** With `WAZUH_EXPOSURE_LOOKUP=true` and `WAZUH_MASK_OUTPUT=internal`, the domains in `WAZUH_EXPOSURE_DOMAINS` are masked like those in `WAZUH_MASK_DOMAINS`, in the output of every tool and not only this one. Host names and addresses under them that were shown in the clear before then appear as tokens.

## Upgrading to 5.3.0

No configuration changes are required: a 5.2.x configuration starts unchanged, and every new feature that downloads or sends data is off until you turn it on.

**More tools in existing toolsets.** A deployment that limits `WAZUH_TOOLSETS` lists these if it includes their toolset; hide any of them with `WAZUH_DISABLED_TOOLS`. All are read-only (`wazuh:read`).

| Toolset | New tools |
|---------|-----------|
| `vulnerabilities` | `get_vulnerability_priorities` (returns an error until `WAZUH_VULN_INTEL=true`), `check_vulnerability_pipeline` |
| `analysis` | `get_entity_timeline`, `get_attack_chains` |
| `system` | `check_index_schema` |
| `threat_intel` (new) | `lookup_threat_intel`, listed only when `WAZUH_THREAT_INTEL=true` |

**New settings**, all optional. Each is checked at startup, and a bad value stops the server ([configuration](docs/configuration.md)):

- `WAZUH_VULN_INTEL` and the `WAZUH_VULN_*` feed settings: CISA KEV and FIRST EPSS downloads. Nothing about your environment is sent.
- `WAZUH_ATTACK_TACTIC_WEIGHTS`, `WAZUH_ATTACK_PROGRESSION_WEIGHT`: scoring for `get_attack_chains`.
- `WAZUH_THREAT_INTEL`, `WAZUH_THREAT_INTEL_PROVIDERS`, `VIRUSTOTAL_API_KEY`, `ABUSEIPDB_API_KEY`, `GREYNOISE_API_KEY`, `OTX_API_KEY`, `WAZUH_THREAT_INTEL_CACHE_HOURS`, `WAZUH_THREAT_INTEL_INTERNAL_DOMAINS`. With `WAZUH_THREAT_INTEL=true`, a listed provider without its required key stops startup. Read [the notes on VirusTotal's terms](docs/configuration.md#external-threat-intelligence) first.

**Prompts and resources.** `prompts/list` returns five more prompts and `resources/list` one more resource (`wazuh://guide/analysis-rules`, `text/markdown`); the existing ones are unchanged.

**Indexer requests.** An empty Indexer search may now make one `_field_caps` request, and when a field is missing from an index one `_mapping` request for its dynamic templates (each at most once per index pattern every 10 minutes). `read` covers the first; the second needs `indices:admin/mappings/get` and is skipped without it.

**Output.** A result that is missing parts now ends with a `[Result completeness: PARTIAL]` notice ([output handling](docs/api/README.md#output-handling)); a result without it is unchanged. Scripts that parse tool output should know about these value changes, each made so that missing data no longer looks like a real answer:

| Tool | Field | Before | Now |
|------|-------|--------|-----|
| `wazuh_check_agent_isolation` (4.x) | `isolation_confirmed` when the alert search could not run | `false` | `null` |
| `wazuh_check_user_status` (4.x) | `likely_disabled` when the alert search could not run | `false` | `null` |
| `get_agent_configuration` | `group_configuration` when the group read fails | `[]` | `null`, with `group_configuration_error` |
| `generate_security_report` | `sections.top_threats` when its query fails | `[]` | `{"error": "..."}` |
| `generate_security_report` | `sections.compliance_summary.scores[].avg_score` for an agent with no SCA results | `0` | `null` |
| `generate_security_report` | `sections.agents.total` with more than 500 agents | `500` | the API's total, with `status_counted_for` |
| `perform_risk_assessment` | `factors_not_assessed` | absent | list of factors left out of the score |
| `get_iso27001_alerts` | failed alert query | success result `{"error": ...}` | `isError` result |
| `get_iso27001_alerts` | `total_alerts_matching` | absent | true match count |
| every tool | over-size marker | `[Truncated: the result exceeded N characters. ...]` | `[Truncated]` plus the completeness notice |

## Upgrading to 5.2.3

The repository moved to [alokemajumder/Wazuh-MCP-Server](https://github.com/alokemajumder/Wazuh-MCP-Server), and release images moved with it:

```
ghcr.io/alokemajumder/wazuh-mcp-server
```

`ghcr.io/gensecaihq/wazuh-mcp-server` stays available but stops at 5.2.2. Change the image name in your compose file, Kubernetes manifest or `docker run` command. Nothing else changes: configuration, ports and data are the same. GitHub redirects the old repository URL, so existing clones keep working; `git remote set-url origin https://github.com/alokemajumder/Wazuh-MCP-Server.git` updates them.

## Upgrading to 5.2.0

Adds Wazuh 5.0.0 support; 4.8.0 – 4.14.11 still work. A new read tool, `get_agent_packages` (agents toolset), brings the catalogue to 56 tools. No configuration changes are required: the server reads the Wazuh version from the Manager.

- `WAZUH_API_VERSION` (`auto`, `4`, `5`) and `api_version` in `clusters.json` skip the check.
- Upgrading a Manager from 4.x to 5.0 needs no change here, but most tools then need the Indexer, and its account needs read access to `wazuh-findings-v5*`, `wazuh-events-v5*`, `wazuh-states-*`, `wazuh-threatintel-rules` and `wazuh-active-responses*`.
- 5.0 has no API to run active response. On 5.x the action tools return an error unless you set up Active Response monitors and `WAZUH_AR_REQUEST_STREAM` ([setup](docs/configuration.md#active-response-on-wazuh-5x)); the rollback tools always do. The `wazuh_check_*` tools read the `wazuh-active-responses` data stream.
- Alerts migrated from 4.x into `wazuh-legacy-4x-alerts-*` are not searched. Process, port, package, FIM, SCA and vulnerability tools return nothing for an agent until it runs 5.0, because the migration does not copy that data.

See [Wazuh 5.x](WAZUH_COMPATIBILITY.md#wazuh-5x).

## Upgrading to 5.1.1

Supports Wazuh 4.8.0 – 4.14.11 ([details](WAZUH_COMPATIBILITY.md)). No configuration changes.

`wazuh_disable_user` now refuses `root`, and refuses names containing `@` on agents from 4.14.9. Those agents ignored such commands while the tool reported them as dispatched. If the agent's version cannot be read, a name with `@` is still sent and the result carries a `_warning`; verify on the host that the account was disabled. On a standalone Manager the cluster tools need the `cluster:status` permission (since 5.1.0).

## Upgrading to 5.1.0

### API docs are off in production

With `ENVIRONMENT=production` (the Docker image and `compose.yml` default), `/docs`, `/docs/oauth2-redirect`, `/redoc` and `/openapi.json` now return `404`, and the OAuth metadata no longer lists `service_documentation` and `resource_documentation`. Nothing that talks MCP uses them. If you rely on them, set `API_DOCS_ENABLED=true`, ideally together with `OPS_ALLOWED_IPS`.

### Optional: limit the operational endpoints

`OPS_ALLOWED_IPS` is new and unset by default, so `/health`, `/ready` and `/metrics` behave as before; in production the server logs a warning at startup. Set it to the addresses of your Prometheus server and load balancer. `/health` keeps answering the container's own healthcheck. See [Operational endpoints](docs/configuration.md#operational-endpoints) for how it interacts with a reverse proxy.

### GCF output

Only with `RESPONSE_FORMAT=gcf`: `gcf-python` 2.8.0 writes constant columns into the table header. Clients that decode the output need a decoder supporting GCF spec 3.6.

## Upgrading to 5.0.0

These changes are listed under 5.0.0 in [CHANGELOG.md](CHANGELOG.md). Most are fixes; the sections below cover the ones that need action or change what clients see. Sections 1 to 3 can stop an existing deployment from working until you act.

### 1. The Manager certificate is verified by default

`WAZUH_ALLOW_SELF_SIGNED` now defaults to `false`. Earlier versions connected to the Manager without verifying its certificate, even with `WAZUH_VERIFY_SSL=true`. The stock Wazuh Manager API certificate is self-signed for `CN=wazuh.com` with no subjectAltName and cannot be verified, so a stock deployment stops connecting with `TLS certificate verification failed` until you choose one of:

- **Verify (recommended):** reissue the Manager API certificate with a subjectAltName matching `WAZUH_HOST`, mount its CA and set `WAZUH_CA_BUNDLE` (in `compose.yml`, uncomment the `./certs` volume and set `WAZUH_CA_BUNDLE=/app/certs/ca.pem`). The bundle replaces the system trust store for both the Manager and the Indexer, so include the Indexer's CA if it differs.
- **Keep the previous behaviour:** set `WAZUH_ALLOW_SELF_SIGNED=true`. The API password is then sent over an unverified connection; the server logs this at startup (as an error when `ENVIRONMENT=production`).

Clusters in `clusters.json` use `verify_ssl` and `ca_bundle` per cluster; `ca_bundle` falls back to `WAZUH_CA_BUNDLE`. See [Manager TLS](docs/configuration.md#manager-tls).

### 2. OAuth users must sign in

`/oauth/authorize` used to approve every request. It now requires the user to sign in, in one of two ways:

- **API key (default):** the user pastes a `wazuh_` API key on the server's sign-in page; the grant is capped at that key's scopes, and its tokens end when the key is revoked. Configure keys before upgrading an OAuth deployment, or nobody can sign in:

  ```env
  MCP_API_KEY=wazuh_...                 # or API_KEYS=[...] for one key per user
  MCP_API_KEY_SCOPES=wazuh:read         # add wazuh:write for users who may run active response
  ```

- **OpenID Connect:** set `OAUTH_IDP_ISSUER` and `OAUTH_IDP_CLIENT_ID` (plus `OAUTH_IDP_CLIENT_SECRET` for a confidential client) and register `<OAUTH_ISSUER_URL>/oauth/callback` as the redirect URI at the provider. Users sign in at Entra ID, Google Workspace, Okta or another OIDC provider, and `OAUTH_IDP_GROUP_SCOPE_MAP` / `OAUTH_IDP_DEFAULT_SCOPE` decide their scopes. See [Sign-in through an OpenID Connect identity provider](docs/configuration.md#sign-in-through-an-openid-connect-identity-provider).

### 3. Re-mint bearer tokens once

Bearer JWTs are now bound to the API key they came from, and `MCP_API_KEY` got a stable id derived from the key. Tokens minted before the upgrade reference the old id and are refused: exchange the key at `POST /auth/token` again. From then on tokens survive restarts and work across replicas, and revoking or rotating a key ends its tokens.

### 4. Active-response guard-rails

- **Write access is always explicit.** In development, the key generated when none is configured is now read-only, like in production. Set `MCP_API_KEY` and `MCP_API_KEY_SCOPES="wazuh:read wazuh:write"` for write tools.
- **Confirmation in production.** With `ENVIRONMENT=production` (set by the Dockerfile and `compose.yml`), every write tool requires `confirm=true` unless `WAZUH_REQUIRE_ACTION_CONFIRMATION=false`. LLM clients see the refusal and re-invoke after asking a person; scripted clients must pass `confirm: true`.
- **Fleet-wide blocks** (`all_agents=true` on `wazuh_block_ip`) need `WAZUH_ALLOW_FLEET_AR=true`.
- **The Manager as a target.** Active response against agent `000` and `wazuh_restart` with `target=manager` need `WAZUH_ALLOW_MANAGER_AR=true`.
- **Quarantine paths.** `wazuh_quarantine_file` refuses system and agent directories. `WAZUH_QUARANTINE_DENY_PREFIXES` adds to that list; `WAZUH_QUARANTINE_ALLOW_PREFIXES` restricts quarantine to the listed directories.
- **Targeted actions go through the dedicated tools.** `wazuh_active_response` refuses `!firewall-drop`, `!host-deny`, `!quarantine`, `!kill-process` and `!disable-account`; use `wazuh_firewall_drop`, `wazuh_host_deny`, `wazuh_quarantine_file`, `wazuh_kill_process` or `wazuh_disable_user`, which validate the target. Those tools, like `wazuh_block_ip`, now refuse loopback, the Manager's address and `WAZUH_PROTECTED_IPS`.

Invalid values for `WAZUH_REQUIRE_ACTION_CONFIRMATION`, `WAZUH_ALLOW_FLEET_AR` and `WAZUH_ALLOW_MANAGER_AR` stop the server at startup.

### 5. Tool calls

- `duration` on `wazuh_block_ip` / `wazuh_firewall_drop` is refused when positive: Wazuh can't expire an API-triggered block. Blocks are permanent until removed.
- Active-response results include `execution_status: "dispatched"`: Wazuh confirmed delivery, not execution. Confirm effects with the `wazuh_check_*` tools.
- Arguments a tool doesn't declare are refused instead of ignored.
- Scope, confirmation and disabled-tool refusals are `isError` tool results (not JSON-RPC errors), so the model sees them.
- `limit` on `get_wazuh_alerts` and `search_security_events` is capped at `MAX_ALERTS_PER_QUERY` (default 1000, unchanged), which was previously not applied.
- Manager log tools accept `limit` up to 500 (Wazuh's own maximum).
- Vulnerability results drop the always-null `status` and add `cvss_score` and `under_evaluation`.

### 6. Startup is stricter

Settings that used to be misread or only failed on the first tool call now stop the server with a message:

- missing `WAZUH_HOST`, `WAZUH_USER` or `WAZUH_PASS`;
- `ENVIRONMENT` other than `development`/`dev`/`production`/`prod`, or an unknown `AUTH_MODE`;
- non-positive `RATE_LIMIT_REQUESTS`/`RATE_LIMIT_WINDOW`/`SESSION_TTL_SECONDS`, or `MAX_MEMORY_MB` below 64;
- a `WAZUH_CA_BUNDLE` or per-cluster `ca_bundle` that does not exist or cannot be loaded;
- an incomplete OpenID Connect configuration (for example `OAUTH_IDP_ISSUER` without `OAUTH_IDP_CLIENT_ID`), or `OAUTH_ENABLE_DCR=true` together with `OAUTH_IDP_ISSUER`;
- a malformed `MCP_API_KEY` or unparseable `API_KEYS` (previously a warning, and the server ran with a generated key no client knew);
- a host setting that includes a port or path (`WAZUH_HOST=https://wazuh:55000/`; use `WAZUH_PORT`), or a CA bundle that is not PEM;
- invalid `clusters.json` fields (booleans must be true/false, ports 1-65535).

With `REDIS_URL` set, a bad TTL no longer falls back to the in-memory store.

When running from source without `MCP_HOST`, the server now binds `127.0.0.1` instead of `0.0.0.0`. The Docker image and Compose still listen on `0.0.0.0` inside the container.

### 7. Sessions and rate limits

- A request without `Mcp-Session-Id` that isn't `initialize` is served without creating a session and gets no session header. Clients that skipped `initialize` and reused that header must initialize first, as the MCP specification requires.
- The in-memory session store is capped at `MAX_SESSIONS` (default 1000) and `MAX_SESSIONS_PER_PRINCIPAL` (default 100). When a cap is reached, the least recently active sessions are evicted; a client whose session was evicted gets `404` and must initialize again. The caps do not apply to the Redis store, which expires sessions itself. Stored client metadata is truncated in both stores.
- `/` is an alias of `/mcp`. A `GET /` without `Accept: text/event-stream` now gets `405` like `/mcp`, instead of a JSON server description and a new session.
- With Redis, sessions last `SESSION_TTL_SECONDS` (previously capped at 30 minutes by the server).
- `RATE_LIMIT_REQUESTS` and `RATE_LIMIT_WINDOW` now apply to `/mcp` and `/`, which previously used the built-in 100 requests per 60 s regardless of the settings.

### 8. Point legacy clients at `/mcp`

`/sse` returns `410 Gone`. It never completed a session (no `endpoint` event, no message route), so a client configured with it was not working anyway.

## Upgrading to 4.3.0

4.3.0 is backward compatible at the protocol and API level, but three behaviors
that were already the intended design are now **enforced**. Review these before
upgrading a production deployment.

### 1. Write access is opt-in (RBAC fails closed)

A token with **no scope claim is read-only**. The 14 state-changing tools (active
response + rollback) now require the `wazuh:write` scope, which must be granted
explicitly. If you relied on unscoped tokens implicitly having write access, grant
it:

```env
MCP_API_KEY_SCOPES=wazuh:read wazuh:write
```

In authless mode (`AUTH_MODE=none`), write tools are disabled unless
`AUTHLESS_ALLOW_WRITE=true`.

### 2. `AUTH_SECRET_KEY` is required in production

With `ENVIRONMENT=production` and `AUTH_MODE` other than `none`, the server refuses
to start without `AUTH_SECRET_KEY`. Set a stable secret (the same value across
replicas), otherwise tokens are invalidated on every restart:

```env
AUTH_SECRET_KEY=<32+ char secret>
```

### 3. Alerts come from the Indexer, not the Manager

The Wazuh Manager REST API has no alerts endpoint, and from Wazuh 4.8 vulnerability data is
only in the Indexer. Alert, aggregation, vulnerability, and alert-backed compliance tools
require the Wazuh Indexer (see [WAZUH_COMPATIBILITY.md](WAZUH_COMPATIBILITY.md)):

```env
WAZUH_INDEXER_HOST=<indexer-host>
WAZUH_INDEXER_USER=<user>
WAZUH_INDEXER_PASS=<pass>
```

Without it, those tools return a clear "Indexer not configured" error rather than
silently empty results.

### Active-response rollback tools

`wazuh_firewall_allow` and `wazuh_host_allow` no longer silently re-block an
address. Stock Wazuh cannot remove a firewall-drop / hosts.deny block through the
API, so these tools now require an operator-deployed undo script named via
`WAZUH_AR_FIREWALL_UNDO_COMMAND` / `WAZUH_AR_HOSTDENY_UNDO_COMMAND`, or they refuse
with an actionable error. (The 4.3.0 notes also suggested an `<active-response><timeout>`
in the manager so blocks expire; that does not work for API-dispatched commands; see
"Tool calls" in the next-release section above.)

### MCP protocol

No action required. The server now speaks the 2026-07-28 revision on the stateless
per-request path and continues to answer the `initialize` handshake for clients on
2024-11-05 through 2025-11-25.
