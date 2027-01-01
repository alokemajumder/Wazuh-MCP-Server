<div align="center">

# Wazuh MCP Server

**Ask your SIEM a question. Get an answer you can check.**

An open-source [Model Context Protocol](https://modelcontextprotocol.io/) server for the [Wazuh](https://wazuh.com/) SIEM. It gives Claude, a local model behind Open WebUI, or your own agents working access to alerts, agents, vulnerabilities, file integrity, compliance and active response. Read-only by default, scoped per token, and audit-logged.

[![CI](https://github.com/alokemajumder/Wazuh-MCP-Server/actions/workflows/ci.yml/badge.svg)](https://github.com/alokemajumder/Wazuh-MCP-Server/actions/workflows/ci.yml)
[![Security Audit](https://github.com/alokemajumder/Wazuh-MCP-Server/actions/workflows/security.yml/badge.svg)](https://github.com/alokemajumder/Wazuh-MCP-Server/actions/workflows/security.yml)
[![Release](https://img.shields.io/github/v/release/alokemajumder/Wazuh-MCP-Server?color=2ea44f&label=release)](https://github.com/alokemajumder/Wazuh-MCP-Server/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://github.com/alokemajumder/Wazuh-MCP-Server/blob/main/LICENSE)

[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/downloads/)
[![MCP 2026-07-28](https://img.shields.io/badge/MCP-2026--07--28-6E56CF)](https://modelcontextprotocol.io/specification/2026-07-28)
[![Wazuh 4.8.0–4.14.12 | 5.0.0](https://img.shields.io/badge/Wazuh-4.8.0–4.14.12%20%7C%205.0.0-005792?logo=wazuh&logoColor=white)](https://github.com/alokemajumder/Wazuh-MCP-Server/blob/main/WAZUH_COMPATIBILITY.md)
[![GHCR image](https://img.shields.io/badge/ghcr.io-image-2496ED?logo=docker&logoColor=white)](https://github.com/alokemajumder/Wazuh-MCP-Server/pkgs/container/wazuh-mcp-server)
[![MCP Registry](https://img.shields.io/badge/MCP%20Registry-io.github.alokemajumder%2Fwazuh--mcp--server-6E56CF)](https://registry.modelcontextprotocol.io/v0/servers?search=io.github.alokemajumder/wazuh-mcp-server)
[![Glama](https://glama.ai/mcp/servers/alokemajumder/Wazuh-MCP-Server/badges/score.svg)](https://glama.ai/mcp/servers/alokemajumder/Wazuh-MCP-Server)

[Website](https://wazuhmcp.alokemajumder.com) · [Who it is for](#who-it-is-for) · [Why this one](#why-this-one) · [Quick Start](#quick-start) · [Clients](#connecting-clients) · [Tools](#tools) · [Security](#security-model) · [What you can ask](#what-you-can-ask) · [Configuration](#configuration) · [Docs](#documentation) · [Changelog](https://github.com/alokemajumder/Wazuh-MCP-Server/blob/main/CHANGELOG.md) · [Upgrading](https://github.com/alokemajumder/Wazuh-MCP-Server/blob/main/UPGRADING.md)

</div>

---

## Who it is for

| If you are | Ask it things like | What you get |
|------------|--------------------|--------------|
| **A SOC analyst or threat hunter** | "Show me everything 45.155.205.9 did, in order." "Is anything calling out at regular intervals?" | Timelines, attack chains along ATT&CK, 12 named hunts, beaconing scores and Sigma drafts, from the alerts you already collect |
| **A Wazuh admin** | "Which agents are disconnected?" "Is the cluster healthy?" "Why did rule 5710 fire?" | Agent, cluster, rule and decoder answers without the dashboard or `curl`, on Wazuh 4.8 through 5.0 with the same commands |
| **In IT or patching** | "Which hosts still have OpenSSL 3.0?" "Which open CVEs are being exploited right now?" "What is listening on 3389?" | Software, port and process inventory across every agent, and a patch list ordered by real exploitation, not CVSS alone |
| **A security lead or auditor** | "Where do we stand on ISO 27001 Annex A?" "Is this week worse than last?" | PCI-DSS, HIPAA, SOX, GDPR, NIST and ISO 27001 views, trend comparisons, and results that state what they could not read |
| **A developer building agents** | Connect over stdio or Streamable HTTP and list the tools | 77 typed tools with closed schemas, MCP 2026-07-28 with older clients still served, OAuth, toolset filtering for small models, and a tool-selection eval |

It works with Claude, with a local model behind Open WebUI when nothing may leave the network, and with any MCP client. If it saves you time, a star helps other Wazuh users find it.

## Why this one

- **One server for Wazuh 4.8 through 5.0.** The version is detected from the Manager and each tool reads the right API or index for it. Checked against the Wazuh API specifications in CI and against live 4.14 and 5.0 data.
- **It tells you when an answer is incomplete.** Failed shards, unreadable sources, truncation and unmapped fields end a result with a completeness notice. A model cannot mistake "I could not look" for "nothing there".
- **Your names and addresses can stay out of the model.** With masking on, internal IPs, hosts, users and domains reach the model as stable tokens that still work as tool arguments. Attacker indicators stay readable.
- **It can act, with brakes.** Block, isolate, kill, disable and quarantine through Wazuh active response. Every action has a rollback tool and a verification tool, refuses protected targets, needs the separate `wazuh:write` scope, waits for `confirm=true` in production, and is audit-logged.
- **From alert to detection in one conversation.** Look up why a rule fired, hunt with 12 named hunts, score beaconing, follow an attack along the ATT&CK tactics, then draft a Sigma rule from what you found, test it on your own data and stage it for review.
- **It remembers what was decided.** Record a triage verdict on a rule for a host, address or user, with the reason, and the next session finds it before it triages the same alert again. Kept on your own Indexer, attributed, append-only, and off until you turn it on.
- **Patch what is being exploited, not what scores highest.** Open CVEs ranked by CISA KEV and FIRST EPSS evidence, joined to the hosts that have them. The feeds are downloaded whole, so your CVE list never leaves the server.
- **Runs the way you work.** `wazuh-mcp-server --stdio` for a desktop client or an editor. HTTP with OAuth and OpenID Connect sign-in for a team. A ready vLLM + Open WebUI stack when nothing may leave the network, which is also the default: no outside call is made until you turn one on.
- **Built to be trusted with a SIEM.** 77 tools, read-only by default, closed input schemas, credentials redacted from every result, over 2,000 tests, and a [security model](#security-model) written down.

[Get it running](#quick-start) in a few minutes, or see [what you can ask it](#what-you-can-ask).

## How it fits together

```mermaid
flowchart LR
    C["MCP client<br/>Claude, Open WebUI, your agents"]
    subgraph S["Wazuh MCP Server"]
        direction TB
        A["Authentication, scopes, rate limits"]
        T["77 tools, 10 prompts, 7 resources"]
        O["Redaction, masking, completeness notices, audit log"]
        A --> T --> O
    end
    M["Wazuh Manager<br/>REST API"]
    I["Wazuh Indexer<br/>OpenSearch"]
    C -->|"Streamable HTTP /mcp<br/>bearer token or OAuth"| A
    T --> M
    T --> I
    O -->|"result"| C
```

One container between your MCP client and Wazuh. It holds the Wazuh credentials, so the model and the client never do, and every request passes the same checks on the way in and the same filters on the way out.

## What it covers

| Area | What you get |
|------|--------------|
| **Triage** | Alert search, summaries and period-wide aggregation with no document limit; file integrity events with who changed what; alert trends as a timeline, a comparison of two windows, a baseline with outliers, or a weekday-by-hour heatmap; source countries from Wazuh's own GeoIP data. |
| **Investigation** | `get_entity_timeline` puts one IP, agent or user in time order across every field that can hold it. `get_attack_chains` ranks hosts, IPs and users by how far their alerts progress along the MITRE ATT&CK tactics. `detect_beaconing` scores how regular a source's alerts are. `get_targeted_accounts` groups failed logins by the account they were aimed at, shows password spraying, and says whether a login then succeeded. `run_threat_hunt` runs 12 named hunts, from encoded PowerShell and LSASS access to Kerberoasting and log clearing. |
| **Triage that remembers** | With `WAZUH_TRIAGE_STORE=indexer`, a verdict (false positive, benign, true positive) on a rule for an agent, source IP or user is recorded on the Indexer with who decided it and why, optionally under conditions on decoded fields. The next session reads it before triaging the same alert. Records are appended, never changed, and suppress nothing. |
| **Detection engineering** | Look up any rule or decoder: what it matches, its level, groups and compliance mappings. Draft a Sigma rule from the alerts a rule actually produced, validate it, run it against your data, and stage it for review. Nothing is installed into Wazuh. |
| **Sharing what you found** | `export_stix_indicators` writes the hostile IPs, domains, URLs and hashes of an investigation to a STIX 2.1 bundle file for MISP, OpenCTI or another team, with your internal addresses and names left out. `export_wazuh_alerts` writes matching alerts to JSON Lines. Both write to a directory you name and send nothing anywhere. |
| **Vulnerabilities and inventory** | Optional CISA KEV and FIRST EPSS data on every vulnerability result, and a ranking of open CVEs by exploitation evidence instead of CVSS alone. `check_vulnerability_pipeline` tells "no vulnerabilities" from "not scanned". Fleet-wide searches answer "which hosts have this package" and "which hosts run this process" in one query. |
| **Compliance** | PCI-DSS, HIPAA, SOX, GDPR, NIST and ISO 27001:2022, with Annex A control detail, domain scores and gap analysis. |
| **Response** | Block, isolate, kill, disable and quarantine through Wazuh active response, each with a rollback tool and a verification tool. Guard rails refuse loopback, the Manager and protected addresses, and production requires `confirm=true`. |
| **Results that say what they are missing** | Failed shards, unreadable sources, truncation and unmapped Indexer fields end a result with a completeness notice, so missing data is not read as zero or clean. On Wazuh 4.x, totals leave out the alerts Wazuh raises for its own active responses, and say so. An inconclusive intel lookup is never reported as clean. |
| **Privacy** | Nothing leaves your network by default. Credentials are redacted from every result. With `WAZUH_MASK_OUTPUT=internal`, your internal IPs, host names, user names and domains reach the model as stable tokens that still work as tool arguments, while attacker indicators stay readable ([details](docs/configuration.md#masking-internal-identifiers)). |
| **Access control** | Bearer tokens minted from an API key, or OAuth 2.0 (authorization code + PKCE) with sign-in by API key or at an OpenID Connect provider (Entra ID, Google Workspace, Okta, Keycloak). Tools need `wazuh:read` or `wazuh:write`; the write scope is never granted implicitly, and every write call is audit-logged. |
| **Operations** | Docker Compose, a multi-arch image, PyPI, and [Kubernetes manifests](https://github.com/alokemajumder/Wazuh-MCP-Server/blob/main/deploy/kubernetes). Prometheus metrics with a [Grafana dashboard](https://github.com/alokemajumder/Wazuh-MCP-Server/blob/main/docs/OPERATIONS.md#grafana-dashboard), optional Redis for multi-instance sessions, and optional multi-cluster routing. |
| **Local models** | A vLLM + Open WebUI stack (`compose.local-llm.yml`), toolset filtering for small models, and a tool-selection eval to check a model before you rely on it. |

**What can reach outside your network.** Four features, all off until you turn them on: `search_external_context` sends its query to You.com; `lookup_threat_intel` (`WAZUH_THREAT_INTEL=true`) sends an indicator to VirusTotal and the other threat-intel services you configure, but never a private address or an internal name; `lookup_credential_exposure` (`WAZUH_EXPOSURE_LOOKUP=true`) sends an e-mail address or domain of your own organisation, and only of the domains you list, to Have I Been Pwned; and vulnerability intelligence (`WAZUH_VULN_INTEL=true`) downloads the public CISA KEV and FIRST EPSS files without sending anything about your environment.

**Protocol.** Streamable HTTP at `/mcp`, or stdio for clients that start the server themselves ([Run over stdio](#run-over-stdio)). Serves MCP revision 2026-07-28 (stateless requests) and the `initialize` handshake for 2025-11-25, 2025-06-18, 2025-03-26 and 2024-11-05. The legacy HTTP+SSE endpoint `/sse` returns `410 Gone`.

## Wazuh compatibility

| Wazuh version | Status |
|---|---|
| 4.8.0 – 4.14.12 | Supported. Alert, vulnerability and alert-backed compliance tools need the Wazuh Indexer |
| 5.0.0 | Supported. The version is detected from the Manager. Most tools need the Wazuh Indexer. 5.0 has no active-response API: the action tools request responses through Indexer monitors you set up, and are refused until you do ([details](https://github.com/alokemajumder/Wazuh-MCP-Server/blob/main/WAZUH_COMPATIBILITY.md#wazuh-5x)) |
| 4.7 and earlier | Not supported |

What was checked, differences between versions, and the API permissions needed: [WAZUH_COMPATIBILITY.md](https://github.com/alokemajumder/Wazuh-MCP-Server/blob/main/WAZUH_COMPATIBILITY.md).

---

## Quick Start

Requires Docker with Compose v2, Wazuh 4.8.0 – 4.14.12 or 5.0.0, and a Manager API user.

```bash
git clone https://github.com/alokemajumder/Wazuh-MCP-Server.git
cd Wazuh-MCP-Server
cp .env.example .env
```

Set the Wazuh connection in `.env`:

```env
WAZUH_HOST=your-wazuh-manager
WAZUH_USER=your-api-user
WAZUH_PASS=your-api-password

# Needed for alert, vulnerability and alert-backed compliance tools
WAZUH_INDEXER_HOST=your-wazuh-indexer
WAZUH_INDEXER_USER=your-indexer-user
WAZUH_INDEXER_PASS=your-indexer-password
```

The Manager's TLS certificate is verified. A stock Wazuh install uses a self-signed API certificate that cannot pass verification, so either reissue it for your host and set `WAZUH_CA_BUNDLE`, or, for a first test, add `WAZUH_ALLOW_SELF_SIGNED=true` (connects without verification; logged at startup). Details: [Manager TLS](https://github.com/alokemajumder/Wazuh-MCP-Server/blob/main/docs/configuration.md#manager-tls).

Generate the signing secret and an API key. `compose.yml` runs the server with `ENVIRONMENT=production`, which refuses to start without `AUTH_SECRET_KEY`:

```bash
echo "AUTH_SECRET_KEY=$(openssl rand -hex 32)" >> .env
echo "MCP_API_KEY=wazuh_$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=')" >> .env
```

Start the server and check it:

```bash
docker compose up -d
curl http://localhost:3000/health     # liveness
curl http://localhost:3000/ready      # checks Manager/Indexer reachability
```

Exchange the API key for a bearer token (valid for `TOKEN_LIFETIME_HOURS`, default 24):

```bash
curl -s -X POST http://localhost:3000/auth/token -H 'Content-Type: application/json' \
  -d "{\"api_key\": \"$(grep ^MCP_API_KEY= .env | cut -d= -f2)\"}"
```

The key is read-only. To allow active-response tools, add `MCP_API_KEY_SCOPES="wazuh:read wazuh:write"` to `.env`, recreate the container with `docker compose up -d` (`restart` keeps the old environment), and mint a new token.

Compose publishes the port on `127.0.0.1` only. The server speaks plain HTTP; put a TLS-terminating reverse proxy in front before exposing it (set `MCP_BIND` to change the host bind address).

`python3 deploy.py` (or `deploy.bat` on Windows) performs the same steps, generating `AUTH_SECRET_KEY` and `MCP_API_KEY` if they are missing.

### Pre-built image

Multi-arch images (amd64, arm64) are published to GitHub Container Registry and can be pulled without logging in:

```bash
docker pull ghcr.io/alokemajumder/wazuh-mcp-server:latest   # tracks main
docker pull ghcr.io/alokemajumder/wazuh-mcp-server:5.4.0    # latest tagged release
```

`latest` is built from `main` and may include changes listed under *Unreleased* in the [changelog](https://github.com/alokemajumder/Wazuh-MCP-Server/blob/main/CHANGELOG.md). Release images are tagged `5.4.0`, `5.4` and `v5.4.0` (4.3.0 and earlier have no `v`-prefixed tag). Upgrading from 4.x: read [UPGRADING.md](https://github.com/alokemajumder/Wazuh-MCP-Server/blob/main/UPGRADING.md) first.

```bash
docker run -d --name wazuh-mcp-server --env-file .env -e MCP_HOST=0.0.0.0 -e ENVIRONMENT=production \
  -p 127.0.0.1:3000:3000 ghcr.io/alokemajumder/wazuh-mcp-server:latest
```

`MCP_HOST=0.0.0.0` is required inside a container because `.env.example` sets `MCP_HOST=127.0.0.1` for bare-metal installs. `-e` wins over `--env-file`, so `ENVIRONMENT=production` holds even if your `.env` sets another value.

---

## Connecting Clients

Remote clients use the Streamable HTTP endpoint `https://<your-host>/mcp`. Clients that launch MCP servers as local processes use [stdio](#run-over-stdio).

| Client | Auth mode | How it authenticates |
|--------|-----------|----------------------|
| Claude custom connectors (claude.ai, Claude Desktop) | `oauth` | OAuth authorization code with PKCE. The server pre-registers a public client, `claude-desktop`, for Claude's callback URLs. Users sign in on the server's `/oauth/authorize` page with a `wazuh_` API key (the grant is capped at that key's scopes), or at your OpenID Connect provider when `OAUTH_IDP_ISSUER` is set. |
| Clients that start the server as a process (desktop apps, editors, agent frameworks) | none | stdio. The launching user is the caller; scopes come from `MCP_STDIO_SCOPES` (read-only by default) |
| Open WebUI, LibreChat, scripts and other MCP clients | `bearer` (default) | `Authorization: Bearer <token>` using a token from `POST /auth/token`. |

In OAuth mode, set `OAUTH_ISSUER_URL` to the server's public HTTPS URL (otherwise it is derived from each request, which behind a proxy may not be the public URL). Dynamic Client Registration (`/oauth/register`) is off unless `OAUTH_ENABLE_DCR=true`, and cannot be combined with `OAUTH_IDP_ISSUER`.

Guides: [Claude Integration](https://github.com/alokemajumder/Wazuh-MCP-Server/blob/main/docs/CLAUDE_INTEGRATION.md) · [Local LLMs](https://github.com/alokemajumder/Wazuh-MCP-Server/blob/main/docs/LOCAL_LLM.md)

---

## Local LLMs

The server does not call a model; it only executes tools. To keep SIEM data on-premises, pair it with a local model:

```bash
cat >> .env <<EOF
VLLM_API_KEY=$(openssl rand -hex 32)
WEBUI_SECRET_KEY=$(openssl rand -hex 32)
EOF
docker compose -f compose.yml -f compose.local-llm.yml up -d
```

This adds vLLM (default model Qwen3.6-35B-A3B FP8, about 42 GB of VRAM on one NVIDIA GPU; not published on a host port) and Open WebUI on `127.0.0.1:8080`. In Open WebUI's admin settings, add an MCP (Streamable HTTP) tool server at `http://wazuh-main-server:3000/mcp` with a bearer token.

For smaller models, expose fewer tools with `WAZUH_TOOLSETS` / `WAZUH_DISABLED_TOOLS`, and check tool selection before rollout with `evals/tool_selection.py` (68 SOC scenarios, including two prompt-injection cases, against any OpenAI-compatible endpoint; no tools are executed). Model sizing, Ollama and LiteLLM are covered in the [Local LLM Guide](https://github.com/alokemajumder/Wazuh-MCP-Server/blob/main/docs/LOCAL_LLM.md).

---

## Tools

77 tools (one more each with `WAZUH_THREAT_INTEL=true` and `WAZUH_EXPOSURE_LOOKUP=true`), grouped into toolsets that can be enabled with `WAZUH_TOOLSETS` (comma-separated; default all). **R** = `wazuh:read`, **W** = `wazuh:write`.

| Toolset | Count | Tools |
|---------|-------|-------|
| `alerts` | 6 R, 1 W | `get_wazuh_alerts`, `get_wazuh_alert_summary`, `get_alerts_aggregated`, `analyze_alert_patterns`, `search_security_events`, `get_fim_events`, `export_wazuh_alerts` (every matching alert to a JSON Lines file on the server; listed with `WAZUH_EXPORT_DIR`) |
| `agents` | 13 R | `get_wazuh_agents`, `get_wazuh_running_agents`, `check_agent_health`, `get_agent_processes`, `get_agent_ports`, `get_agent_services`, `get_agent_hotfixes`, `get_agent_os`, `get_agent_packages`, `search_installed_software` (which hosts have a package, across the fleet; needs the Indexer and Wazuh 4.13+), `search_process_inventory` (which hosts run a process, same requirements), `search_service_inventory` (which hosts have a service, running or not; needs Wazuh 4.14+), `get_agent_configuration` |
| `vulnerabilities` | 5 R | `get_wazuh_vulnerabilities`, `get_wazuh_critical_vulnerabilities`, `get_wazuh_vulnerability_summary`, `get_vulnerability_priorities` (CISA KEV / FIRST EPSS ranking, off unless `WAZUH_VULN_INTEL=true`), `check_vulnerability_pipeline` (tells "no vulnerabilities" from "not scanned") |
| `analysis` | 14 R, 2 W | `analyze_security_threat`, `get_entity_timeline` (one IP, agent or user in time order), `get_attack_chains` (ATT&CK tactic progression per agent, IP or user), `get_targeted_accounts` (accounts under login attack, their sources, and whether a login then succeeded), `get_alert_trends` (timeline, window comparison, baseline, weekday by hour heatmap), `get_alert_geo_distribution`, `detect_beaconing`, `run_threat_hunt` (named hunts for common attack techniques), `draft_sigma_rule`, `test_sigma_rule` and `save_sigma_rule` (Sigma rule drafts: written from alerts, validated, run against your data, staged for review; W, listed only with `WAZUH_SIGMA_STAGING_DIR`), `export_stix_indicators` (indicators to a STIX 2.1 bundle file for MISP, OpenCTI or another team; W, listed only with `WAZUH_EXPORT_DIR` and `WAZUH_STIX_IDENTITY_NAME`), `check_ioc_reputation`, `perform_risk_assessment`, `get_top_security_threats`, `generate_security_report` |
| `web_search` | 1 R | `search_external_context` — You.com web search; returns a "not enabled" result unless `YDC_API_KEY` is set |
| `threat_intel` | 2 R | `lookup_threat_intel` — looks an IP, domain, hash or URL up with VirusTotal (default), and optionally AbuseIPDB, GreyNoise, AlienVault OTX, NetAPI, ThreatFox, URLhaus, CrowdSec, InternetData, IP2Location.io and your own MISP. Listed only when `WAZUH_THREAT_INTEL=true`; private IPs and internal names are never sent. `lookup_credential_exposure` — whether one of your own addresses or domains is in a known breach or in stealer logs (Have I Been Pwned). Listed only when `WAZUH_EXPOSURE_LOOKUP=true`; never returns a password |
| `cases` | 1 R, 1 W | `get_triage_history` and `record_triage_verdict`: verdicts from earlier triage (false positive, benign, true positive) for a rule on an agent, source IP or user, kept in an index on the Indexer so the next session can read them. Appended, attributed, never changed. Listed only with `WAZUH_TRIAGE_STORE` |
| `compliance` | 6 R | `run_compliance_check` (PCI-DSS, HIPAA, SOX, GDPR, NIST, ISO27001), `get_iso27001_dashboard`, `get_iso27001_control_detail`, `get_iso27001_gap_analysis`, `get_iso27001_alerts`, `get_sca_policy_checks` |
| `system` | 13 R | `get_wazuh_statistics`, `get_wazuh_weekly_stats`, `get_wazuh_cluster_health`, `get_wazuh_cluster_nodes`, `get_wazuh_rules_summary`, `search_wazuh_rules`, `search_wazuh_decoders`, `get_wazuh_remoted_stats`, `get_wazuh_log_collector_stats`, `search_wazuh_manager_logs`, `get_wazuh_manager_error_logs`, `validate_wazuh_connection`, `check_index_schema` — Indexer fields the tools depend on |
| `response` — containment | 9 W | `wazuh_block_ip`, `wazuh_isolate_host`, `wazuh_kill_process`, `wazuh_disable_user`, `wazuh_quarantine_file`, `wazuh_firewall_drop`, `wazuh_host_deny`, `wazuh_active_response`, `wazuh_restart` |
| `response` — rollback | 5 W | `wazuh_unisolate_host`, `wazuh_enable_user`, `wazuh_restore_file`, `wazuh_firewall_allow`, `wazuh_host_allow` |
| `response` — verification | 5 R | `wazuh_check_blocked_ip`, `wazuh_check_agent_isolation`, `wazuh_check_process`, `wazuh_check_user_status`, `wazuh_check_file_quarantine` |

- Totals by default: 63 read tools (one more each with threat intel and exposure lookups on) and 14 write tools. `save_sigma_rule`, `export_wazuh_alerts` and `export_stix_indicators` are three more write tools, each listed only when configured. `WAZUH_TRIAGE_STORE` adds one read and one write tool. Tokens without `wazuh:write` do not see the write tools in `tools/list`.
- In multi-cluster mode one more tool, `list_wazuh_clusters` (`system`, read), is added and every tool accepts an optional `cluster_id`.
- `WAZUH_DISABLED_TOOLS` hides individual tools. Hidden tools are removed from `tools/list` and refused by `tools/call`; unknown toolset or tool names stop the server at startup.
- Every tool carries MCP annotations derived from its scope: read tools are `readOnlyHint: true`; containment tools are `destructiveHint: true`; rollback tools, the three file-writing tools and `record_triage_verdict` are `destructiveHint: false`; `search_external_context`, `lookup_threat_intel` and `lookup_credential_exposure` are `openWorldHint: true`.
- Input schemas are closed (`additionalProperties: false`); undeclared arguments are refused.
- Timestamp filters accept ISO 8601 or OpenSearch date math (`now-24h`).
- Prompts: `alert_triage`, `incident_response`, `brute_force_investigation`, `ioc_investigation`, `shift_handover`, `security_investigation`, `threat_hunt`, `compliance_audit`, `vulnerability_assessment`, `iso27001_assessment`. The first five list only the steps whose tools the session can call and attach the analysis rules (`wazuh://guide/analysis-rules`). See [prompts](https://github.com/alokemajumder/Wazuh-MCP-Server/blob/main/docs/api/prompts.md).

Per-tool parameters: [API documentation](https://github.com/alokemajumder/Wazuh-MCP-Server/blob/main/docs/api/).

### Active response behaviour

- Results report `execution_status: "dispatched"`: Wazuh confirms the command was delivered to the agent, not that it ran. Confirm the effect with the matching `wazuh_check_*` tool.
- Blocks are permanent until removed. Wazuh ignores the timeout for API-triggered commands, so a positive `duration` is refused.
- `wazuh_firewall_allow` and `wazuh_host_allow` require an operator-deployed undo command (`WAZUH_AR_FIREWALL_UNDO_COMMAND`, `WAZUH_AR_HOSTDENY_UNDO_COMMAND`); without one they refuse.

---

## Security Model

| Control | Behaviour |
|---------|-----------|
| **Scopes (RBAC)** | Each tool requires `wazuh:read` or `wazuh:write`. A token without a scope claim is read-only. `MCP_API_KEY` is read-only unless `MCP_API_KEY_SCOPES` includes `wazuh:write`. With `AUTH_MODE=none`, write tools are disabled unless `AUTHLESS_ALLOW_WRITE=true`. |
| **Bearer tokens** | JWTs signed with `AUTH_SECRET_KEY`, must carry `exp`, and are bound to the API key they were minted from: revoking or rotating the key invalidates its tokens. Refresh tokens are not accepted as access tokens. |
| **OAuth** | Authorization code flow with mandatory S256 PKCE, single-use codes, refresh-token rotation with replay detection, and revocation. Users sign in with a `wazuh_` API key (the grant is capped at that key's scopes, and its tokens end when the key is revoked) or at an OpenID Connect provider (ID token signature, issuer, audience, expiry and nonce verified; tenant, domain and user allow-lists; group-to-scope mapping), so scopes, rate limits and audit entries are per user. |
| **Action guardrails** | IP-blocking tools refuse loopback, the Manager's address (when `WAZUH_HOST` is an IP) and anything in `WAZUH_PROTECTED_IPS`; the generic active-response tool does not dispatch IP blocks, quarantine, process kills or account disables. Actions and restarts aimed at agent `000` (the Manager) need `WAZUH_ALLOW_MANAGER_AR=true`; fleet-wide blocks need `WAZUH_ALLOW_FLEET_AR=true`; quarantine refuses system and agent directories. In production, write tools require `confirm=true` (`WAZUH_REQUIRE_ACTION_CONFIRMATION`). |
| **Wazuh TLS** | The Manager and Indexer certificates are verified by default, against the system store or `WAZUH_CA_BUNDLE`. Disabling Manager verification (`WAZUH_ALLOW_SELF_SIGNED=true`) is logged at startup, as an error in production. |
| **Audit log** | Every write-tool call that passes the scope and confirmation checks is logged before and after execution (logger `wazuh_mcp_server.audit`) with the principal, session, arguments and outcome. |
| **Redaction and masking** | Credentials and tokens are redacted from tool output in every response format, and from server logs. Optional masking (`WAZUH_MASK_OUTPUT=internal`) replaces your internal IPs, host and user names and domains with stable tokens before a result leaves the server. |
| **File-writing tools** | `save_sigma_rule`, `export_wazuh_alerts` and `export_stix_indicators` write only inside a directory the operator configures, never take a path from the caller, never overwrite a file, and are not listed until that directory is set. An alert export is not redacted or masked: treat the directory like the index. A STIX bundle is made to be shared, so private addresses, internal names and your own networks and domains are left out of it. |
| **Triage records** | Off until `WAZUH_TRIAGE_STORE` is set. `record_triage_verdict` only appends: the author, time and cluster come from the server, and no tool edits or deletes a record. Recorded text is length-limited, returned only in the fields of its record with a note saying it is data, and suppresses no alert. |
| **Input validation** | Typed validation of agent IDs, IPs, paths and command names; Indexer queries are built as Query DSL, not by string interpolation. |
| **Rate limiting** | Sliding window, default 100 requests per 60 s (`RATE_LIMIT_REQUESTS`, `RATE_LIMIT_WINDOW`): per principal and client IP on `/mcp` and `/`, per client IP on other endpoints except the probe endpoints (`/health`, `/ready`, `/metrics`). Failed authentication is rate limited by client IP. Set `TRUSTED_PROXIES` when running behind a proxy. |
| **Resource bounds** | Circuit breaker on Wazuh calls: opens after 5 consecutive failures, retries after 60 s. Oversized tool results are truncated with a note (`MAX_TOOL_RESPONSE_CHARS`). A result that is missing parts (failed Indexer shards, an unreadable source) says which parts and why instead of reading as "nothing found". `limit` on `get_wazuh_alerts` and `search_security_events` is capped at `MAX_ALERTS_PER_QUERY` (default 1000). The in-memory session store is capped at `MAX_SESSIONS` (1000) and `MAX_SESSIONS_PER_PRINCIPAL` (100), and stored client metadata is truncated. |
| **Operational endpoints** | `/health`, `/ready`, `/metrics` and the API docs can be limited to monitoring hosts (`OPS_ALLOWED_IPS`, checked against the connection address, not forwarded headers); the API docs are off in production unless `API_DOCS_ENABLED=true`. |
| **Container** | Runs as UID 1000; `compose.yml` sets a read-only root filesystem, `cap_drop: ALL` and `no-new-privileges`. The runtime image does not include pip. |

There is no built-in TLS listener; terminate TLS at a reverse proxy or load balancer. Report vulnerabilities as described in [SECURITY.md](https://github.com/alokemajumder/Wazuh-MCP-Server/blob/main/SECURITY.md).

---

## Configuration

All settings are environment variables (usually via `.env`). The ones most deployments touch:

| Variable | Default | Purpose |
|----------|---------|---------|
| `WAZUH_HOST`, `WAZUH_USER`, `WAZUH_PASS` | — | Manager API connection (required) |
| `WAZUH_PORT` | `55000` | Manager API port |
| `WAZUH_CA_BUNDLE` | — | CA PEM used instead of the system store to verify the Manager and Indexer; see [Manager TLS](https://github.com/alokemajumder/Wazuh-MCP-Server/blob/main/docs/configuration.md#manager-tls) |
| `WAZUH_ALLOW_SELF_SIGNED` | `false` | `true` connects to the Manager without certificate verification (logged at startup) |
| `WAZUH_INDEXER_HOST`, `WAZUH_INDEXER_USER`, `WAZUH_INDEXER_PASS` | — | Indexer connection; an `http://` host prefix selects plain HTTP |
| `WAZUH_INDEXER_PORT` | `9200` | Indexer port |
| `ENVIRONMENT` | `development` | `production` requires a strong `AUTH_SECRET_KEY` (unless `AUTH_MODE=none`) |
| `AUTH_MODE` | `bearer` | `bearer`, `oauth` or `none` |
| `AUTH_SECRET_KEY` | generated per process outside production | Token signing key; use the same value on every instance |
| `MCP_API_KEY` / `API_KEYS` | generated per process if unset (read-only; printed only in development with `AUTH_MODE=bearer`) | A single `wazuh_` key, or a JSON list of hashed keys with per-key scopes |
| `MCP_API_KEY_SCOPES` | `wazuh:read` | Space-separated scopes for `MCP_API_KEY` |
| `OAUTH_ISSUER_URL` | derived from the request | Public HTTPS URL of the server, for `AUTH_MODE=oauth` |
| `OAUTH_IDP_ISSUER` | — | OpenID Connect provider for OAuth sign-in (with `OAUTH_IDP_CLIENT_ID`); API-key sign-in when unset |
| `WAZUH_REQUIRE_ACTION_CONFIRMATION` | `true` in production, else `false` | Write tools require `confirm=true` |
| `MCP_HOST`, `MCP_PORT` | `127.0.0.1` (`0.0.0.0` in the Docker image), `3000` | Bind address and port |
| `ALLOWED_ORIGINS` | `https://claude.ai,http://localhost:3000` | CORS allow-list (exact match) |
| `MCP_TRANSPORT` | `http` | `stdio` serves one client on stdin/stdout instead (same as `--stdio`) |
| `MCP_STDIO_SCOPES` | `wazuh:read` | Scopes of the stdio caller; add `wazuh:write` to list the write tools |
| `WAZUH_TOOLSETS`, `WAZUH_DISABLED_TOOLS` | all enabled | Limit the exposed tools |
| `REDIS_URL` | — | Shared session store for multi-instance deployments |
| `OPS_ALLOWED_IPS` | — | IPs/CIDRs allowed to call `/health`, `/ready`, `/metrics` and the API docs; unset means any client |
| `API_DOCS_ENABLED` | off in production | Serve `/docs`, `/redoc`, `/openapi.json` |
| `WAZUH_CLUSTERS_FILE` | `./config/clusters.json` | Multi-cluster topology; single-cluster mode when absent |
| `RESPONSE_FORMAT` | `json` | `gcf` encodes alert, event and vulnerability collections in the compact GCF format (lossless; falls back to JSON if the encoder is unavailable) |
| `YDC_API_KEY` | — | Enables `search_external_context` |
| `WAZUH_VULN_INTEL` | `false` | Adds CISA KEV and FIRST EPSS data to vulnerability results and enables `get_vulnerability_priorities` |
| `WAZUH_THREAT_INTEL` | `false` | Lists `lookup_threat_intel`; then `VIRUSTOTAL_API_KEY` is required (see [configuration](docs/configuration.md#external-threat-intelligence)) |
| `WAZUH_EXPOSURE_LOOKUP` | `false` | Lists `lookup_credential_exposure`; then `WAZUH_EXPOSURE_DOMAINS` and `HIBP_API_KEY` are required (see [configuration](docs/configuration.md#credential-exposure-lookups)) |
| `WAZUH_MASK_OUTPUT` | `off` | `internal` masks your own IPs, host and user names and domains in tool output (see [masking](docs/configuration.md#masking-internal-identifiers)) |
| `WAZUH_SIGMA_STAGING_DIR` | — | Existing directory for Sigma rule drafts; lists `save_sigma_rule` |
| `WAZUH_EXPORT_DIR` | — | Existing directory for alert exports; lists `export_wazuh_alerts` |
| `WAZUH_STIX_IDENTITY_NAME` | — | Your organisation's name as producer of STIX bundles; with `WAZUH_EXPORT_DIR`, lists `export_stix_indicators` |
| `WAZUH_TRIAGE_STORE` | — | `indexer` keeps triage verdicts in an index on the Wazuh Indexer; lists `get_triage_history` and `record_triage_verdict` (see [configuration](docs/configuration.md#triage-verdicts)) |

Complete reference, including OAuth TTLs, rate limits, sessions and active-response settings: [Configuration Guide](https://github.com/alokemajumder/Wazuh-MCP-Server/blob/main/docs/configuration.md). Multi-cluster setup: [Multi-Cluster Guide](https://github.com/alokemajumder/Wazuh-MCP-Server/blob/main/docs/MULTI_CLUSTER.md) and [`config/clusters.json.example`](https://github.com/alokemajumder/Wazuh-MCP-Server/blob/main/config/clusters.json.example).

### From PyPI

```bash
pip install wazuh-mcp-server          # or: uv tool install wazuh-mcp-server
set -a; . ./.env; set +a              # the server reads the environment, not .env
wazuh-mcp-server
```

Or run it once without installing: `uvx wazuh-mcp-server`. Extras: `wazuh-mcp-server[redis,gcf]`.

### Run over stdio

For MCP clients that start servers as local processes. No HTTP listener, no token: the client launches `wazuh-mcp-server --stdio` and talks to it over stdin and stdout. Needs 5.4.0 or later.

```json
{
  "mcpServers": {
    "wazuh": {
      "command": "wazuh-mcp-server",
      "args": ["--stdio"],
      "env": {
        "WAZUH_HOST": "your-wazuh-manager",
        "WAZUH_USER": "your-api-user",
        "WAZUH_PASS": "your-api-password",
        "WAZUH_INDEXER_HOST": "your-wazuh-indexer",
        "WAZUH_INDEXER_USER": "your-indexer-user",
        "WAZUH_INDEXER_PASS": "your-indexer-password"
      }
    }
  }
}
```

- Read-only unless `MCP_STDIO_SCOPES="wazuh:read wazuh:write"`. Write tools then still need `confirm=true`; over stdio that gate is on unless you turn it off.
- The Wazuh credentials sit in the client's configuration file on that machine. Use a Wazuh API user with only the permissions the tools need, and prefer the HTTP server when several people share one deployment.
- Logs go to stderr, which most clients show in their MCP log.

Details: [stdio transport](https://github.com/alokemajumder/Wazuh-MCP-Server/blob/main/docs/configuration.md#stdio-transport).

### Running from source

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[redis,gcf]"      # extras are optional
set -a; . ./.env; set +a           # the server reads the environment, not .env
python -m wazuh_mcp_server
```

Requires Python 3.11 or later.

---

## HTTP Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/mcp` | POST, GET, DELETE | MCP Streamable HTTP |
| `/` | POST, GET | Same handler as `/mcp` |
| `/sse` | GET, POST | Returns `410 Gone`; use `/mcp` |
| `/health` | GET | Liveness; no dependency checks |
| `/ready` | GET | Readiness; 503 when the Manager, Indexer or memory headroom check fails |
| `/metrics` | GET | Prometheus metrics |
| `/auth/token` | POST | Exchange an API key for a bearer JWT |
| `/.well-known/oauth-authorization-server` | GET | OAuth metadata (RFC 8414), `AUTH_MODE=oauth` only |
| `/.well-known/oauth-protected-resource` | GET | Protected-resource metadata (RFC 9728), `AUTH_MODE=oauth` only |
| `/oauth/authorize`, `/oauth/token`, `/oauth/revoke`, `/oauth/register`, `/oauth/callback` | GET/POST | OAuth endpoints, `AUTH_MODE=oauth` only (`/oauth/register` requires `OAUTH_ENABLE_DCR=true` and no `OAUTH_IDP_ISSUER`; `/oauth/callback` is the OpenID Connect redirect URI and needs `OAUTH_IDP_ISSUER`) |
| `/docs`, `/redoc`, `/openapi.json` | GET | OpenAPI documentation; off in production unless `API_DOCS_ENABLED=true` |

---

## What you can ask

The server does not call a model. It gives the model you choose a set of tools, and the model picks them from a plain-language request:

| You ask | The model calls |
|---------|-----------------|
| "What changed under `/etc` on the web servers last night, and who changed it?" | `get_fim_events` |
| "Is this week worse than last week, and which rules are driving it?" | `get_alert_trends` |
| "Show me everything 45.155.205.9 did, in order." | `get_entity_timeline` |
| "Is anything on the network calling out at regular intervals?" | `detect_beaconing` |
| "Which accounts are being brute-forced or sprayed, and did any of them get in?" | `get_targeted_accounts` |
| "Have we triaged this rule on this host before, and what did we decide?" | `get_triage_history` (with `WAZUH_TRIAGE_STORE`) |
| "Hunt for encoded PowerShell over the last 7 days." | `run_threat_hunt` |
| "Why did rule 5710 fire, and what does it match?" | `search_wazuh_rules` |
| "Which hosts still have OpenSSL 3.0 installed?" | `search_installed_software` |
| "Which of our open CVEs are being exploited in the wild?" | `get_vulnerability_priorities` |
| "Where do we stand on ISO 27001 Annex A?" | `get_iso27001_dashboard`, `get_iso27001_gap_analysis` |
| "Draft a detection for what that rule has been catching, and test it." | `draft_sigma_rule`, `test_sigma_rule` |
| "Export the indicators from this incident as STIX for the threat-intel team." | `export_stix_indicators` (needs the `wazuh:write` scope) |
| "Are any of our staff addresses in a known breach?" | `lookup_credential_exposure` (with `WAZUH_EXPOSURE_LOOKUP=true`) |
| "Block that address and confirm the block is in place." | `wazuh_block_ip`, `wazuh_check_blocked_ip` (needs the `wazuh:write` scope) |

The 10 guided prompts (alert triage, incident response, brute force, IOC investigation, shift handover and more) chain these into full workflows. The full list is under [Tools](#tools).

---

## Project Layout

```
src/wazuh_mcp_server/
├── server.py              # FastAPI app, MCP protocol handling, tool definitions and dispatch
├── stdio.py               # stdio transport for clients that start the server as a process
├── toolsets.py            # Toolset membership, WAZUH_TOOLSETS resolution, tool annotations
├── config.py              # Environment configuration and startup validation
│
├── auth.py                # API keys and bearer JWTs
├── oauth.py               # OAuth 2.0 authorization server (PKCE, API-key sign-in)
├── oidc.py                # OpenID Connect sign-in at an external identity provider
├── security.py            # Rate limiting, request and input validation, log redaction
├── output_masking.py      # Optional masking of internal identifiers in tool output
├── completeness.py        # Completeness notices for partial results
│
├── fim_events.py          # File integrity monitoring events
├── alert_trends.py        # Trends, geography and beaconing
├── alert_export.py        # Alert export to JSON Lines
├── entity_timeline.py     # One IP, agent or user in time order
├── attack_chains.py       # MITRE ATT&CK tactic progression
├── threat_hunts.py        # Named hunts
├── sigma_rules.py         # Sigma rule drafting, validation and conversion
├── ruleset.py             # Rule and decoder lookup
├── threat_intel.py        # Opt-in external threat-intel lookups
├── credential_exposure.py # Opt-in breach and stealer-log lookups of your own domains
├── vuln_intel.py          # CISA KEV and FIRST EPSS feeds
├── vuln_pipeline.py       # Vulnerability detection health check
├── software_inventory.py  # Fleet-wide package search
├── process_inventory.py   # Fleet-wide process search
├── service_inventory.py   # Fleet-wide service search
├── index_schema.py        # Indexer field checks
├── soc_prompts.py         # SOC workflow prompts and the analysis-rules resource
│
├── clusters.py            # Multi-cluster registry and Cross-Cluster Search routing
├── session_store.py       # In-memory and Redis session storage
├── resilience.py          # Circuit breakers, retries, graceful shutdown
├── monitoring.py          # Prometheus metrics, structured logging
├── gcf_format.py          # Optional GCF response encoding
└── api/
    ├── wazuh_client.py    # Wazuh Manager REST API client
    ├── wazuh_indexer.py   # Wazuh Indexer (OpenSearch) client
    └── wcs.py             # Wazuh 5.x (WCS) documents to 4.x shapes
```

---

## Documentation

| Document | Contents |
|----------|----------|
| [Configuration Guide](https://github.com/alokemajumder/Wazuh-MCP-Server/blob/main/docs/configuration.md) | Every environment variable, auth modes, RBAC |
| [Claude Integration](https://github.com/alokemajumder/Wazuh-MCP-Server/blob/main/docs/CLAUDE_INTEGRATION.md) | Connecting Claude custom connectors |
| [Local LLM Guide](https://github.com/alokemajumder/Wazuh-MCP-Server/blob/main/docs/LOCAL_LLM.md) | vLLM, Open WebUI, Ollama, LiteLLM, tool-selection eval |
| [Multi-Cluster](https://github.com/alokemajumder/Wazuh-MCP-Server/blob/main/docs/MULTI_CLUSTER.md) | Named clusters and Cross-Cluster Search |
| [Operations](https://github.com/alokemajumder/Wazuh-MCP-Server/blob/main/docs/OPERATIONS.md) | Deployment (Compose, Kubernetes), metrics and the Grafana dashboard, maintenance |
| [Advanced Features](https://github.com/alokemajumder/Wazuh-MCP-Server/blob/main/docs/ADVANCED_FEATURES.md) | Multi-instance deployment, compact output |
| [Troubleshooting](https://github.com/alokemajumder/Wazuh-MCP-Server/blob/main/docs/TROUBLESHOOTING.md) | Common problems and fixes |
| [API Reference](https://github.com/alokemajumder/Wazuh-MCP-Server/blob/main/docs/api/) | Per-tool parameters, examples and notes; [prompts](https://github.com/alokemajumder/Wazuh-MCP-Server/blob/main/docs/api/prompts.md) |
| [Security Hardening](https://github.com/alokemajumder/Wazuh-MCP-Server/blob/main/docs/security/) | Hardening guidance |
| [MCP Compliance](https://github.com/alokemajumder/Wazuh-MCP-Server/blob/main/MCP_COMPLIANCE_VERIFICATION.md) | Protocol conformance notes |
| [Wazuh Compatibility](https://github.com/alokemajumder/Wazuh-MCP-Server/blob/main/WAZUH_COMPATIBILITY.md) | Supported Wazuh versions, differences between them, endpoints and permissions |
| [Upgrading](https://github.com/alokemajumder/Wazuh-MCP-Server/blob/main/UPGRADING.md) · [Changelog](https://github.com/alokemajumder/Wazuh-MCP-Server/blob/main/CHANGELOG.md) · [Security Policy](https://github.com/alokemajumder/Wazuh-MCP-Server/blob/main/SECURITY.md) | Release notes and policies |

Related project: [Wazuh Autopilot](https://github.com/alokemajumder/Wazuh-Autopilot) builds automated SOC workflows on top of this server.

---

## Contributing

See [CONTRIBUTING.md](https://github.com/alokemajumder/Wazuh-MCP-Server/blob/main/CONTRIBUTING.md). Bugs, feature requests and questions go to [Issues](https://github.com/alokemajumder/Wazuh-MCP-Server/issues), and security reports to a private [security advisory](https://github.com/alokemajumder/Wazuh-MCP-Server/security/advisories/new).

---

## License

[MIT](https://github.com/alokemajumder/Wazuh-MCP-Server/blob/main/LICENSE)

---

## Acknowledgments

Thanks to everyone who has contributed code, reviews, ideas and bug reports. What each person did is in [ACKNOWLEDGMENTS.md](https://github.com/alokemajumder/Wazuh-MCP-Server/blob/main/ACKNOWLEDGMENTS.md).

<table>
<tr>
<td align="center"><a href="https://github.com/andrzej-piotrowski-pl"><img src="https://github.com/andrzej-piotrowski-pl.png?size=96" width="48" height="48" alt=""><br><sub>@andrzej-piotrowski-pl</sub></a></td>
<td align="center"><a href="https://github.com/blackwell-systems"><img src="https://github.com/blackwell-systems.png?size=96" width="48" height="48" alt=""><br><sub>@blackwell-systems</sub></a></td>
<td align="center"><a href="https://github.com/lucascruzb"><img src="https://github.com/lucascruzb.png?size=96" width="48" height="48" alt=""><br><sub>@lucascruzb</sub></a></td>
<td align="center"><a href="https://github.com/kanylbullen"><img src="https://github.com/kanylbullen.png?size=96" width="48" height="48" alt=""><br><sub>@kanylbullen</sub></a></td>
<td align="center"><a href="https://github.com/mouse-value-add"><img src="https://github.com/mouse-value-add.png?size=96" width="48" height="48" alt=""><br><sub>@mouse-value-add</sub></a></td>
<td align="center"><a href="https://github.com/DrRSatzteil"><img src="https://github.com/DrRSatzteil.png?size=96" width="48" height="48" alt=""><br><sub>@DrRSatzteil</sub></a></td>
<td align="center"><a href="https://github.com/SiM22"><img src="https://github.com/SiM22.png?size=96" width="48" height="48" alt=""><br><sub>@SiM22</sub></a></td>
</tr>
<tr>
<td align="center"><a href="https://github.com/aiunmukto"><img src="https://github.com/aiunmukto.png?size=96" width="48" height="48" alt=""><br><sub>@aiunmukto</sub></a></td>
<td align="center"><a href="https://github.com/Karibusan"><img src="https://github.com/Karibusan.png?size=96" width="48" height="48" alt=""><br><sub>@Karibusan</sub></a></td>
<td align="center"><a href="https://github.com/lwsinclair"><img src="https://github.com/lwsinclair.png?size=96" width="48" height="48" alt=""><br><sub>@lwsinclair</sub></a></td>
<td align="center"><a href="https://github.com/markeclaudio"><img src="https://github.com/markeclaudio.png?size=96" width="48" height="48" alt=""><br><sub>@markeclaudio</sub></a></td>
<td align="center"><a href="https://github.com/firstof9"><img src="https://github.com/firstof9.png?size=96" width="48" height="48" alt=""><br><sub>@firstof9</sub></a></td>
<td align="center"><a href="https://github.com/MilkyWay88"><img src="https://github.com/MilkyWay88.png?size=96" width="48" height="48" alt=""><br><sub>@MilkyWay88</sub></a></td>
<td align="center"><a href="https://github.com/taylorwalton"><img src="https://github.com/taylorwalton.png?size=96" width="48" height="48" alt=""><br><sub>@taylorwalton</sub></a></td>
</tr>
<tr>
<td align="center"><a href="https://github.com/matveevandrey"><img src="https://github.com/matveevandrey.png?size=96" width="48" height="48" alt=""><br><sub>@matveevandrey</sub></a></td>
<td align="center"><a href="https://github.com/TimurSubasic"><img src="https://github.com/TimurSubasic.png?size=96" width="48" height="48" alt=""><br><sub>@TimurSubasic</sub></a></td>
<td align="center"><a href="https://github.com/lollko"><img src="https://github.com/lollko.png?size=96" width="48" height="48" alt=""><br><sub>@lollko</sub></a></td>
<td align="center"><a href="https://github.com/yatuk"><img src="https://github.com/yatuk.png?size=96" width="48" height="48" alt=""><br><sub>@yatuk</sub></a></td>
<td align="center"><a href="https://github.com/andreaconsadoriw"><img src="https://github.com/andreaconsadoriw.png?size=96" width="48" height="48" alt=""><br><sub>@andreaconsadoriw</sub></a></td>
<td align="center"><a href="https://github.com/4lexk"><img src="https://github.com/4lexk.png?size=96" width="48" height="48" alt=""><br><sub>@4lexk</sub></a></td>
<td align="center"><a href="https://github.com/bl4ck5w4n07"><img src="https://github.com/bl4ck5w4n07.png?size=96" width="48" height="48" alt=""><br><sub>@bl4ck5w4n07</sub></a></td>
</tr>
<tr>
<td align="center"><a href="https://github.com/cbassonbgroup"><img src="https://github.com/cbassonbgroup.png?size=96" width="48" height="48" alt=""><br><sub>@cbassonbgroup</sub></a></td>
<td align="center"><a href="https://github.com/cristi0204"><img src="https://github.com/cristi0204.png?size=96" width="48" height="48" alt=""><br><sub>@cristi0204</sub></a></td>
<td align="center"><a href="https://github.com/cybersentinel-06"><img src="https://github.com/cybersentinel-06.png?size=96" width="48" height="48" alt=""><br><sub>@cybersentinel-06</sub></a></td>
<td align="center"><a href="https://github.com/daod-arshad"><img src="https://github.com/daod-arshad.png?size=96" width="48" height="48" alt=""><br><sub>@daod-arshad</sub></a></td>
<td align="center"><a href="https://github.com/gnix45"><img src="https://github.com/gnix45.png?size=96" width="48" height="48" alt=""><br><sub>@gnix45</sub></a></td>
<td align="center"><a href="https://github.com/hackdefendr"><img src="https://github.com/hackdefendr.png?size=96" width="48" height="48" alt=""><br><sub>@hackdefendr</sub></a></td>
<td align="center"><a href="https://github.com/InteraxisCA"><img src="https://github.com/InteraxisCA.png?size=96" width="48" height="48" alt=""><br><sub>@InteraxisCA</sub></a></td>
</tr>
<tr>
<td align="center"><a href="https://github.com/Intrudr-Sec"><img src="https://github.com/Intrudr-Sec.png?size=96" width="48" height="48" alt=""><br><sub>@Intrudr-Sec</sub></a></td>
<td align="center"><a href="https://github.com/khangcnttspkt"><img src="https://github.com/khangcnttspkt.png?size=96" width="48" height="48" alt=""><br><sub>@khangcnttspkt</sub></a></td>
<td align="center"><a href="https://github.com/korsakul-wq"><img src="https://github.com/korsakul-wq.png?size=96" width="48" height="48" alt=""><br><sub>@korsakul-wq</sub></a></td>
<td align="center"><a href="https://github.com/mamema"><img src="https://github.com/mamema.png?size=96" width="48" height="48" alt=""><br><sub>@mamema</sub></a></td>
<td align="center"><a href="https://github.com/marcolinux46"><img src="https://github.com/marcolinux46.png?size=96" width="48" height="48" alt=""><br><sub>@marcolinux46</sub></a></td>
<td align="center"><a href="https://github.com/melmasry1987"><img src="https://github.com/melmasry1987.png?size=96" width="48" height="48" alt=""><br><sub>@melmasry1987</sub></a></td>
<td align="center"><a href="https://github.com/N0zz"><img src="https://github.com/N0zz.png?size=96" width="48" height="48" alt=""><br><sub>@N0zz</sub></a></td>
</tr>
<tr>
<td align="center"><a href="https://github.com/naudski"><img src="https://github.com/naudski.png?size=96" width="48" height="48" alt=""><br><sub>@naudski</sub></a></td>
<td align="center"><a href="https://github.com/nikopuf"><img src="https://github.com/nikopuf.png?size=96" width="48" height="48" alt=""><br><sub>@nikopuf</sub></a></td>
<td align="center"><a href="https://github.com/punkpeye"><img src="https://github.com/punkpeye.png?size=96" width="48" height="48" alt=""><br><sub>@punkpeye</sub></a></td>
<td align="center"><a href="https://github.com/reflectme-source"><img src="https://github.com/reflectme-source.png?size=96" width="48" height="48" alt=""><br><sub>@reflectme-source</sub></a></td>
<td align="center"><a href="https://github.com/siddhesh-001"><img src="https://github.com/siddhesh-001.png?size=96" width="48" height="48" alt=""><br><sub>@siddhesh-001</sub></a></td>
<td align="center"><a href="https://github.com/SurakshithDT"><img src="https://github.com/SurakshithDT.png?size=96" width="48" height="48" alt=""><br><sub>@SurakshithDT</sub></a></td>
<td align="center"><a href="https://github.com/tonyliu9189"><img src="https://github.com/tonyliu9189.png?size=96" width="48" height="48" alt=""><br><sub>@tonyliu9189</sub></a></td>
</tr>
<tr>
<td align="center"><a href="https://github.com/Uberkarhu"><img src="https://github.com/Uberkarhu.png?size=96" width="48" height="48" alt=""><br><sub>@Uberkarhu</sub></a></td>
<td align="center"><a href="https://github.com/Vasanth120v"><img src="https://github.com/Vasanth120v.png?size=96" width="48" height="48" alt=""><br><sub>@Vasanth120v</sub></a></td>
<td align="center"><a href="https://github.com/Vsg0mes"><img src="https://github.com/Vsg0mes.png?size=96" width="48" height="48" alt=""><br><sub>@Vsg0mes</sub></a></td>
<td align="center"><a href="https://github.com/wqfh"><img src="https://github.com/wqfh.png?size=96" width="48" height="48" alt=""><br><sub>@wqfh</sub></a></td>
</tr>
</table>

**Built on and works with**

- [Wazuh](https://wazuh.com/) — open source security platform
- [Model Context Protocol](https://modelcontextprotocol.io/) — the protocol this server implements
- [vLLM](https://github.com/vllm-project/vllm), [Ollama](https://ollama.com/) and [Open WebUI](https://github.com/open-webui/open-webui) — local model serving and chat, used in the local LLM stack

---

<details>
<summary><strong>Contributors</strong></summary>

<!-- CONTRIBUTORS-START -->
### Contributors

<table>
<tr>
<td align="center"><a href="https://github.com/alokemajumder" title="Code, Issues, PRs, Discussions"><img src="https://github.com/alokemajumder.png?size=96" width="48" height="48" alt=""><br><sub>@alokemajumder</sub></a></td>
<td align="center"><a href="https://github.com/kanylbullen" title="Code, Issues, PRs"><img src="https://github.com/kanylbullen.png?size=96" width="48" height="48" alt=""><br><sub>@kanylbullen</sub></a></td>
<td align="center"><a href="https://github.com/Karibusan" title="Code, Issues, PRs"><img src="https://github.com/Karibusan.png?size=96" width="48" height="48" alt=""><br><sub>@Karibusan</sub></a></td>
<td align="center"><a href="https://github.com/gensecai-dev" title="Code, PRs, Discussions"><img src="https://github.com/gensecai-dev.png?size=96" width="48" height="48" alt=""><br><sub>@gensecai-dev</sub></a></td>
<td align="center"><a href="https://github.com/AAD0098" title="Code, PRs"><img src="https://github.com/AAD0098.png?size=96" width="48" height="48" alt=""><br><sub>@AAD0098</sub></a></td>
<td align="center"><a href="https://github.com/aiunmukto" title="Code, PRs"><img src="https://github.com/aiunmukto.png?size=96" width="48" height="48" alt=""><br><sub>@aiunmukto</sub></a></td>
<td align="center"><a href="https://github.com/alokeai" title="Code, PRs"><img src="https://github.com/alokeai.png?size=96" width="48" height="48" alt=""><br><sub>@alokeai</sub></a></td>
</tr>
<tr>
<td align="center"><a href="https://github.com/andrzej-piotrowski-pl" title="Code, PRs"><img src="https://github.com/andrzej-piotrowski-pl.png?size=96" width="48" height="48" alt=""><br><sub>@andrzej-piotrowski-pl</sub></a></td>
<td align="center"><a href="https://github.com/blackwell-systems" title="Code, PRs"><img src="https://github.com/blackwell-systems.png?size=96" width="48" height="48" alt=""><br><sub>@blackwell-systems</sub></a></td>
<td align="center"><a href="https://github.com/ebubekirrcihangirr6060" title="Code, PRs"><img src="https://github.com/ebubekirrcihangirr6060.png?size=96" width="48" height="48" alt=""><br><sub>@ebubekirrcihangirr6060</sub></a></td>
<td align="center"><a href="https://github.com/firstof9" title="Code, PRs"><img src="https://github.com/firstof9.png?size=96" width="48" height="48" alt=""><br><sub>@firstof9</sub></a></td>
<td align="center"><a href="https://github.com/lucascruzb" title="Code, PRs"><img src="https://github.com/lucascruzb.png?size=96" width="48" height="48" alt=""><br><sub>@lucascruzb</sub></a></td>
<td align="center"><a href="https://github.com/lwsinclair" title="Code, PRs"><img src="https://github.com/lwsinclair.png?size=96" width="48" height="48" alt=""><br><sub>@lwsinclair</sub></a></td>
<td align="center"><a href="https://github.com/markeclaudio" title="Code, PRs"><img src="https://github.com/markeclaudio.png?size=96" width="48" height="48" alt=""><br><sub>@markeclaudio</sub></a></td>
</tr>
<tr>
<td align="center"><a href="https://github.com/mouse-value-add" title="Code, PRs"><img src="https://github.com/mouse-value-add.png?size=96" width="48" height="48" alt=""><br><sub>@mouse-value-add</sub></a></td>
<td align="center"><a href="https://github.com/shreyanshverma7" title="Code, PRs"><img src="https://github.com/shreyanshverma7.png?size=96" width="48" height="48" alt=""><br><sub>@shreyanshverma7</sub></a></td>
<td align="center"><a href="https://github.com/SiM22" title="Code, PRs"><img src="https://github.com/SiM22.png?size=96" width="48" height="48" alt=""><br><sub>@SiM22</sub></a></td>
<td align="center"><a href="https://github.com/Sultanast01" title="Code, PRs"><img src="https://github.com/Sultanast01.png?size=96" width="48" height="48" alt=""><br><sub>@Sultanast01</sub></a></td>
<td align="center"><a href="https://github.com/DrRSatzteil" title="PRs"><img src="https://github.com/DrRSatzteil.png?size=96" width="48" height="48" alt=""><br><sub>@DrRSatzteil</sub></a></td>
<td align="center"><a href="https://github.com/MilkyWay88" title="PRs"><img src="https://github.com/MilkyWay88.png?size=96" width="48" height="48" alt=""><br><sub>@MilkyWay88</sub></a></td>
<td align="center"><a href="https://github.com/slavaolesik" title="PRs"><img src="https://github.com/slavaolesik.png?size=96" width="48" height="48" alt=""><br><sub>@slavaolesik</sub></a></td>
</tr>
<tr>
<td align="center"><a href="https://github.com/taylorwalton" title="PRs"><img src="https://github.com/taylorwalton.png?size=96" width="48" height="48" alt=""><br><sub>@taylorwalton</sub></a></td>
<td align="center"><a href="https://github.com/4lexk" title="Issues"><img src="https://github.com/4lexk.png?size=96" width="48" height="48" alt=""><br><sub>@4lexk</sub></a></td>
<td align="center"><a href="https://github.com/andreaconsadoriw" title="Issues"><img src="https://github.com/andreaconsadoriw.png?size=96" width="48" height="48" alt=""><br><sub>@andreaconsadoriw</sub></a></td>
<td align="center"><a href="https://github.com/cbassonbgroup" title="Issues"><img src="https://github.com/cbassonbgroup.png?size=96" width="48" height="48" alt=""><br><sub>@cbassonbgroup</sub></a></td>
<td align="center"><a href="https://github.com/cristi0204" title="Issues"><img src="https://github.com/cristi0204.png?size=96" width="48" height="48" alt=""><br><sub>@cristi0204</sub></a></td>
<td align="center"><a href="https://github.com/cybersentinel-06" title="Issues"><img src="https://github.com/cybersentinel-06.png?size=96" width="48" height="48" alt=""><br><sub>@cybersentinel-06</sub></a></td>
<td align="center"><a href="https://github.com/daod-arshad" title="Issues"><img src="https://github.com/daod-arshad.png?size=96" width="48" height="48" alt=""><br><sub>@daod-arshad</sub></a></td>
</tr>
<tr>
<td align="center"><a href="https://github.com/InteraxisCA" title="Issues"><img src="https://github.com/InteraxisCA.png?size=96" width="48" height="48" alt=""><br><sub>@InteraxisCA</sub></a></td>
<td align="center"><a href="https://github.com/Intrudr-Sec" title="Issues"><img src="https://github.com/Intrudr-Sec.png?size=96" width="48" height="48" alt=""><br><sub>@Intrudr-Sec</sub></a></td>
<td align="center"><a href="https://github.com/khangcnttspkt" title="Issues"><img src="https://github.com/khangcnttspkt.png?size=96" width="48" height="48" alt=""><br><sub>@khangcnttspkt</sub></a></td>
<td align="center"><a href="https://github.com/korsakul-wq" title="Issues"><img src="https://github.com/korsakul-wq.png?size=96" width="48" height="48" alt=""><br><sub>@korsakul-wq</sub></a></td>
<td align="center"><a href="https://github.com/lollko" title="Issues"><img src="https://github.com/lollko.png?size=96" width="48" height="48" alt=""><br><sub>@lollko</sub></a></td>
<td align="center"><a href="https://github.com/mamema" title="Issues"><img src="https://github.com/mamema.png?size=96" width="48" height="48" alt=""><br><sub>@mamema</sub></a></td>
<td align="center"><a href="https://github.com/marcolinux46" title="Issues"><img src="https://github.com/marcolinux46.png?size=96" width="48" height="48" alt=""><br><sub>@marcolinux46</sub></a></td>
</tr>
<tr>
<td align="center"><a href="https://github.com/matveevandrey" title="Issues"><img src="https://github.com/matveevandrey.png?size=96" width="48" height="48" alt=""><br><sub>@matveevandrey</sub></a></td>
<td align="center"><a href="https://github.com/N0zz" title="Issues"><img src="https://github.com/N0zz.png?size=96" width="48" height="48" alt=""><br><sub>@N0zz</sub></a></td>
<td align="center"><a href="https://github.com/naudski" title="Issues"><img src="https://github.com/naudski.png?size=96" width="48" height="48" alt=""><br><sub>@naudski</sub></a></td>
<td align="center"><a href="https://github.com/nikopuf" title="Issues"><img src="https://github.com/nikopuf.png?size=96" width="48" height="48" alt=""><br><sub>@nikopuf</sub></a></td>
<td align="center"><a href="https://github.com/punkpeye" title="Issues"><img src="https://github.com/punkpeye.png?size=96" width="48" height="48" alt=""><br><sub>@punkpeye</sub></a></td>
<td align="center"><a href="https://github.com/reflectme-source" title="Issues"><img src="https://github.com/reflectme-source.png?size=96" width="48" height="48" alt=""><br><sub>@reflectme-source</sub></a></td>
<td align="center"><a href="https://github.com/siddhesh-001" title="Issues"><img src="https://github.com/siddhesh-001.png?size=96" width="48" height="48" alt=""><br><sub>@siddhesh-001</sub></a></td>
</tr>
<tr>
<td align="center"><a href="https://github.com/SurakshithDT" title="Issues"><img src="https://github.com/SurakshithDT.png?size=96" width="48" height="48" alt=""><br><sub>@SurakshithDT</sub></a></td>
<td align="center"><a href="https://github.com/TimurSubasic" title="Issues"><img src="https://github.com/TimurSubasic.png?size=96" width="48" height="48" alt=""><br><sub>@TimurSubasic</sub></a></td>
<td align="center"><a href="https://github.com/tonyliu9189" title="Issues"><img src="https://github.com/tonyliu9189.png?size=96" width="48" height="48" alt=""><br><sub>@tonyliu9189</sub></a></td>
<td align="center"><a href="https://github.com/Uberkarhu" title="Issues"><img src="https://github.com/Uberkarhu.png?size=96" width="48" height="48" alt=""><br><sub>@Uberkarhu</sub></a></td>
<td align="center"><a href="https://github.com/Vsg0mes" title="Issues"><img src="https://github.com/Vsg0mes.png?size=96" width="48" height="48" alt=""><br><sub>@Vsg0mes</sub></a></td>
<td align="center"><a href="https://github.com/yatuk" title="Issues"><img src="https://github.com/yatuk.png?size=96" width="48" height="48" alt=""><br><sub>@yatuk</sub></a></td>
<td align="center"><a href="https://github.com/bl4ck5w4n07" title="Discussions"><img src="https://github.com/bl4ck5w4n07.png?size=96" width="48" height="48" alt=""><br><sub>@bl4ck5w4n07</sub></a></td>
</tr>
<tr>
<td align="center"><a href="https://github.com/gnix45" title="Discussions"><img src="https://github.com/gnix45.png?size=96" width="48" height="48" alt=""><br><sub>@gnix45</sub></a></td>
<td align="center"><a href="https://github.com/hackdefendr" title="Discussions"><img src="https://github.com/hackdefendr.png?size=96" width="48" height="48" alt=""><br><sub>@hackdefendr</sub></a></td>
<td align="center"><a href="https://github.com/melmasry1987" title="Discussions"><img src="https://github.com/melmasry1987.png?size=96" width="48" height="48" alt=""><br><sub>@melmasry1987</sub></a></td>
<td align="center"><a href="https://github.com/Vasanth120v" title="Discussions"><img src="https://github.com/Vasanth120v.png?size=96" width="48" height="48" alt=""><br><sub>@Vasanth120v</sub></a></td>
<td align="center"><a href="https://github.com/wqfh" title="Discussions"><img src="https://github.com/wqfh.png?size=96" width="48" height="48" alt=""><br><sub>@wqfh</sub></a></td>
</tr>
</table>
<!-- CONTRIBUTORS-END -->

> Auto-updated by [GitHub Actions](https://github.com/alokemajumder/Wazuh-MCP-Server/blob/main/.github/workflows/update-contributors.yml)

</details>

---

<sub>The README, the guides under `docs/` and the manuals in this repository were written with the help of Claude.</sub>

<sub>Community-developed open-source project. Not an official Wazuh product, and not affiliated with or endorsed by Wazuh, Inc. Wazuh® is a registered trademark of Wazuh, Inc.</sub>

<!-- mcp-name: io.github.alokemajumder/wazuh-mcp-server -->
