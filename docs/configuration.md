# Configuration Reference

Every environment variable the server reads, with its default, validation and effect. [`.env.example`](../.env.example) is a ready-to-copy template using the same names.

## How configuration is loaded

- The server reads its settings from **process environment variables** only. It does not load a `.env` file on its own.
- **Docker Compose** passes `.env` to the container through `env_file`. `compose.yml` then overrides three values: `MCP_HOST=0.0.0.0`, `MCP_PORT=3000` and `ENVIRONMENT=production`. `compose.dev.yml` sets `ENVIRONMENT=development` and `LOG_LEVEL=DEBUG` instead.
- **The Docker image** defaults to `ENVIRONMENT=production`, `MCP_HOST=0.0.0.0`, `MCP_PORT=3000` and `LOG_LEVEL=INFO`. With `docker run --env-file .env`, values in `.env` replace these defaults, so pass `-e MCP_HOST=0.0.0.0 -e ENVIRONMENT=production` as the README shows.
- **Running from source** (`python -m wazuh_mcp_server`): export the variables yourself, for example `set -a; . ./.env; set +a`.
- In `.env`, quote values that contain spaces or JSON (`MCP_API_KEY_SCOPES="wazuh:read wazuh:write"`, `API_KEYS='[...]'`) so that both Compose and the shell read them intact. `docker run --env-file` keeps the quotes; the server strips one pair of matching surrounding quotes from `MCP_API_KEY_SCOPES`, `API_KEYS` and the `OAUTH_IDP_*` list, scope and map values. Do not put a trailing comment after an empty value (`VAR=  # note` sets `VAR` to the comment text under Compose).
- Settings are read once, at startup. After changing `.env`, recreate the container with `docker compose up -d`. `docker compose restart` keeps the environment the container was created with.

### Startup validation

Invalid values stop the server at startup: it logs the error and exits with a non-zero status. The checks cover port ranges, positive integers, `ENVIRONMENT`, `AUTH_MODE`, boolean spelling, toolset names, `MAX_MEMORY_MB`, `WAZUH_CA_BUNDLE`, the active-response undo command names, the `OAUTH_IDP_*` settings, `WAZUH_API_VERSION`, the `WAZUH_ATTACK_*` weights, `MCP_STDIO_SCOPES`, the `WAZUH_VULN_*`, `WAZUH_THREAT_INTEL_*`, `WAZUH_EXPOSURE_*` and `WAZUH_MASK_*` settings, `WAZUH_SIGMA_STAGING_DIR` and `WAZUH_EXPORT_DIR` (each must be an existing writable directory), the `WAZUH_TRIAGE_*` settings, `OPS_ALLOWED_IPS`, a `WAZUH_HOST`/`WAZUH_INDEXER_HOST` that contains a port or path, the clusters file and, in production, `AUTH_SECRET_KEY`. Each table below lists the checks that apply to that variable.

`WAZUH_HOST`, `WAZUH_USER` and `WAZUH_PASS` must be non-empty: if any is missing, startup fails with `Required Wazuh Manager settings are not set: <names>`. Whether the Manager is reachable and the credentials are valid is not checked at startup; a wrong host or password shows up on the first tool call (see [Troubleshooting](TROUBLESHOOTING.md#tool-calls-fail-with-connection-errors)).

### Boolean values

There are two kinds of boolean variable:

- **Strict booleans** (marked *strict* below) accept `1`, `true`, `yes`, `y`, `on` and `0`, `false`, `no`, `n`, `off`, in any case. Any other value fails startup. An empty value (`VAR=`) means `false`. The default applies only when the variable is unset.
- **Opt-in flags** (marked *opt-in*) are enabled only by `true`, `1` or `yes`, in any case. Any other value, including an empty one, leaves them off.

## Wazuh Manager

Supported versions: Wazuh 4.8.0 – 4.14.12 and 5.0.0 (see [Wazuh Compatibility](../WAZUH_COMPATIBILITY.md)).

| Variable | Default | Description |
|----------|---------|-------------|
| `WAZUH_HOST` | *(none)* | **Required.** Manager hostname or IP. Any `http://`/`https://` prefix and trailing `/` are removed; a port or path is refused (use `WAZUH_PORT`). The Manager API is always called over HTTPS |
| `WAZUH_USER` | *(none)* | **Required.** Manager API user |
| `WAZUH_PASS` | *(none)* | **Required.** Manager API password |
| `WAZUH_PORT` | `55000` | Manager API port (1–65535) |
| `WAZUH_VERIFY_SSL` | `true` | *Strict.* Verify the Manager's TLS certificate |
| `WAZUH_ALLOW_SELF_SIGNED` | `false` | *Strict.* `true` disables Manager certificate verification (needed for the stock self-signed certificate unless you reissue it; see [Manager TLS](#manager-tls)). Applies only to the Manager configured here, not to the Indexer or to `clusters.json` entries |
| `WAZUH_CA_BUNDLE` | *(none)* | PEM file of the CA(s) to trust for the Manager and Indexer instead of the system store. Startup fails if the file does not exist. Not used for a connection whose verification is off; a warning is logged when that is the Manager. Also the default `ca_bundle` for [clusters.json](MULTI_CLUSTER.md#tls) entries |
| `WAZUH_API_VERSION` | `auto` | Wazuh major version: `auto` reads it from the Manager's `GET /`, `4` or `5` skips the check. Also accepts `4.x`/`5.x`, a `v` prefix and a full version such as `4.14.11`; any other value stops the server at startup. See [Wazuh 5.x](../WAZUH_COMPATIBILITY.md#wazuh-5x) |
| `REQUEST_TIMEOUT_SECONDS` | `30` | Timeout for Manager and Indexer requests (1–300). `clusters.json` entries use their own `request_timeout_seconds` |
| `MAX_CONNECTIONS` | `10` | Maximum concurrent Manager requests, and the Manager connection pool size (1–100). `clusters.json` entries always use 10 |
| `MAX_ALERTS_PER_QUERY` | `1000` | Largest `limit` accepted by `get_wazuh_alerts` and `search_security_events` (1–10000); also advertised as the schema maximum. Other tools keep their own caps |

Manager certificate verification is on unless `WAZUH_VERIFY_SSL=false` or `WAZUH_ALLOW_SELF_SIGNED=true`.

### Manager TLS

The Manager certificate is verified by default. How to satisfy that depends on the certificate:

- **Stock install.** Wazuh generates `<WAZUH_PATH>/api/configuration/ssl/server.crt` (default `/var/ossec/...`) self-signed for `CN=wazuh.com` with no subjectAltName. Python matches hostnames only against the subjectAltName, so this certificate cannot be verified for any `WAZUH_HOST`, even if you pin it as the CA bundle. Either reissue it (next point) or set `WAZUH_ALLOW_SELF_SIGNED=true` to connect without verification, which is how earlier versions behaved.
- **Reissued certificate.** Issue a server certificate whose subjectAltName matches `WAZUH_HOST` (DNS name or IP), configure it in the Manager's `api.yaml` (`https.cert` / `https.key`), and point `WAZUH_CA_BUNDLE` at the PEM of the CA that signed it.
- **Publicly trusted certificate.** Nothing to set; the system trust store is used.

`WAZUH_CA_BUNDLE` replaces the system trust store for both the Manager and the Indexer. If they are signed by different CAs (for example your CA and the Indexer's `root-ca.pem` from `wazuh-certs-tool`), concatenate both PEM files into one bundle.

The container runs Python 3.13, which applies strict X.509 checks: a CA certificate needs a `keyUsage` extension with `keyCertSign`, and server certificates need a subjectAltName. A CA made without `keyUsage` fails with `CA cert does not include key usage extension`.

When verification fails, the first tool call that reaches the Manager returns `Connection failed: TLS certificate verification failed for <host>.` followed by these options. The server logs a startup warning (an error in production) whenever Manager verification is disabled.

Entries in `clusters.json` have their own `verify_ssl`, `indexer_verify_ssl` and `ca_bundle` fields; see [Multi-Cluster TLS](MULTI_CLUSTER.md#tls).

## Wazuh Indexer

The Indexer is required for alert search, alert aggregation, vulnerability tools and alert-backed compliance checks. The Manager API has no alerts endpoint, and its vulnerability endpoints were removed in Wazuh 4.8.0. When the Indexer is not configured, these tools return a "Wazuh Indexer not configured" error.

| Variable | Default | Description |
|----------|---------|-------------|
| `WAZUH_INDEXER_HOST` | *(none)* | Indexer hostname or IP. An `http://` prefix selects plain HTTP unless `WAZUH_INDEXER_SSL` is set |
| `WAZUH_INDEXER_PORT` | `9200` | Indexer port (1–65535) |
| `WAZUH_INDEXER_USER` | *(none)* | Indexer user |
| `WAZUH_INDEXER_PASS` | *(none)* | Indexer password |
| `WAZUH_INDEXER_SSL` | `true` | *Strict.* Use HTTPS. When unset, the scheme comes from the host prefix: HTTPS unless the host starts with `http://` |
| `WAZUH_INDEXER_VERIFY_SSL` | `true` | *Strict.* Verify the Indexer's TLS certificate. Stock Indexer certificates are signed by the `root-ca.pem` that `wazuh-certs-tool` generates, which is not in the system store: add it to `WAZUH_CA_BUNDLE`, or set this to `false` to skip verification. `WAZUH_ALLOW_SELF_SIGNED` does not affect the Indexer |

## Server

| Variable | Default | Description |
|----------|---------|-------------|
| `ENVIRONMENT` | `development` (image: `production`) | `development`/`dev` or `production`/`prod`. Any other value fails startup. See [Production requirements](#production-requirements) |
| `MCP_HOST` | `127.0.0.1` (`0.0.0.0` in the Docker image) | Bind address. Pinned to `0.0.0.0` inside the Compose container |
| `MCP_PORT` | `3000` | Listen port (1–65535). Plain HTTP only; terminate TLS at a reverse proxy. Pinned to `3000` inside the Compose container |
| `LOG_LEVEL` | `INFO` | `DEBUG`, `INFO`, `WARNING`, `ERROR` or `CRITICAL`. `WARN` is accepted as `WARNING`. Unrecognised values fall back to `INFO` |
| `LOG_FORMAT` | `text` | `json` writes one JSON object per line, including the request correlation ID and any structured fields. Any other value selects text |
| `MCP_MAX_CONNECTIONS` | `1000` | Open connections the server accepts (positive integer), event streams included. Past it, new connections get `503`. A client may hold at most 10 `GET /mcp` event streams at once; an 11th gets `429`. A stream closes when its token or session expires |
| `MAX_MEMORY_MB` | `512` | Memory ceiling in MiB (minimum 64). Once the process RSS exceeds it, every request except `/health`, `/ready` and `/metrics` gets `503 Server overloaded`, and `/ready` reports `memory: over_limit`. Memory is sampled at most every 30 s |
| `WEB_CONCURRENCY`, `UVICORN_WORKERS`, `GUNICORN_WORKERS` | *(none)* | Not used to start workers. The server always runs a single process. A value above 1 only logs a warning, because token revocation, OAuth state and rate limits are held in each process |

## stdio transport

`wazuh-mcp-server --stdio` (or `MCP_TRANSPORT=stdio`) serves one client over stdin and stdout instead of listening on HTTP. It is for MCP clients that start servers as child processes. The tools, guard rails, redaction, masking and audit log are the same code as over HTTP.

| Variable | Default | Description |
|----------|---------|-------------|
| `MCP_TRANSPORT` | `http` | `stdio` selects the stdio transport, as `--stdio` on the command line does. Any other value means HTTP: older `.env` files carry values such as `sse` from releases that ignored this variable |
| `MCP_STDIO_SCOPES` | `wazuh:read` | Scopes of the caller, space- or comma-separated: `wazuh:read`, `wazuh:write`. It must include `wazuh:read`. An unknown scope stops startup |

What differs from HTTP:

- **Who the caller is.** There is no token. The user who started the process is the caller, shown as `client=stdio` in the audit log. `AUTH_MODE`, `AUTH_SECRET_KEY`, `MCP_API_KEY`, the OAuth settings, CORS and the HTTP rate limits are not used, so `ENVIRONMENT=production` needs none of them here.
- **Confirmation.** `WAZUH_REQUIRE_ACTION_CONFIRMATION` defaults to `true` over stdio in every environment. Set it to `false` to turn the gate off.
- **Where the credentials are.** In the environment the client gives the process, usually a configuration file on a workstation. Use a least-privilege Wazuh account ([security](security/README.md#least-privilege-wazuh-accounts)).
- **Output.** stdout carries MCP messages only, one JSON object per line. Logs go to stderr. Anything a library prints to stdout is redirected to stderr.
- **Protocol.** MCP 2026-07-28 requests are served with no handshake; a client of an earlier revision sends `initialize` first, on the same stream. Batches are refused. Requests run concurrently, at most 16 at a time, and `notifications/cancelled` stops one. A line longer than 4 MiB is discarded with an error.
- **Shutdown.** The server exits when stdin closes, after letting requests in flight finish for up to 30 seconds, and immediately on `SIGTERM` or `SIGINT`. Both end with status 0. A client that has stopped reading its answers does not keep the process alive.
- **No operational endpoints.** There is no `/health`, `/ready` or `/metrics`.

A quick check from a shell, with the Wazuh settings exported:

```bash
printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"validate_wazuh_connection","arguments":{},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}' \
  | wazuh-mcp-server --stdio 2>/dev/null
```

In the container: `docker run -i --rm --env-file .env <image> python -m wazuh_mcp_server --stdio`.

## Authentication

| Variable | Default | Description |
|----------|---------|-------------|
| `AUTH_MODE` | `bearer` | `bearer`, `oauth` or `none`. Any other value fails startup |
| `AUTH_SECRET_KEY` | random per process (outside production) | Signs JWTs and hashes API keys. **Required when `ENVIRONMENT=production` and `AUTH_MODE` is not `none`.** In production it must be at least 32 characters and must not look like a placeholder (containing `change_me`, `changeme`, `your-secret` or `example`, or starting with `<`). Use the same value on every instance. Generate with `openssl rand -hex 32` |
| `TOKEN_LIFETIME_HOURS` | `24` | Lifetime of JWTs issued by `POST /auth/token` (1–8760) |
| `MCP_API_KEY` | *(none)* | A single API key: `wazuh_` followed by 43 URL-safe characters (49 in total). Generate with `python -c "import secrets; print('wazuh_' + secrets.token_urlsafe(32))"`. A value in any other format stops the server at startup |
| `MCP_API_KEY_SCOPES` | `wazuh:read` | Space-separated scopes for `MCP_API_KEY`: `wazuh:read`, `wazuh:write`. Unknown scopes are dropped. Add `wazuh:write` to allow the active-response tools, the three file-writing tools (`save_sigma_rule`, `export_wazuh_alerts`, `export_stix_indicators`) and `record_triage_verdict` |
| `API_KEYS` | *(none)* | JSON array of keys with individual scopes (see [Multiple API keys](#multiple-api-keys)). Ignored when `MCP_API_KEY` is set. Invalid JSON, or anything other than a non-empty array of objects, stops the server at startup |
| `AUTHLESS_ALLOW_WRITE` | `false` | *Opt-in.* With `AUTH_MODE=none`, grant `wazuh:write` to every caller. Otherwise authless callers are read-only |

When no key is configured, the server generates one for the life of the process:

- **Development:** the generated key is read-only. In bearer mode it is printed to stderr at startup; in OAuth mode it is not shown. For write access, set `MCP_API_KEY` and `MCP_API_KEY_SCOPES`.
- **Production:** the generated key is read-only and is never shown, so no client can use it. Set `MCP_API_KEY` or `API_KEYS`.

Bearer JWTs are bound to the API key they were minted from. Changing `MCP_API_KEY` or removing a key from `API_KEYS` invalidates that key's tokens: clients get `401 Invalid or expired token` and must call `POST /auth/token` again. Tokens remain valid across restarts and replicas as long as `AUTH_SECRET_KEY` and the key stay the same.

### Multiple API keys

Each `API_KEYS` entry is an object with these fields:

- `id` (required): the key's identity in audit logs and rate limits.
- `name` (required).
- `key_hash` (required): the HMAC-SHA256 of the key, using `AUTH_SECRET_KEY` as the HMAC key, hex-encoded.
- `created_at` (required): an ISO 8601 timestamp.
- `scopes`, `expires_at`, `active` and `metadata` (optional).

An entry with a missing required field stops the server at startup.

```bash
KEY=$(python -c "import secrets; print('wazuh_' + secrets.token_urlsafe(32))")
HASH=$(python -c "import hmac,hashlib,sys; print(hmac.new(sys.argv[1].encode(), sys.argv[2].encode(), hashlib.sha256).hexdigest())" "$AUTH_SECRET_KEY" "$KEY")
```

```env
API_KEYS='[{"id":"alice","name":"Alice","key_hash":"<HASH>","created_at":"2026-09-01T00:00:00Z","scopes":["wazuh:read"]}]'
```

Because the hash depends on `AUTH_SECRET_KEY`, changing the secret invalidates every `API_KEYS` entry.

### OAuth (`AUTH_MODE=oauth`)

| Variable | Default | Description |
|----------|---------|-------------|
| `OAUTH_ISSUER_URL` | derived from the request | Public base URL of the server, for example `https://mcp.example.com`. When unset, the issuer is built from the request. `X-Forwarded-Proto`/`X-Forwarded-Host` are honoured only from loopback or a `TRUSTED_PROXIES` address. The server logs a warning when this is unset in production |
| `OAUTH_ENABLE_DCR` | `false` | *Strict.* Enables Dynamic Client Registration at `POST /oauth/register`. The endpoint is unauthenticated. When disabled it returns `400`. Refused at startup together with `OAUTH_IDP_ISSUER`: identity-provider sign-in has no consent step, so a self-registered client could receive other users' authorization codes. When 1000 clients are registered, clients without a live code or token are dropped, oldest first. `client_name` is limited to 256 characters, `redirect_uris` to 10 URIs of 2048 characters, `scope` to 512 characters |
| `OAUTH_ACCESS_TOKEN_TTL` | `3600` | Access-token lifetime in seconds (positive integer) |
| `OAUTH_REFRESH_TOKEN_TTL` | `86400` | Refresh-token lifetime in seconds (positive integer) |
| `OAUTH_AUTHORIZATION_CODE_TTL` | `600` | Authorization-code lifetime in seconds (positive integer) |

How the OAuth flow works:

- **Sign-in:** users sign in on `/oauth/authorize` with a `wazuh_` API key, or at an OpenID Connect provider when `OAUTH_IDP_ISSUER` is set (below). Configure `MCP_API_KEY` or `API_KEYS` before enabling OAuth; without a key, nobody can sign in. The granted scopes are the intersection of the requested scopes, the client's registered scopes and the key's scopes.
- **Pre-registered client:** a public client, `claude-desktop`, is registered for the `https://claude.ai/api/mcp/auth_callback` and `https://claude.com/api/mcp/auth_callback` redirect URIs.
- **Token handling:** PKCE with `S256` is mandatory, authorization codes are single-use, and refresh tokens rotate on every use.

#### Sign-in through an OpenID Connect identity provider

Set `OAUTH_IDP_ISSUER` to have users authenticate at Entra ID, Google Workspace, Okta, Keycloak or another OIDC provider instead of the API-key sign-in page. `/oauth/authorize` then redirects to the provider; `/oauth/callback` verifies the ID token (RS256 signature from the provider's JWKS, `iss`, `aud`, `exp`, `nonce`), applies the allow-lists below and issues the MCP authorization code. Register `<OAUTH_ISSUER_URL>/oauth/callback` as the redirect URI at the provider.

| Variable | Default | Description |
|----------|---------|-------------|
| `OAUTH_IDP_ISSUER` | *(none)* | Provider issuer URL (`https://` only), e.g. `https://login.microsoftonline.com/<tenant-id>/v2.0`. Multi-tenant Entra issuers (`/common/`, `/organizations/`, `/consumers/`) require `OAUTH_IDP_ALLOWED_TENANTS`; Google requires `OAUTH_IDP_ALLOWED_DOMAINS` or `OAUTH_IDP_ALLOWED_USERS` |
| `OAUTH_IDP_CLIENT_ID` | *(none)* | Client ID registered at the provider. Required with `OAUTH_IDP_ISSUER` |
| `OAUTH_IDP_CLIENT_SECRET` | *(none)* | Client secret; when empty the server is a public client using PKCE |
| `OAUTH_IDP_SCOPES` | `openid email profile` | Scopes requested from the provider |
| `OAUTH_IDP_ALLOWED_TENANTS` | *(none)* | Comma-separated Entra tenant IDs (`tid` claim) |
| `OAUTH_IDP_ALLOWED_DOMAINS` | *(none)* | Comma-separated domains, matched against Google's `hd` or the e-mail domain. The e-mail must be vouched for (`email_verified: true`, matching `hd`, or an allow-listed tenant) |
| `OAUTH_IDP_ALLOWED_USERS` | *(none)* | Comma-separated `sub` values, values of `OAUTH_IDP_SUBJECT_CLAIM`, or vouched e-mail addresses. A fallback `preferred_username` never matches |
| `OAUTH_IDP_GROUP_CLAIM` | `groups` | Claim holding group or role names (`roles` for Entra app roles) |
| `OAUTH_IDP_GROUP_SCOPE_MAP` | *(none)* | JSON map of group to scopes, e.g. `{"soc-admins": "wazuh:read wazuh:write", "soc-analysts": "wazuh:read"}` |
| `OAUTH_IDP_DEFAULT_SCOPE` | `wazuh:read` | Scope for users in no mapped group; empty denies them |
| `OAUTH_IDP_SUBJECT_CLAIM` | `email` | Claim used as the audited identity. An unverified e-mail is never used; the server falls back to `preferred_username` (unless it looks like an e-mail address), then `sub` |
| `OAUTH_IDP_LOGIN_TTL` | `600` | Seconds a parked authorization request waits for the user to return from the provider (1–3600) |

The granted scope is the user's mapped scope intersected with the client's registered scope. With an IdP configured, the API-key sign-in form is disabled. Parked logins live in process memory, so run one instance or route `/oauth/authorize` and `/oauth/callback` to the same one.

The `OAUTH_IDP_*` settings are validated at startup whenever `OAUTH_IDP_ISSUER` is set, even if `AUTH_MODE` is not `oauth` (a warning is then logged and the provider is not used). Startup fails when the issuer is not `https://`, `OAUTH_IDP_CLIENT_ID` is empty, a multi-tenant Entra issuer has no `OAUTH_IDP_ALLOWED_TENANTS`, a Google issuer has neither `OAUTH_IDP_ALLOWED_DOMAINS` nor `OAUTH_IDP_ALLOWED_USERS`, `OAUTH_IDP_GROUP_SCOPE_MAP` is not a JSON object of strings or maps a group to no known scope, `OAUTH_IDP_DEFAULT_SCOPE` contains an unknown scope, or `OAUTH_ENABLE_DCR=true`. The provider's discovery document is fetched on the first sign-in, not at startup; if it cannot be fetched, the client is redirected back with `error=temporarily_unavailable`.

## Network, CORS and rate limiting

| Variable | Default | Description |
|----------|---------|-------------|
| `ALLOWED_ORIGINS` | `https://claude.ai,http://localhost:3000` | Comma-separated origins used for both CORS and the `Origin` check on `/mcp` and `/`. Matching is exact, so `https://*.example.com` does not work. A request whose `Origin` header is not listed gets `403 Origin not allowed`. Requests without an `Origin` header are accepted. `*` is honoured only in development |
| `TRUSTED_PROXIES` | *(none)* | Comma-separated proxy IPs whose `X-Forwarded-For`/`X-Real-IP` headers are trusted when working out the client IP for rate limiting. OAuth issuer derivation also trusts these addresses. Set it behind a reverse proxy |
| `RATE_LIMIT_REQUESTS` | `100` | Incoming HTTP requests per window (positive integer). See below for how requests are grouped |
| `RATE_LIMIT_WINDOW` | `60` | Window for `RATE_LIMIT_REQUESTS`, in seconds (1–86400) |
| `WAZUH_API_MAX_REQUESTS_PER_MINUTE` | `100` | Outgoing Wazuh Manager API calls per rolling 60 seconds, per cluster in each server process. Startup requires a positive integer |

`/mcp` and `/` apply `RATE_LIMIT_REQUESTS` per `RATE_LIMIT_WINDOW` to each authenticated principal and client IP; other routes apply it per client IP. Failed authentication attempts count against a per-IP bucket of the same size. Over-limit requests get `429 Rate limit exceeded` with a `Retry-After` header. Each request in a JSON-RPC batch counts against the limit. `/health`, `/ready` and `/metrics` are never rate limited.

Request bodies are limited to 1 MiB, and to 16 KiB on `/auth/*` and `/oauth/*`. A body must arrive within 30 seconds, otherwise the request gets `408`. An `X-Correlation-ID` or `X-Request-ID` header is echoed back only if it is 1–64 letters, digits, `_`, `.` or `-`; otherwise the server generates one. Log records keep at most 8192 characters of any one string.

### Outgoing Manager calls

One MCP tool call can make several Manager calls. When the outgoing limit is reached, further calls wait for capacity. Cancelling a waiting call leaves its slot available. The client counts each Manager operation once, including any retries. Authentication and Indexer queries use no slots.

For example, to accept up to 600 incoming requests per minute per principal and IP on `/mcp` while allowing 300 Manager calls per minute across those callers, set the following in `.env` and restart. The startup log shows both limits.

```dotenv
RATE_LIMIT_REQUESTS=600
RATE_LIMIT_WINDOW=60
WAZUH_API_MAX_REQUESTS_PER_MINUTE=300
```

### Operational endpoints

`/health`, `/ready`, `/metrics` and the API docs (`/docs`, `/docs/oauth2-redirect`, `/redoc`, `/openapi.json`) need no authentication, so that probes and scrapers work. `/ready` reports the authentication mode, cluster IDs, session counts and why the Manager is unreachable; `/metrics` reports per-tool usage; `/health` reports the exact version.

| Variable | Default | Description |
|----------|---------|-------------|
| `OPS_ALLOWED_IPS` | *(none)* | Comma-separated IPs or CIDR networks allowed to call these endpoints, for example `192.168.130.10,10.0.0.0/8`. Unset or empty, any client can. Set, other clients get the same `404` as an unknown path. `/health` also always answers loopback, so the container healthcheck keeps working. An entry that is not an address or network, or a value with no entries at all (such as `,`), fails startup |
| `API_DOCS_ENABLED` | `false` when `ENVIRONMENT=production`, `true` otherwise | *Strict.* Serve `/docs`, `/docs/oauth2-redirect`, `/redoc` and `/openapi.json`. When off they return `404` for every client. An empty value means "use the default" |

The check uses the address of the TCP connection, never `X-Forwarded-For` or `X-Real-IP`, because a client can set those headers itself. uvicorn replaces the connection address with the forwarded one only for connections from its `FORWARDED_ALLOW_IPS` (loopback by default), that is, from a proxy on the same host. What this means for your setup:

- **Behind a reverse proxy,** requests arrive from the proxy's address, or, when the server runs in Docker and the proxy on the same host, from the Docker network gateway (for example `172.18.0.1`). Listing that address lets every client of the proxy through, so filter these paths at the proxy by client address, and use `OPS_ALLOWED_IPS` to stop anything that bypasses the proxy (other hosts reaching the container port directly).
- **A proxy that connects over loopback** (server outside Docker, or in the host network namespace) is the one case where uvicorn uses `X-Forwarded-For`, taking the right-most address its proxy did not add. That proxy must set the header itself (nginx: `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;` or `$remote_addr`). A proxy that passes the client's own header through unchanged lets any client claim a listed address, and one that sends no header makes every request look like loopback, which `/health` always accepts.
- **Prometheus or a load balancer** that calls the server directly: list its address.
- **Checks run on the Docker host** (`curl http://localhost:3000/ready`, `deploy.py`) reach the container from the Docker network gateway, not from loopback. List the gateway, or run them inside the container: `docker compose exec wazuh-main-server curl -s http://localhost:3000/ready`.

## Sessions

| Variable | Default | Description |
|----------|---------|-------------|
| `REDIS_URL` | *(none)* | Redis URL for sessions shared between instances, for example `redis://redis:6379/0`. Without it, sessions are kept in memory and are lost on restart |
| `SESSION_TTL_SECONDS` | `1800` | Redis key TTL for a session (positive integer). Read only when `REDIS_URL` is set |
| `MAX_SESSIONS` | `1000` | In-memory store: most sessions held at once (1–100000). At the limit, expired sessions are reclaimed, then the least recently active are evicted |
| `MAX_SESSIONS_PER_PRINCIPAL` | `100` | In-memory store: most sessions per principal (1–100000). The principal is the API key, or for OAuth the client plus the signed-in API key or IdP user; the principal's least recently active session is evicted first. Not applied to shared identities (`authless`, and OAuth tokens that carry neither a client nor a subject), which only `MAX_SESSIONS` bounds |

Only legacy (`initialize`-based) MCP clients create sessions; requests using the 2026-07-28 stateless protocol do not. Stored client metadata is truncated (client name, version and title; capability names only).

The session caps apply to the in-memory store; Redis expires keys itself and holds them outside the process. Eviction trades a memory outage for a re-initialize: a client holding several principals' credentials (or any caller in `AUTH_MODE=none`) can push other sessions out, and those clients then initialize again. Sessions expire after 30 minutes without activity in memory, and after `SESSION_TTL_SECONDS` without activity with Redis.

With `REDIS_URL` set, the server starts even if Redis is unreachable. While Redis is down, session requests get `503 {"error": "Session store unavailable; retry shortly"}` with `Retry-After: 5`, and `/ready` returns `503`.

## Tool exposure and output

| Variable | Default | Description |
|----------|---------|-------------|
| `WAZUH_TOOLSETS` | `all` | Comma-separated toolsets to expose: `alerts`, `agents`, `vulnerabilities`, `analysis`, `web_search`, `threat_intel`, `cases`, `compliance`, `system`, `response`, or `all`. Unknown names fail startup |
| `WAZUH_DISABLED_TOOLS` | *(none)* | Comma-separated tool names to hide, applied after `WAZUH_TOOLSETS`. Unknown names fail startup |
| `MAX_TOOL_RESPONSE_CHARS` | `1000000` | Maximum characters in one tool result (positive integer). Longer results are cut, with a note asking the caller to narrow the query |
| `WAZUH_SIGMA_STAGING_DIR` | *(none)* | An absolute path to an existing directory the server can write to. Set, it lists `save_sigma_rule`, which writes Sigma rule drafts there for review and nowhere else. A path that is relative, missing or not writable fails startup |
| `WAZUH_EXPORT_DIR` | *(none)* | An absolute path to an existing directory the server can write to. Set, it lists [`export_wazuh_alerts`](api/alerts.md#export_wazuh_alerts), which writes alert exports there and nowhere else. The files hold raw alerts: restrict the directory, and clear it yourself, since the server never deletes an export. In the container the root file system is read-only, so mount a volume and point this at it. A path that is relative, missing or not writable fails startup |
| `WAZUH_STIX_IDENTITY_NAME` | *(none)* | The name of your organisation or team, written into every STIX bundle as its producer. Set together with `WAZUH_EXPORT_DIR`, it lists [`export_stix_indicators`](api/security-analysis.md#export_stix_indicators). Up to 200 characters. Set without `WAZUH_EXPORT_DIR`, startup fails. The id of the producer identity is derived from this name and the class, so changing either makes you a new producer to whoever imports your bundles |
| `WAZUH_STIX_IDENTITY_CLASS` | `organization` | The STIX identity class of the producer: `organization`, `group`, `individual`, `system`, `class` or `unknown` |
| `WAZUH_ATTACK_TACTIC_WEIGHTS` | *(defaults)* | *Strict.* Weights `get_attack_chains` gives ATT&CK tactics, as comma-separated `tactic=weight` with a tactic name or ID, e.g. `Lateral Movement=8,TA0040=10`. Unlisted tactics keep their [default](api/security-analysis.md#score). Weights are numbers from 0 to 100; an unknown tactic or a bad weight fails startup |
| `WAZUH_ATTACK_PROGRESSION_WEIGHT` | `2` | *Strict.* Points `get_attack_chains` adds for each step further along the ATT&CK matrix, 0 to 100 |
| `RESPONSE_FORMAT` | `json` | `gcf` encodes the record results of `get_wazuh_alerts`, `search_security_events`, `get_wazuh_vulnerabilities` and `get_wazuh_critical_vulnerabilities` in Graph Compact Format, which uses fewer tokens and loses no data. It needs the `gcf-python` package, which `requirements.txt` and the Docker image include. Without it, and on any encoding error, results fall back to JSON. Any other value means JSON |

How tool exposure works:

- **Hidden tools** are removed from `tools/list`. A `tools/call` for one returns an `isError` result: `Tool '<name>' is disabled on this server`. Scope filtering still applies to the tools that remain.
- **Catalogue size:** the full catalogue of 77 tools is about 64 KB of JSON (about 1 KB more each with `lookup_threat_intel` and `lookup_credential_exposure`) and is sent to the model with every request. Trimming it helps small local models most; see [Local LLMs](LOCAL_LLM.md).
- **External traffic:** `web_search` (`search_external_context`) and `threat_intel` (`lookup_threat_intel`, listed only when `WAZUH_THREAT_INTEL=true`, and `lookup_credential_exposure`, listed only when `WAZUH_EXPOSURE_LOOKUP=true`) are the toolsets that send data outside your network. Vulnerability intelligence downloads two public feeds but sends nothing. Drop them for air-gapped deployments.
- **Annotations and schemas:** every tool carries MCP tool annotations (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`) and a closed input schema (`additionalProperties: false`). Annotations are hints for clients; the server still enforces authorization by scope.

## Triage verdicts

Off by default. With a store configured, [`record_triage_verdict` and `get_triage_history`](api/triage.md) are listed, and the server keeps records of its own for the first time: what an earlier triage concluded about a rule on an agent, source IP or user, optionally narrowed by conditions on decoded fields.

| Variable | Default | Description |
|----------|---------|-------------|
| `WAZUH_TRIAGE_STORE` | *(none)* | *Strict.* `indexer` keeps verdicts in an index on the Wazuh Indexer and lists the two tools. It is the only store so far; any other value fails startup, and so does a server with no Indexer configured (`WAZUH_INDEXER_HOST`, or `indexer_host` of a cluster) |
| `WAZUH_TRIAGE_INDEX` | `wazuh-mcp-triage` | *Strict.* The index. One name of lower-case letters, digits, `-` and `_`, not in a name space Wazuh uses for its own data (`wazuh-alerts`, `wazuh-states`, `wazuh-findings` and so on) |
| `WAZUH_TRIAGE_MAX_RECORDS` | `100000` | *Strict.* 1 to 10,000,000. `record_triage_verdict` is refused while the index holds this many records |
| `WAZUH_TRIAGE_RETENTION_DAYS` | `365` | *Strict.* 1 to 3650. `get_triage_history` does not return older records. They stay in the index until you purge them |

**Indexer permissions.** The server's Indexer account needs the `read`, `index` and `create_index` action groups on the index, and the cluster permission `indices:data/write/bulk`: the Indexer handles the writing of one document as a bulk request, which its security plugin authorises at cluster level first and then per index. That permission by itself allows no write to any index. As a role in the Indexer's security plugin:

```json
PUT _plugins/_security/api/roles/wazuh_mcp_triage
{
  "cluster_permissions": ["indices:data/write/bulk"],
  "index_permissions": [
    { "index_patterns": ["wazuh-mcp-triage"], "allowed_actions": ["read", "index", "create_index"] }
  ]
}
```

The role has no `delete`: a caller of this server cannot remove or rewrite a record, and neither can the server. `index` does allow overwriting a document by ID at the Indexer's API; the server only ever uses `_create`, which cannot.

**Creating the index yourself.** The server creates it on the first write, with one shard and this mapping. If you would rather not grant `create_index`, create it first and leave that action group out of the role. Use this mapping: on an index created without it the history queries do not work.

```json
PUT wazuh-mcp-triage
{
  "mappings": {
    "dynamic": "strict",
    "properties": {
      "schema": { "type": "integer" },
      "record_id": { "type": "keyword" },
      "recorded_at": { "type": "date" },
      "recorded_by": { "type": "keyword" },
      "cluster": { "type": "keyword" },
      "verdict": { "type": "keyword" },
      "rule_id": { "type": "keyword" },
      "agent_id": { "type": "keyword" },
      "srcip": { "type": "keyword" },
      "user": { "type": "keyword" },
      "reason": { "type": "keyword", "index": false, "doc_values": false },
      "conditions": { "type": "object", "enabled": false },
      "expires_at": { "type": "date" }
    }
  }
}
```

**An index from before conditions.** If the index was created before verdicts could carry conditions, it has no `conditions` field. The server adds it the first time a verdict with conditions is recorded, which `create_index` allows. If you created the index yourself and left that action group out, add the field as an Indexer administrator:

```json
PUT wazuh-mcp-triage/_mapping
{ "properties": { "conditions": { "type": "object", "enabled": false } } }
```

**Purging.** The server never deletes a record. To remove those older than a year, as an Indexer administrator:

```json
POST wazuh-mcp-triage/_delete_by_query
{ "query": { "range": { "recorded_at": { "lt": "now-365d" } } } }
```

An ISM policy cannot do this for a single index, since it deletes whole indices; schedule the query if you want it to run by itself.

**What is in a record.** The rule ID, agent ID, source IP and user name as given (real values, also with `WAZUH_MASK_OUTPUT` on), the verdict, up to 500 characters of reason, the time, the cluster ID and the principal of the token that recorded it. Back the index up with the rest of the Indexer. In multi-cluster mode each cluster's Indexer holds its own index, and every cluster's account needs the permissions above.

## Masking internal identifiers

Off by default. With `WAZUH_MASK_OUTPUT=internal` the server replaces values that identify your own environment with stable tokens before a result leaves it. The model, the client's transcript and anything the output is pasted into then hold `masked-host-5505d77326` instead of the real name. Attacker-side values stay readable.

| Variable | Default | Description |
|----------|---------|-------------|
| `WAZUH_MASK_OUTPUT` | `off` | `internal` turns masking on |
| `WAZUH_MASK_DOMAINS` | *(none)* | Comma-separated domains you own, e.g. `corp.example,corp.internal`. Host names and e-mail addresses under them, and the domains themselves, are masked |
| `WAZUH_MASK_NETWORKS` | *(none)* | Comma-separated networks to treat as internal in addition to the built-in ones, for your public address space, e.g. `198.51.100.0/24` |
| `WAZUH_MASK_KEY` | *(random at start)* | At least 16 characters. Set it to get the same token for the same value across restarts and instances |

A value that cannot be read (an unknown mode, a malformed network or domain, a key under 16 characters) fails startup.

What is masked:

| Value | Recognised by | Token |
|-------|---------------|-------|
| Internal IP addresses | `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`, `169.254.0.0/16`, `fc00::/7`, `fe80::/10` and `WAZUH_MASK_NETWORKS`, anywhere in a result | `masked-ip-…` |
| Hosts, e-mail addresses and domains | `WAZUH_MASK_DOMAINS`, anywhere in a result | `masked-host-…`, `masked-email-…`, `masked-domain-…` |
| Agent, manager and host names | The keys Wazuh uses for them (`agent.name`, `manager.name`, `host.name`, `agent_name`, `hostname`, `node_name`, …) and agent records | `masked-host-…` |
| User names | `srcuser`, `dstuser`, `user`, `user.name`, `targetUserName`, `subjectUserName` and similar keys | `masked-user-…` |

Once a host or user name has been seen under one of those keys, it is masked wherever else it appears in later results: in raw log lines, in summaries keyed by name, in error messages.

Not masked: public addresses outside `WAZUH_MASK_NETWORKS`, domains you did not list, loopback addresses, agent IDs, rule text, file paths, process and package names, and built-in accounts such as `root`, `SYSTEM` and `Administrator`. Names shorter than three characters, numeric IDs and Windows SIDs are left alone.

User names come from fields such as `srcuser`, which on a failed login hold whatever the remote party typed. So that a guessed name cannot rewrite results, a user name is left as it is when it is also a field name of a result or a common word (`test`, `data`, `server`, `mail` and about 150 like them), and user names are never replaced in the field names of a result. A known host name directly followed by a domain you did not list (`web01.lan`) is not masked: list the domain in `WAZUH_MASK_DOMAINS`. Masking also applies with `RESPONSE_FORMAT=gcf`.

How it behaves:

- **Tokens are stable.** A token is an HMAC of the value, so one host keeps one token through an investigation and results can still be correlated.
- **Tokens work as arguments.** The server keeps, in memory, the value behind each token it has issued and translates tokens in tool arguments back. `get_wazuh_agents` with `name: "masked-host-5505d77326"` queries the real name. A token the instance has not issued since it started is refused with an explanation; repeat the query that produced it.
- **Several instances.** The token-to-value table is per process. With more than one instance, set `WAZUH_MASK_KEY` on all of them so they issue the same tokens, and expect a token first seen on one instance to be unknown to another until that instance has returned the value too.
- **Audit logs are not masked.** They stay on your side and record real values.

This reduces what is exposed; it is not a guarantee. A name is recognised only after the server has seen it under a known key, so a user who appears solely inside free text is not masked, and a path such as `/home/jsmith` is masked only once `jsmith` is known. Review a sample of real output against your own requirements before relying on it.

## Active-response safety

| Variable | Default | Description |
|----------|---------|-------------|
| `WAZUH_PROTECTED_IPS` | *(none)* | Comma-separated IPs or CIDRs that `wazuh_block_ip`, `wazuh_firewall_drop` and `wazuh_host_deny` refuse to block. Loopback is always protected, and so is `WAZUH_HOST` when it is an IP address. Invalid entries are skipped, with a warning |
| `WAZUH_REQUIRE_ACTION_CONFIRMATION` | `true` when `ENVIRONMENT=production`, otherwise `false` | *Strict.* Every `wazuh:write` tool must be called with `confirm=true`. Write tools always advertise the optional `confirm` flag. An explicit value wins over the environment default; an empty value counts as unset |
| `WAZUH_ALLOW_MANAGER_AR` | `false` | *Strict.* Allows host-level actions against agent `000` (the Manager itself): isolate, kill, disable user, quarantine, generic active response, the IP-block tools with that agent, and `wazuh_restart` with `target=manager` |
| `WAZUH_ALLOW_FLEET_AR` | `false` | *Strict.* Allows `wazuh_block_ip` with `all_agents=true` (a block on every agent at once) |
| `WAZUH_QUARANTINE_DENY_PREFIXES` | *(none)* | Comma-separated directories `wazuh_quarantine_file` refuses, in addition to the built-in list, which cannot be removed: `/etc`, `/boot`, `/bin`, `/sbin`, `/lib`, `/lib32`, `/lib64`, `/usr`, `/proc`, `/sys`, `/dev`, `/var/ossec`, `/var/lib`, `/private/etc` and `/private/var/ossec` (macOS), `/Library`, `/System`, `/Applications`, `C:\Windows`, `C:\Program Files` and `C:\Program Files (x86)`. Matching is case-insensitive and treats `/` and `\` alike |
| `WAZUH_QUARANTINE_ALLOW_PREFIXES` | *(none)* | When set, `wazuh_quarantine_file` only accepts paths under these directories (the deny list still applies). Paths must always be absolute |
| `WAZUH_AR_FIREWALL_UNDO_COMMAND` | *(none)* | Name of an active-response command you have deployed that removes a `firewall-drop` block. `wazuh_firewall_allow` refuses to run without it, because stock Wazuh cannot remove a block through the API. The name must match `[A-Za-z0-9_-]{1,64}`; a leading `!` is added if missing. An invalid name fails startup |
| `WAZUH_AR_HOSTDENY_UNDO_COMMAND` | *(none)* | Same, for removing a `host-deny` block with `wazuh_host_allow` |

The block tools also refuse `127.0.0.0/8`, `::1` and an IP-address `WAZUH_HOST` without any setting. `wazuh_active_response` refuses the `firewall-drop` and `host-deny` commands and points to `wazuh_firewall_drop` / `wazuh_host_deny`, so every IP block goes through the protected-target check. The active-response switches are read on each call, but an invalid spelling fails startup.

Active-response results report `execution_status: "dispatched"`: Wazuh confirms the command was delivered to the agent, not that the script ran. Check the effect with the matching `wazuh_check_*` tool. Blocks stay in place until removed. A positive `duration` is refused, because Wazuh ignores the timeout for API-triggered active response.

### Active response on Wazuh 5.x

Wazuh 5.0 removed `PUT /active-response` and has no replacement endpoint. A response runs when an Alerting monitor of the **Active Response** type matches a finding; the monitor writes to the `wazuh-active-responses` data stream, and the Manager delivers the response to the agent on its next check-in. Wazuh's migration guide tells integrations to do exactly that: write a document and let a monitor pick it up.

This server does the same when you set it up. It is off by default: without `WAZUH_AR_REQUEST_STREAM`, the action tools return an error on 5.x and write nothing.

| Variable | Default | Description |
|----------|---------|-------------|
| `WAZUH_AR_REQUEST_STREAM` | *(none)* | Findings data stream the action tools write requests to on 5.x, such as `wazuh-findings-v5-mcp-requests`. It must start with `wazuh-findings-v5-`, because Active Response monitors may only watch findings indices. Any other value stops the server at startup. `ar_request_stream` in `clusters.json` sets it per cluster; it is not inherited |

**Setup (once per Indexer):**

1. Create an index template for the stream, then the stream. No Wazuh template matches a new findings stream: the Indexer's setup narrows each findings template to its own stream (`wazuh-findings-v5-security*` and so on), so `PUT _data_stream` on a new name fails with `no matching index template found`. Clone one of those templates rather than writing your own. The dashboard's findings views query `wazuh-findings-v5-*` with more than 100 docvalue fields, and without the template's mappings and `index.max_docvalue_fields_search: 200` each search reports a shard failure on the request stream.
   ```
   INDEXER=https://<indexer>:9200
   curl -su admin "$INDEXER/_index_template/wazuh-findings-v5-security-template" \
     | jq '.index_templates[0].index_template | .index_patterns = ["wazuh-findings-v5-mcp-requests*"]' \
     | curl -su admin -X PUT "$INDEXER/_index_template/wazuh-findings-v5-mcp-requests-template" \
         -H 'Content-Type: application/json' --data-binary @-
   curl -su admin -X PUT "$INDEXER/_data_stream/wazuh-findings-v5-mcp-requests"
   ```
   Add your usual TLS options (`--cacert`). Repeat the clone after a Wazuh upgrade, then `POST wazuh-findings-v5-mcp-requests/_rollover`, so the stream gets the new findings mappings. If you created the stream from a template of your own, put this one in place, roll the stream over the same way, and raise the limit on the backing indices it already has, which a rollover leaves as they are:
   ```
   PUT wazuh-findings-v5-mcp-requests/_settings
   {"index.max_docvalue_fields_search": 200}
   ```
2. Give the server's Indexer role the `index` action group on that stream. For the `wazuh_check_*` tools it also needs `read` on `wazuh-active-responses*`.
3. For each action you want to allow, create an active response in **Explore → Active Responses**, then an **Active Response** monitor in **Explore → Alerting**. The monitor watches the request stream, runs every minute, matches `event.action is <action>`, and its trigger runs that active response:

   | `event.action` | Tools | Active response | The script reads |
   |---|---|---|---|
   | `block-ip` | `wazuh_block_ip` with an agent, `wazuh_firewall_drop`, `wazuh_host_deny` | executable `block-ip` (`block-ip.exe` on Windows), Location **Local** | `source.ip` |
   | `block-ip-all` | `wazuh_block_ip` with `all_agents=true` (still needs `WAZUH_ALLOW_FLEET_AR`) | executable `block-ip`, Location **All agents** | `source.ip` |
   | `disable-account` | `wazuh_disable_user` | executable `disable-account`, Location **Local** | `user.name` |
   | `isolate-host` | `wazuh_isolate_host` | your own script, Location **Local** | the agent |
   | `kill-process` | `wazuh_kill_process` | your own script, Location **Local** | `process.pid` |
   | `quarantine-file` | `wazuh_quarantine_file` | your own script, Location **Local** | `file.path` |

   `block-ip` and `disable-account` are the stock 5.x scripts. Isolation, kill and quarantine have no stock script in 5.x; see Wazuh's guide to custom scripts for the JSON they receive. Use **Stateful** with a timeout if the action should be reverted automatically.
4. Set `WAZUH_AR_REQUEST_STREAM` and restart the server.

**What a request does.** The tool runs the same checks as on 4.x (confirmation, protected IPs, agent `000`, fleet-wide blocks, quarantine paths, usernames), checks that the agent exists, and writes one finding to the stream. It carries `event.action`, the target fields, `wazuh.agent.id` and the tag `wazuh-mcp-ar-request`, and returns `execution_status: "requested"` with the request id. The response runs only if a monitor matches `event.action`, within the monitor's interval; the agent runs it on its next check-in. Muting or disabling the active response in the dashboard stops it. A monitor only sees documents written after its first run. Agents older than 5.0 receive no responses from a 5.x Manager.

**Checking the effect.** `wazuh_check_blocked_ip`, `wazuh_check_agent_isolation` and `wazuh_check_user_status` read `wazuh-active-responses` on 5.x, whatever triggered the response, and report the matching responses. A stateful response counts as active until its timeout has passed. `pending_requests` counts this server's requests that no response refers to yet: the monitor has not run, or no monitor matches. Wazuh records no result for a response, so the agent's `active-responses.log` remains the only proof the script ran.

**Not available on 5.x.** The rollback tools (`wazuh_firewall_allow`, `wazuh_host_allow`, `wazuh_enable_user`, `wazuh_restore_file` and the others) and the generic `wazuh_active_response` tool return an error: 5.x reverts a response only when a stateful timeout expires. The alert tools leave the request findings out; the Wazuh dashboard's findings views include them.

## Optional integrations

| Variable | Default | Description |
|----------|---------|-------------|
| `WAZUH_CLUSTERS_FILE` | `./config/clusters.json` | Multi-cluster file, relative to the working directory (`/app` in the container). If the file does not exist, the server runs single-cluster from the variables above. If it exists but is invalid, startup fails. See the [Multi-Cluster Guide](MULTI_CLUSTER.md). `compose.yml` mounts `./config` read-only at `/app/config` |
| `YDC_API_KEY` | *(none)* | You.com API key for `search_external_context`. Without it, the tool stays listed and returns `enabled: false` and a message |
| `YDC_BASE_URL` | `https://ydc-index.io` | You.com Search API base URL |
| `YDC_VERIFY_SSL` | `true` | *Strict.* Verify the You.com TLS certificate |
| `WAZUH_VULN_INTEL` | `false` | *Strict.* Enable [vulnerability intelligence](api/vulnerabilities.md#vulnerability-intelligence): download the CISA KEV catalog and FIRST EPSS scores and add them to the vulnerability tools. Off: the tools are unchanged and `get_vulnerability_priorities` returns an error explaining how to enable it |
| `WAZUH_VULN_KEV_URL` | CISA feed | Where to get the KEV catalog JSON: `https://`, `http://`, `file://` or an absolute path. Default `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` |
| `WAZUH_VULN_EPSS_URL` | FIRST daily file | Where to get the EPSS daily CSV, gzip or plain; same forms as above. Default `https://epss.empiricalsecurity.com/epss_scores-current.csv.gz` |
| `WAZUH_VULN_INTEL_REFRESH_HOURS` | `24` | 1 to 720. How old the downloaded feeds may get before the next tool call refreshes them |
| `WAZUH_VULN_EPSS_THRESHOLD` | `0.1` | Above 0, at most 1. EPSS score at which a CVE not in KEV is ranked `attend` |
| `WAZUH_VULN_INTEL_VERIFY_SSL` | `true` | *Strict.* Verify the TLS certificate of the feed URLs |

With `WAZUH_VULN_INTEL=true` the server downloads both feeds whole and looks CVEs up locally: no CVE id, host name or other data from your Wazuh is sent. The container needs outbound HTTPS to `www.cisa.gov` and `epss.empiricalsecurity.com` (it redirects to the dated file on the same host), or the two URLs pointed at an internal mirror or a mounted file. The feeds take about 2 MB and 3 MB to download and about 10 MB of memory once loaded.

### Credential exposure lookups

`lookup_credential_exposure` asks Have I Been Pwned (HIBP) whether an e-mail address or a domain is in a known breach or in stealer logs. It sends the identifiers of **your own users** to a third party, so it is off and unlisted until an operator turns it on, and `WAZUH_THREAT_INTEL=true` does not turn it on. Settings are checked at startup: a missing domain list, a missing key, or a bad value stops the server. A key that does not look like a HIBP key only logs a warning.

| Variable | Default | Description |
|----------|---------|-------------|
| `WAZUH_EXPOSURE_LOOKUP` | `false` | Lists `lookup_credential_exposure` and allows lookups |
| `WAZUH_EXPOSURE_DOMAINS` | *(none)* | Required: comma-separated domains that are yours, e.g. `corp.example`. Their subdomains are included. Anything else is refused before a request is made. List only domains that are entirely yours: a shared suffix such as `co.uk` would open the lookup to everyone under it. `export_stix_indicators` also leaves names under these domains out of a bundle, whether or not lookups are on |
| `HIBP_API_KEY` | *(none)* | Required: a HIBP API key. HIBP's keys are 32 hexadecimal characters; another format logs a warning and is used as it is. Needs a paid HIBP subscription |
| `HIBP_STEALER_LOGS` | `false` | Also search stealer logs. Needs a HIBP plan that includes them (Pro) and a verified domain. While `false`, results say the stealer logs were not checked |
| `WAZUH_EXPOSURE_CACHE_HOURS` | `24` | How long answers are kept in memory, 0 to 720. A result with a failed check is not cached, nor is a domain result without breach dates |

Before you turn it on:

- **Verify your domains with HIBP.** A domain search, and any stealer-log search, works only for a domain verified on the HIBP dashboard of the key's account. Otherwise HIBP refuses and the tool reports an error. A breach search by address needs no verification.
- **What is sent.** The address or domain that was asked for, to `haveibeenpwned.com`, with the key in a request header. A domain search also downloads HIBP's public list of breaches for the dates; that request says nothing about you.
- **What is never returned.** Passwords, hashes and session tokens. HIBP does not send any, and a result is built only from breach names, dates, data classes, counts, addresses under your domains and site names.
- **Privacy.** Results say which of your users were in which breach. Decide who may see that: every token with `wazuh:read` can call the tool while it is on. Hide it with `WAZUH_DISABLED_TOOLS`, or leave `threat_intel` out of `WAZUH_TOOLSETS`.
- **Masking.** With `WAZUH_MASK_OUTPUT=internal`, the domains in `WAZUH_EXPOSURE_DOMAINS` are masked like those in `WAZUH_MASK_DOMAINS`. A masked address from an earlier result can be passed as the argument.
- **Audit.** Every lookup, answered from the cache or not, is written to the audit log with the provider, type and address or domain. The key is never logged.

### External threat intelligence

`lookup_threat_intel` sends an indicator from your Wazuh data to third-party services, so it is off and unlisted until an operator turns it on. Settings are checked at startup: an unknown provider, a listed provider without its key, or a bad value stops the server.

| Variable | Default | Description |
|----------|---------|-------------|
| `WAZUH_THREAT_INTEL` | `false` | Lists `lookup_threat_intel` and allows lookups |
| `WAZUH_THREAT_INTEL_PROVIDERS` | `virustotal` | Comma-separated: `virustotal`, `abuseipdb`, `greynoise`, `otx`, `netapi`, `threatfox`, `urlhaus`, `crowdsec`, `internetdata`, `ip2locationio`, `misp`. The tool asks all of them unless the caller names a subset |
| `VIRUSTOTAL_API_KEY` | *(none)* | Required when `virustotal` is listed |
| `ABUSEIPDB_API_KEY` | *(none)* | Required when `abuseipdb` is listed |
| `GREYNOISE_API_KEY` | *(none)* | Optional; without it the Community API allows only a few lookups a day |
| `OTX_API_KEY` | *(none)* | Optional; sent when set |
| `ABUSECH_AUTH_KEY` | *(none)* | Required when `threatfox` or `urlhaus` is listed. abuse.ch issues one Auth-Key for all its platforms |
| `CROWDSEC_CTI_API_KEY` | *(none)* | Required when `crowdsec` is listed |
| `INTERNETDATA_API_KEY` | *(none)* | Optional; a key gives the lookups a monthly quota of their own, and a paid plan's adds the city, company, abuse contact, and VPN, proxy and hosting flags |
| `IP2LOCATION_IO_API_KEY` | *(none)* | Optional when `ip2locationio` is listed; without a key, keyless lookups are limited to 1,000 a day, and a free key allows 50,000 a month. Sent as a Bearer token, never in the URL. The free plan returns `is_proxy`; the detailed proxy fields come on the Security plan |
| `MISP_URL` | *(none)* | Required when `misp` is listed: the base URL of your MISP, `https://` only, e.g. `https://misp.example.org` |
| `MISP_API_KEY` | *(none)* | Required when `misp` is listed: an auth key of a MISP user. A read-only role is enough |
| `MISP_VERIFY_SSL` | `true` | *Strict.* `false` skips certificate verification for MISP only, for an instance with a self-signed certificate |
| `WAZUH_THREAT_INTEL_CACHE_HOURS` | `24` | How long answers (found and not found) are kept in memory, 0 to 720. Errors and rate limits are not cached |
| `WAZUH_THREAT_INTEL_INTERNAL_DOMAINS` | *(none)* | Extra comma-separated domain suffixes that are never sent, added to the built-in `local`, `localhost`, `localdomain`, `lan`, `home`, `home.arpa`, `internal`, `intranet`, `corp`, `private`, `arpa` |

Before you turn it on:

- **VirusTotal's terms.** The free public API may not be used in commercial products or business workflows; use a premium key for that. VirusTotal shares what is looked up with its community, so do not look up indicators that identify you, your customers or a live investigation you need to keep quiet.
- **Free-tier limits.** VirusTotal public: 4 lookups a minute, 500 a day. AbuseIPDB free: 1,000 checks a day. GreyNoise Community: 50 a week with a key (business e-mail accounts only). NetAPI: 30 checks a minute and 1,000 a day per IP address, no key. abuse.ch (ThreatFox, URLhaus): free with an account, under its fair-use terms; commercial use needs its paid plan. CrowdSec CTI: the free community key allows a small number of lookups a month. IP2Location.io: 1,000 lookups a day without a key, 50,000 a month with a free key. The cache spares these.
- **What is never sent.** Non-global IP addresses (private, loopback, link-local, carrier-grade NAT, documentation and other reserved ranges), single-label names and names under the internal suffixes above, and URLs whose host is one of those or that carry a user name or password. The fragment of a URL is dropped. The tool says why it sent nothing. The same rules apply to `misp`, although the instance is yours.
- **Audit.** Every outbound lookup is written to the audit log with the provider, type and indicator. API keys are sent only in request headers and are never logged.

## Docker Compose variables

These are read by Docker Compose when it expands `compose.yml`, from the shell or from `.env`, not by the server.

| Variable | Default | Description |
|----------|---------|-------------|
| `MCP_BIND` | `127.0.0.1` | Host interface the port is published on. The loopback default assumes a reverse proxy on the same host. Set `0.0.0.0` only on a trusted network |
| `MCP_PORT` | `3000` | Host port. The container always listens on 3000 |
| `AUTH_MODE` | `bearer` | Passed through to the container |
| `VERSION` | `5.4.0` | Image tag (`wazuh-main-server:<VERSION>`) and build argument |
| `PYTHON_VERSION` | `3.13` | Base image Python version |

The local LLM stack (`compose.local-llm.yml`) has its own variables (`VLLM_*`, `WEBUI_SECRET_KEY`, `HF_TOKEN`, and others); see [Local LLMs](LOCAL_LLM.md).

Variables not listed on this page are not read by the server. In particular, `VERIFY_SSL` from older releases has no effect; use `WAZUH_VERIFY_SSL`. `MCP_TRANSPORT` is read only for the value `stdio` ([stdio transport](#stdio-transport)).

## RBAC

| Scope | Tools | Covers |
|-------|-------|--------|
| `wazuh:read` | 63 (up to 67: threat intel, exposure lookup, triage history, and `list_wazuh_clusters` in multi-cluster mode) | Alerts, agents, vulnerabilities, analysis, compliance, system monitoring, and the `wazuh_check_*` verification tools |
| `wazuh:write` | 14 (up to 18) | Active response (block, isolate, kill, disable user, quarantine, restart, generic command) and the matching rollback tools. Also `save_sigma_rule`, `export_wazuh_alerts` and `export_stix_indicators`, each listed only when configured, and `record_triage_verdict` with `WAZUH_TRIAGE_STORE` |

- **Fail-closed:** a token without a scope claim is read-only.
- **Enforcement:** `tools/list` returns only the tools the token may call, and `tools/call` checks the scope before running anything. A refusal comes back as an `isError` tool result.
- **Audit:** every `wazuh:write` call is logged twice on the `wazuh_mcp_server.audit` logger, as `AUDIT:` before execution and `AUDIT_OUTCOME:` after, with the principal, session and arguments.

## Authentication modes

| Mode | `AUTH_MODE` | How clients authenticate |
|------|-------------|--------------------------|
| Bearer | `bearer` | Exchange an API key for a JWT at `POST /auth/token`, then send `Authorization: Bearer <jwt>` |
| OAuth 2.0 | `oauth` | Authorization code with PKCE. Users sign in on `/oauth/authorize` with an API key, or at an OpenID Connect provider when `OAUTH_IDP_ISSUER` is set |
| Authless | `none` | No authentication. Read-only unless `AUTHLESS_ALLOW_WRITE=true`. Use only on a trusted network |

```bash
curl -s -X POST http://localhost:3000/auth/token \
  -H "Content-Type: application/json" \
  -d '{"api_key": "wazuh_..."}'
# {"access_token":"eyJ...","token_type":"bearer","expires_in":86400}
```

The JWT carries the API key's own scopes.

OAuth endpoints: `/.well-known/oauth-authorization-server` (RFC 8414), `/.well-known/oauth-protected-resource` (RFC 9728), `GET`/`POST /oauth/authorize`, `GET /oauth/callback` (identity-provider return; `404` without `OAUTH_IDP_ISSUER`), `POST /oauth/token`, `POST /oauth/revoke` and `POST /oauth/register`. The register endpoint returns `400` unless `OAUTH_ENABLE_DCR=true`. The two `/.well-known` endpoints return `404` when OAuth is not enabled.

## Production requirements

With `ENVIRONMENT=production`, which is the Docker image and `compose.yml` default:

- `AUTH_SECRET_KEY` is mandatory unless `AUTH_MODE=none`, must be at least 32 characters, and must not be a placeholder.
- A generated API key is read-only and never shown, so set `MCP_API_KEY` or `API_KEYS`.
- `ALLOWED_ORIGINS=*` is not honoured.
- A warning is logged if `AUTH_MODE=oauth` and `OAUTH_ISSUER_URL` is unset.
- `WAZUH_REQUIRE_ACTION_CONFIRMATION` defaults to `true`, so write tools need `confirm=true`.
- Disabled Manager certificate verification is logged as an error rather than a warning.

Example:

```env
ENVIRONMENT=production
WAZUH_HOST=wazuh.example.com
WAZUH_USER=mcp-service-account
WAZUH_PASS=<secret>
WAZUH_CA_BUNDLE=/app/certs/ca.pem    # CA that signed the Manager (and Indexer) certificates

WAZUH_INDEXER_HOST=wazuh-indexer.example.com
WAZUH_INDEXER_USER=<user>
WAZUH_INDEXER_PASS=<secret>
WAZUH_INDEXER_VERIFY_SSL=true

AUTH_MODE=bearer
AUTH_SECRET_KEY=<openssl rand -hex 32, identical on every instance>
MCP_API_KEY=wazuh_<43 characters>
MCP_API_KEY_SCOPES=wazuh:read        # add wazuh:write only for keys that may run active response
TRUSTED_PROXIES=10.0.0.1             # your reverse proxy
ALLOWED_ORIGINS=https://claude.ai

REDIS_URL=redis://redis:6379/0       # only needed for more than one instance
LOG_FORMAT=json
```

The server serves plain HTTP only. Terminate TLS at a reverse proxy or load balancer in front of it.

## Checking a configuration

```bash
# Liveness: 200 while the process is up
curl -s http://localhost:3000/health

# Readiness: Manager, Indexer, and memory; 200 when healthy, 503 otherwise (cached 5 s)
curl -s http://localhost:3000/ready | jq '.status, .services'

# Manager credentials (the same call the server makes)
curl -k -u "$WAZUH_USER:$WAZUH_PASS" -X POST "https://$WAZUH_HOST:${WAZUH_PORT:-55000}/security/user/authenticate"

# Indexer credentials
curl -k -u "$WAZUH_INDEXER_USER:$WAZUH_INDEXER_PASS" "https://$WAZUH_INDEXER_HOST:${WAZUH_INDEXER_PORT:-9200}/_cluster/health"
```

Apply `.env` changes by recreating the container:

```bash
docker compose up -d
```

For client setup (Claude, Open WebUI and others) see [Claude Integration](CLAUDE_INTEGRATION.md) and [Local LLMs](LOCAL_LLM.md).

---

**See also:** [Operations](OPERATIONS.md) · [Troubleshooting](TROUBLESHOOTING.md) · [Security](security/README.md) · [API Reference](api/README.md)
