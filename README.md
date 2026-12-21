# Traefik Oubliette Edge Shunt Plugin (`v1.7.0`)

A Yaegi-compatible Traefik v3 HTTP middleware plugin implementing **Oubliette** Layer-0 / Layer-1 edge authentication and silent tar-pit shunting (stdlib-only, zero `unsafe` or `syscall`). Approved agents pass through to your upstream origin with `X-Oubliette-Layer: Layer-0-Production` (stripped on egress), while unauthenticated or rogue agents receive an ordinary `200 OK` and are diverted to a tar pit they cannot escape.

## What's New in v1.7.0

- **Realism & Neutral Branding (`BrandName`, `DECOY_BRAND_NAME`)**: Removed all hardcoded brand names from `/dashboard`, `/telemetry`, `/lure`, HTML titles, and JSON metadata. When `brandName` is unset, Oubliette derives a neutral brand from the `Host` header (fallback `"API Workspace"`).
- **Route-Differentiated Decoys**:
  - `/api/v1/records`: Paginated list envelope (`object: "list"`, `data[]`, `has_more`, `next_cursor`, `limit`, `request_timestamp`), realistic base62 IDs (`rec_...`), non-round amounts, and monotonically descending ISO-8601 UTC timestamps across pages.
  - `/api/v1/export/records`: Distinct async export job manifest (`id: "exp_..."`, `object: "export_job"`, `format: "jsonl"`, `status: "completed"`, `row_count`, `byte_size`, `checksum_sha256`, `download_url`), plus batch-chunk records on `?part=` / `?cursor=`.
  - `/dashboard`: Minimal SSO sign-in HTML with deterministic `csrf_token`, `"Continue with SSO"`, `X-Frame-Options: DENY`, `Content-Security-Policy`, and `Referrer-Policy`.
  - `/telemetry`: Configurable via `telemetryDecoyStyle` (`TELEMETRY_DECOY_STYLE`, default `"status-summary"`, plus `"auth-shell"` and `"metrics-stub"`).
- **Production-Grade Headers & Compact Cursors**: Emits `X-Request-Id`, repeat-stable `ETag`, `Last-Modified`, `Vary: Accept-Encoding, Authorization`, `RateLimit-Limit`, `RateLimit-Remaining`, `RateLimit-Reset`, `X-Content-Type-Options: nosniff`, `Cache-Control: private, max-age=15` (`no-store` on `/dashboard`, `/auth*`, and export downloads), and `X-Api-Version` (`decoyAPIVersion` / `DECOY_API_VERSION`, default `"2026-04-01"`), with optional `latencyJitterMs` (`DECOY_LATENCY_JITTER_MS`, default `"0"`). Uses compact `base64url` `?cursor=` tokens (`{"p", "t", "s"}`) and deterministic `(tenant_id, route_key, cursor_page, daily_bucket)` seeding with non-repeating provenance canaries (`reference_id`, `external_ref`, `trace_code`).

## What's New in v1.6.0

- **Schema-Profiled Edge-Local Decoys (`SchemaProfile`)**: Added `schemaProfile` (`OUBLIETTE_SCHEMA_PROFILE`, default `"generic-api"`, plus `"catalog"`, `"ledger"`, and `"metrics-series"`) to generate fluent, schema-valid, low-perplexity JSON decoys tailored to your API domain with coherent `?cursor=<base64url-hmac>` pagination.
- **Synthetic Provenance IDs & `VerifyCanary`**: Edge-local decoys embed one format-valid, HMAC-SHA256-authenticated provenance ID (`acct_ref` / `trace_code`) bound to your tenant ID and secret (`canarySecret` or `OUBLIETTE_CURSOR_SECRET` with `"oubliette-canary-v1:"` domain separation). Controlled via `canaryEnabled` (`OUBLIETTE_CANARY_ENABLED`, default `true`).
- **Remote Schema Profile Forwarding**: When `decoyExecution` is `"remote"`, Oubliette forwards `X-SiSu-Schema-Profile: <profile>` on `SANDBOX_URL` subrequests.

## What's New in v1.5.0

- **Zero Predictable Auth Defaults & Fail-Safe Mode**: Removed `tok_auto_*` bootstrap token generation. `OublietteMode` (`OUBLIETTE_MODE`) now defaults to `"shadow-log-only"` (observe and emit telemetry without blocking). If `OUBLIETTE_MODE="api-closed"` is set while `AUTHORIZED_TOKENS` is empty, the plugin fails safe into `"shadow-log-only"` with a single deduplicated `oubliette_unconfigured_auth_tokens` warning.
- **`web-selective` Mode & `Cf-Access-Jwt-Assertion` Awareness**: Added `"web-selective"` mode with `ProtectedPathPrefixes` (default `"/api/"`), `ShuntHTMLNavigation: false`, `VerifiedCrawlerCIDRs`, and `Cf-Access-Jwt-Assertion` awareness for Zero Trust deployments.
- **Architecture 1 Zero Trust Origin Isolation**: Optional uppercase `CF_ACCESS_CLIENT_ID` & `CF_ACCESS_CLIENT_SECRET` are attached **only** on verified `ORIGIN_URL` host match when both are non-empty, stripped before `SANDBOX_URL` shunts, and emit deduplicated warnings on incomplete pairs or origin `302 -> *.cloudflareaccess.com` / `401` / `403` responses.
- **O(1) Edge-Local Polymorphic Decoys & Rate Limiter**: `DecoyExecution` defaults to `"edge-local"` (optional `"remote"` to `SANDBOX_URL`), serving domain-rotated polymorphic JSON + `crypto/hmac` SHA-256 `?cursor=<base64url-hmac>`, route-shaped `/dashboard` & `/telemetry`, neutral paginated fallback (`{"status":"ok","records":[],"pagination":{"next_page_token":"...","has_more":false}}`) on upstream timeout/error, and a bounded `EdgeMaxShuntRPS` token-bucket rate limiter.
- **PII Scrubber & Signed Async Telemetry**: Strips `Cookie`, `Set-Cookie`, `Authorization`, `Proxy-Authorization`, `CF-Access-Client-*`, request body, and raw query values (retaining sorted query keys only), hashes client IPs with a daily-rotated salt, and sends bounded async telemetry (`POST <SANDBOX_URL>/api/v1/ingest/events`) signed with `X-SiSu-Tenant-Id`, `X-SiSu-Timestamp`, `X-SiSu-Nonce`, and `X-SiSu-Signature` = HMAC-SHA256(`SISU_INGEST_SECRET`, `timestamp + "." + nonce + "." + bodySha256`).

## Generate Production Secrets (CSPRNG)

Generate cryptographically random secrets before enabling `api-closed` or `web-selective`:

```bash
export AUTHORIZED_TOKENS="$(openssl rand -hex 32)"
export OUBLIETTE_CURSOR_SECRET="$(openssl rand -hex 32)"
export SISU_INGEST_SECRET="$(openssl rand -hex 32)"
```

## Static Traefik Configuration

Register the plugin in your Traefik static configuration (`traefik.yml`):

```yaml
experimental:
  plugins:
    oubliette:
      moduleName: github.com/xanderthormiller-star/traefik-oubliette-plugin
      version: v1.7.0
```

## Docker Compose (Dynamic Config)

```yaml
# docker-compose.yml
services:
  traefik:
    image: traefik:v3.2
    command:
      - "--providers.file.filename=/etc/traefik/dynamic.yml"
      - "--entrypoints.web.address=:80"
      - "--experimental.plugins.oubliette.moduleName=github.com/xanderthormiller-star/traefik-oubliette-plugin"
      - "--experimental.plugins.oubliette.version=v1.7.0"
    ports:
      - "80:80"
    volumes:
      - ./dynamic.yml:/etc/traefik/dynamic.yml:ro
    environment:
      - OUBLIETTE_MODE=api-closed
      - AUTHORIZED_TOKENS=${AUTHORIZED_TOKENS}
      - SISU_TENANT_ID=${SISU_TENANT_ID}
      - SISU_INGEST_SECRET=${SISU_INGEST_SECRET}
```

```yaml
# dynamic.yml
http:
  routers:
    api-router:
      rule: "PathPrefix(`/`)"
      entryPoints:
        - web
      middlewares:
        - oubliette-shunt
      service: app-backend

  middlewares:
    oubliette-shunt:
      plugin:
        oubliette:
          oublietteMode: "api-closed"
          decoyExecution: "edge-local"
          schemaProfile: "generic-api"
          canaryEnabled: true
          edgeMaxShuntRPS: 100
          authorizedTokens:
            - "${AUTHORIZED_TOKENS}"
          passThroughPaths:
            - "/health"
            - "/ready"
            - "/.well-known"
            - "/auth/refresh"
            - "/login"
          protectedPathPrefixes:
            - "/api/"
          shuntHTMLNavigation: false
          lurePaths:
            - "/api/v1/export/records"
            - "/api/v1/internal/keys"
            - "/api/v1/admin/ledger"
          auth401OnExpired: true
          tenantID: "${SISU_TENANT_ID}"
          ingestSecret: "${SISU_INGEST_SECRET}"
          sandboxURL: "https://sandbox.getoubliette.com"
          sandboxTimeoutMs: 4500

  services:
    app-backend:
      loadBalancer:
        servers:
          - url: "http://app:8080"
```

## Zero Trust (Architecture 1)

Putting an inbound Cloudflare Access login policy in front of your public Traefik edge intercepts requests and returns `HTTP/2 302` (redirecting to your Access login domain) **before the Oubliette middleware runs**. That breaks `401` token refresh flows and prevents Oubliette from inspecting or shunting unauthenticated agent traffic.

**Architecture 1** keeps the public edge free of Access login gates and places Cloudflare Access on your Layer-0 origin, with Traefik authenticating to the origin via a Service Token:

1. **Protect the Layer-0 origin, not the public edge**: Place your Cloudflare Access application on `ORIGIN_URL` (`https://origin-internal.example.com` or a Cloudflare Tunnel) while leaving the public Traefik entrypoint open to Oubliette.
2. **Configure uppercase Service Token credentials**: Set `ORIGIN_URL`, `CF_ACCESS_CLIENT_ID`, and `CF_ACCESS_CLIENT_SECRET` (uppercase only). Oubliette attaches `CF-Access-Client-Id` and `CF-Access-Client-Secret` **only** when the request host matches `ORIGIN_URL`, and strips incoming `CF-Access-Client-*` and `Cf-Access-Jwt-Assertion` headers before any `SANDBOX_URL` shunt.

> **October 5, 2026 note:** Zero Trust organizations created on or after **October 5, 2026**—or existing organizations enabling **Strict service token authentication** under **Zero Trust → Access controls → Access settings → Manage service tokens**—return `401` or `403` rather than `302` for unauthorized origin requests, and only **Service Auth** policies can authorize those Service Token requests.

## How Oubliette Differs from Cloudflare AI Labyrinth

Cloudflare **AI Labyrinth** is an HTML link-graph honeypot designed to trap web scrapers that ignore `robots.txt` and follow hidden `<a href>` links on public websites. **Oubliette** solves a different problem: protecting **authenticated APIs and agent endpoints** at the edge using constant-time Bearer/JWT verification, `401` token-refresh preservation for legitimate clients, silent `200 OK` shunting into polymorphic JSON/cursor decoys, and signed PII-scrubbed telemetry. Both can coexist cleanly.

## Configuration Reference

| Field | Env Fallback | Default | Description |
| :--- | :--- | :--- | :--- |
| `oublietteMode` | `OUBLIETTE_MODE` | `"shadow-log-only"` | `"shadow-log-only"`, `"api-closed"`, or `"web-selective"` |
| `authorizedTokens` | `AUTHORIZED_TOKENS`, `AUTHORIZED_TOKEN` | `[]` | Active Layer-0 Bearer secrets (supports key rotation) |
| `expectedToken` | `OUBLIETTE_BEARER_TOKEN` | `""` | Single-token fallback merged into `authorizedTokens` |
| `passThroughPaths` | `PASS_THROUGH_PATHS` | `["/health", "/ready", "/.well-known", "/auth/refresh", "/login"]` | Segment-aware paths bypassing auth after header sanitisation |
| `protectedPathPrefixes` | `PROTECTED_PATH_PREFIXES` | `["/api/"]` | Path prefixes enforced in `web-selective` mode |
| `shuntHTMLNavigation` | `SHUNT_HTML_NAVIGATION` | `false` | Whether `web-selective` shunts unauthenticated HTML navigation |
| `verifiedCrawlerCIDRs` | `VERIFIED_CRAWLER_CIDRS` | `[]` | CIDR list of verified crawlers allowed through in `web-selective` |
| `lurePaths` | `LURE_PATHS` | `["/api/v1/export/records", "/api/v1/internal/keys", "/api/v1/admin/ledger"]` | Trap paths that always shunt with `200 OK` |
| `auth401Paths` | `AUTH_401_PATHS` | `[]` | Non-lure paths returning `401` when `Authorization` is missing |
| `auth401OnExpired` | — | `true` | Return `401 Unauthorized` on expired/malformed tokens on non-lure paths |
| `decoyExecution` | `DECOY_EXECUTION` | `"edge-local"` | `"edge-local"` (O(1) local decoys) or `"remote"` (`SANDBOX_URL` proxy) |
| `schemaProfile` | `OUBLIETTE_SCHEMA_PROFILE` | `"generic-api"` | `"generic-api"`, `"catalog"`, `"ledger"`, or `"metrics-series"` |
| `brandName` | `DECOY_BRAND_NAME` | Derived from `Host` (fallback `"API Workspace"`) | Neutral workspace brand used in `/dashboard`, `/telemetry`, and `/lure` |
| `telemetryDecoyStyle` | `TELEMETRY_DECOY_STYLE` | `"status-summary"` | `"status-summary"`, `"auth-shell"`, or `"metrics-stub"` |
| `decoyAPIVersion` | `DECOY_API_VERSION` | `"2026-04-01"` | API version string returned in JSON decoys and `X-Api-Version` |
| `latencyJitterMs` | `DECOY_LATENCY_JITTER_MS` | `"0"` | Optional bounded jitter (ms) applied before decoy responses |
| `canaryEnabled` | `OUBLIETTE_CANARY_ENABLED` | `true` | Embed one HMAC-signed synthetic provenance ID (`acct_ref` / `trace_code`) per decoy |
| `canarySecret` | `OUBLIETTE_CANARY_SECRET` | `OUBLIETTE_CURSOR_SECRET` | Signing secret for provenance IDs (domain-separated with `"oubliette-canary-v1:"`) |
| `edgeMaxShuntRPS` | `EDGE_MAX_SHUNT_RPS` | `100` | Token-bucket rate limit (requests/sec) for shunted traffic |
| `tenantID` / `tenantKey` | `SISU_TENANT_ID`, `SISU_TENANT_KEY` | `""` | Tenant identifier for signed telemetry and sandbox headers |
| `ingestSecret` | `SISU_INGEST_SECRET` | `""` | HMAC-SHA256 signing secret for async telemetry (`X-SiSu-Signature`) |
| `cursorSecret` | `OUBLIETTE_CURSOR_SECRET` | Per-instance CSPRNG | HMAC-SHA256 signing key for `?cursor=` pagination tokens |
| `sandboxURL` | `SANDBOX_URL` | `"https://sandbox.getoubliette.com"` | Centralised Layer-1 sandbox & telemetry ingest URL |
| `sandboxTimeoutMs` | — | `4500` | Upstream sandbox timeout in milliseconds |
| `originURL` | `ORIGIN_URL` | `""` | Verified Layer-0 origin URL for Architecture 1 Access headers |
| `cfAccessClientId` | `CF_ACCESS_CLIENT_ID` | `""` | Uppercase-only Cloudflare Access Service Token Client ID |
| `cfAccessClientSecret` | `CF_ACCESS_CLIENT_SECRET` | `""` | Uppercase-only Cloudflare Access Service Token Client Secret |

## Canary Verifier Usage

Use the exported `VerifyCanary(secret, tenantID, text string) []string` helper in Go unit tests or offline forensic pipelines to detect and verify synthetic provenance IDs (`acct_ref` / `trace_code`) from captured decoy responses or model outputs:

```go
matches := traefik_oubliette_plugin.VerifyCanary(
    os.Getenv("OUBLIETTE_CANARY_SECRET"), // or OUBLIETTE_CURSOR_SECRET if canarySecret is unset
    os.Getenv("SISU_TENANT_ID"),
    capturedResponseText,
)
// matches contains verified provenance IDs (e.g. "ar_..."), or nil on clean text.
```

## Live GUI Dashboard & Quota

Open your tenant-scoped live GUI in a browser at:

```text
https://sandbox.getoubliette.com/dashboard?tenant=<YOUR_SISU_TENANT_ID>
```

Track your **Hits Left** in real time against your Oubliette Developer (Free) tier quota (**50,000** hits/month).

## Testing

```bash
go vet ./... && go test -race -v ./...
```

## Support & Contact

For any comments, suggestions or help, please email xanderthor@sisuworldwide.com
