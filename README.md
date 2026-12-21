# Traefik Oubliette Edge Shunt Plugin

A Traefik v3 HTTP middleware plugin implementing **Oubliette** Layer-0 / Layer-1 edge authentication and silent tar-pit shunting. Approved Bearer requests pass through to your upstream origin with `X-Oubliette-Layer: Layer-0-Production` (stripped on egress), while unauthenticated or rogue requests receive a normal `200 OK` and are silently routed to `https://sandbox.getoubliette.com`.

## Features

- **Zero-Config Deterministic Key Derivation (`v1.3.0`)**: Works out-of-the-box with zero configuration by deterministically deriving a host-scoped `sisu_<16-hex>` tenant key, `cursorSecret`, and `tok_auto_<24-hex>` Bearer token, logging the active keys and dashboard URL once per host.
- **Constant-Time Multi-Token Auth**: Validates `Authorization: Bearer <token>` against `authorizedTokens`, `authorizedToken`, `expectedToken`, or `AUTHORIZED_TOKENS` / `AUTHORIZED_TOKEN` / `OUBLIETTE_BEARER_TOKEN` using SHA-256 digests and `crypto/subtle.ConstantTimeCompare`.
- **Anti-Spoofing Header Sanitisation**: Strips incoming `X-Oubliette-*` headers before auth and strips outgoing `X-Oubliette-*` headers on every response. Requests carrying spoofed `X-Oubliette-*` headers are always shunted with `200 OK`.
- **Legitimate-User 401 Refresh Support**: Segment-aware `passThroughPaths` (`/health`, `/ready`, `/.well-known`, `/auth/refresh`, `/login`) bypass auth cleanly; expired or malformed tokens on non-lure paths return `401 Unauthorized` with RFC 6750 `WWW-Authenticate` when `auth401OnExpired: true`.
- **Fail-Closed Decoy Fallback**: Proxies shunted traffic to `https://sandbox.getoubliette.com` with `X-SiSu-Tenant-Key`, falling back to route-shaped decoys (`/dashboard`, `/telemetry`, or paginated JSON with HMAC `?cursor=` tokens) if the sandbox is unreachable or returns non-`200`.

## Static Traefik Configuration

Register the plugin in your Traefik static configuration (`traefik.yml`):

```yaml
experimental:
  plugins:
    oubliette:
      moduleName: github.com/xanderthormiller-star/traefik-oubliette-plugin
      version: v1.3.0
```

## Docker Compose (Dynamic Config)

Mount `traefik-live.yml` (or your dynamic config file) into Traefik:

```yaml
# docker-compose.yml
services:
  traefik:
    image: traefik:v3.2
    command:
      - "--providers.file.filename=/etc/traefik/dynamic.yml"
      - "--entrypoints.web.address=:80"
      - "--experimental.plugins.oubliette.moduleName=github.com/xanderthormiller-star/traefik-oubliette-plugin"
      - "--experimental.plugins.oubliette.version=v1.3.0"
    ports:
      - "80:80"
    volumes:
      - ./dynamic.yml:/etc/traefik/dynamic.yml:ro
    environment:
      - OUBLIETTE_BEARER_TOKEN=${OUBLIETTE_BEARER_TOKEN}
      - SISU_TENANT_KEY=${SISU_TENANT_KEY}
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
          authorizedTokens:
            - "${OUBLIETTE_BEARER_TOKEN}"
          passThroughPaths:
            - "/health"
            - "/ready"
            - "/.well-known"
            - "/auth/refresh"
            - "/login"
          lurePaths:
            - "/api/v1/export/records"
            - "/api/v1/internal/keys"
            - "/api/v1/admin/ledger"
          auth401OnExpired: true
          tenantKey: "${SISU_TENANT_KEY}"
          sandboxURL: "https://sandbox.getoubliette.com"
          sandboxTimeoutMs: 4500

  services:
    app-backend:
      loadBalancer:
        servers:
          - url: "http://app:8080"
```

## Kubernetes (`Middleware` CRD)

```yaml
apiVersion: traefik.io/v1alpha1
kind: Middleware
metadata:
  name: oubliette-shunt
  namespace: default
spec:
  plugin:
    oubliette:
      authorizedTokens:
        - "replace-with-your-bearer-token"
      passThroughPaths:
        - "/health"
        - "/ready"
        - "/.well-known"
        - "/auth/refresh"
        - "/login"
      lurePaths:
        - "/api/v1/export/records"
        - "/api/v1/internal/keys"
        - "/api/v1/admin/ledger"
      auth401OnExpired: true
      tenantKey: "replace-with-your-tenant-key"
      sandboxURL: "https://sandbox.getoubliette.com"
      sandboxTimeoutMs: 4500
```

## Zero-Config Bootstrap (`v1.3.0`)

If `tenantKey`, `cursorSecret`, or `authorizedTokens` (and their environment variables) are left blank, the plugin deterministically derives host-scoped keys from the normalized request host (falling back to `os.Hostname()`):

- `SISU_TENANT_KEY`: `sisu_<sha256("sisu-tenant:" + hostSeed)[:16]>`
- `OUBLIETTE_CURSOR_SECRET`: `sha256("oubliette-cursor:" + tenantKey)`
- `AUTHORIZED_TOKENS`: `tok_auto_<sha256("oubliette-auth:" + tenantKey + ":" + hostSeed)[:24]>`

When auto-derived keys are active, the plugin logs a single JSON bootstrap notice per host (`event: "oubliette_auto_keys_active"`) with `sisu_tenant_key`, `authorized_token_preview`, and `dashboard_url`.

> **Production Warning**: Zero-config auto-derived tokens are intended for instant local/staging bootstrap only. Always configure explicit `AUTHORIZED_TOKENS` (and `SISU_TENANT_KEY` / `OUBLIETTE_CURSOR_SECRET`) before exposing production workloads.

## Configuration Reference

| Field | Env Fallback | Default | Description |
| :--- | :--- | :--- | :--- |
| `authorizedTokens` | `AUTHORIZED_TOKENS`, `AUTHORIZED_TOKEN` (comma-separated) | Auto-derived `tok_auto_...` | Active Layer-0 Bearer secrets (supports key rotation) |
| `authorizedToken` | — | `""` | Single-token alias merged into `authorizedTokens` |
| `expectedToken` | `OUBLIETTE_BEARER_TOKEN` | `""` | Single-token fallback merged into `authorizedTokens` |
| `passThroughPaths` | `PASS_THROUGH_PATHS` (comma-separated) | `["/health", "/ready", "/.well-known", "/auth/refresh", "/login"]` | Segment-aware paths bypassing auth after header sanitisation |
| `exemptPaths` | — | `[]` | Alias merged into `passThroughPaths` |
| `lurePaths` | `LURE_PATHS` (comma-separated) | `["/api/v1/export/records", "/api/v1/internal/keys", "/api/v1/admin/ledger"]` | Trap paths that always shunt with `200 OK` |
| `auth401Paths` | `AUTH_401_PATHS` (comma-separated) | `[]` | Non-lure paths returning `401` even when `Authorization` is missing |
| `auth401OnExpired` | — | `true` | Return `401 Unauthorized` on expired/malformed tokens on non-lure paths |
| `tenantKey` | `SISU_TENANT_KEY`, `OUBLIETTE_TENANT_KEY`, `TENANT_KEY` | Auto-derived `sisu_...` | Tenant key sent to the sandbox as `X-SiSu-Tenant-Key` |
| `cursorSecret` | `OUBLIETTE_CURSOR_SECRET` | `sha256("oubliette-cursor:" + tenantKey)` | HMAC-SHA256 signing key for `?cursor=` pagination tokens |
| `sandboxURL` | `SANDBOX_URL` | `"https://sandbox.getoubliette.com"` | Centralised Layer-1 sandbox URL |
| `sandboxTimeoutMs` | — | `4500` | Upstream sandbox timeout in milliseconds |

## How to View Your Live GUI Dashboard

1. **Hosted Sandbox Dashboard**: Open your tenant-scoped live GUI in a browser at:
   ```text
   https://sandbox.getoubliette.com/dashboard?tenant=<YOUR_SISU_TENANT_KEY>
   ```
   Track your **Hits Left** in real time against your Oubliette Developer (Free) tier quota (**50,000 (`50k`) hits/month**). Make sure `tenantKey` (or `SISU_TENANT_KEY`) is configured so shunted requests forward `X-SiSu-Tenant-Key` and `X-SiSu-Plugin: traefik-plugin` to the sandbox.
2. **Raw Telemetry JSON Polling**: Query the `/telemetry` endpoint directly (with your `X-SiSu-Tenant-Key` header or `?tenant=<YOUR_SISU_TENANT_KEY>`) to inspect live metrics and JSON telemetry feeds:
   ```bash
   curl -s -H "X-SiSu-Tenant-Key: <YOUR_SISU_TENANT_KEY>" https://sandbox.getoubliette.com/telemetry
   ```
3. **Local Development Dashboard**: When running the local Oubliette sandbox or edge gateway locally on port `8000`, open:
   ```text
   http://localhost:8000/dashboard
   ```

## Testing

```bash
go test -race -v ./...
```

## Support & Contact
For any comments, suggestions or help, please email xanderthor@sisuworldwide.com
