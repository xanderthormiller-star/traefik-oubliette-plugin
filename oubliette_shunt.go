/*
 * SiSu Oubliette Architecture — Traefik Reverse-Proxy Edge Shunt Plugin (Layer 0 -> Layer 1)
 * Copyright (c) 2026 SiSu
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */

package traefik_oubliette_plugin

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	pluginVersion              = "v1.7.0"
	defaultSandboxURL          = "https://sandbox.getoubliette.com"
	defaultTenantKey           = ""
	defaultCursorSecret        = "edge-cursor-hmac-v1"
	defaultBrandName           = "API Workspace"
	defaultTelemetryDecoyStyle = "status-summary"
	defaultDecoyAPIVersion     = "2026-04-01"
	defaultLatencyJitterMs     = "0"
	defaultBuildTag            = "2026.04.01-r4"
	tenantKeyHeader            = "X-SiSu-Tenant-Key"
	pluginHeader               = "X-SiSu-Plugin"
	pluginHeaderValue          = "traefik-plugin"
	schemaProfileHeader        = "X-SiSu-Schema-Profile"
	defaultSandboxTimeoutMs    = 4500
	productionLayerHeader      = "Layer-0-Production"
	modeShadowLogOnly          = "shadow-log-only"
	modeAPIClosed              = "api-closed"
	modeWebSelective           = "web-selective"
	decoyExecEdgeLocal         = "edge-local"
	decoyExecRemote            = "remote"
	defaultSchemaProfile       = "generic-api"
	schemaProfileGenericAPI    = "generic-api"
	schemaProfileCatalog       = "catalog"
	schemaProfileLedger        = "ledger"
	schemaProfileMetrics       = "metrics-series"
	telemetryStyleStatus       = "status-summary"
	telemetryStyleAuthShell    = "auth-shell"
	telemetryStyleMetricsStub  = "metrics-stub"
	canaryDomainPrefix         = "oubliette-canary-v1:"
	canaryPrefixAcctRef        = "ar_"
	canaryPrefixTraceCode      = "tc_"
	canaryPrefixRefID          = "rf_"
	canaryPrefixExtRef         = "ex_"
	defaultEdgeMaxShuntRPS     = 100
	telemetryChannelCapacity   = 256
	telemetryHTTPTimeout       = 2500 * time.Millisecond
	cursorHMACLen              = 8
	defaultTelemetryRegion     = "us-east-1"
	defaultTelemetryService    = "api-gateway"
	wwwAuthenticateHeaderValue = `Bearer realm="API", error="invalid_token", error_description="The access token expired or is invalid"`
	unauthorizedJSONPayload    = `{"error":"invalid_token","error_description":"Authentication required or token expired. Refresh credentials and retry."}`
	robotsTxtPayload           = "User-agent: *\nDisallow: /api/v1/export/records\nDisallow: /api/v1/internal/keys\nDisallow: /api/v1/admin/ledger"
	lureHTMLTemplate           = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>%s — Partner Records Directory</title>
</head>
<body>
  <main>
    <h1>%s — Partner Records Directory</h1>
    <p>Authorised integration endpoints for partner catalogue synchronisation and scheduled ledger extracts.</p>
    <ul>
      <li><a href="/api/v1/records">Partner Records Feed (/api/v1/records)</a></li>
      <li><a href="/api/v1/export/records">Bulk Records Export (/api/v1/export/records)</a></li>
    </ul>
    <p>Use your partner credentials when retrieving programme datasets or archive manifests.</p>
  </main>
</body>
</html>
`
	dashboardHTMLTemplate = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>%s — Sign in</title>
</head>
<body>
  <main data-region="%s">
    <h1>%s</h1>
    <p>Sign in with your organisation SSO account to continue to your workspace.</p>
    <form method="post" action="/auth/session">
      <input type="hidden" name="csrf_token" value="%s">
      <input type="hidden" name="state" value="%s">%s
      <div>
        <label for="workspace-email">Work email</label>
        <input id="workspace-email" name="email" type="email" autocomplete="username" required>
      </div>
      <div>
        <label for="workspace-password">Password</label>
        <input id="workspace-password" name="password" type="password" autocomplete="current-password" required>
      </div>
      <button type="submit">Continue with SSO</button>
    </form>
    <p>Need access? Contact your organisation directory support team.</p>
    <p class="meta">Region: %s</p>
  </main>
</body>
</html>
`
)

var (
	errSandboxNon200 = errors.New("sandbox upstream returned non-200 status")
	alwaysLurePaths  = []string{"/api/v1/keys/fragment"}
	dashboardPaths   = []string{"/dashboard"}
	telemetryPaths   = []string{"/telemetry"}
	decoyRegions     = []string{"edge-global-01", "eu-west-2", "us-east-1", "us-central-1", "eu-central-1", "ap-southeast-1", "iad-01"}
	hostFallbackReg  = []string{"us-east-1", "eu-west-2", "us-central-1", "eu-central-1", "ap-southeast-1"}
	decoyCategories  = []string{"settlement", "catalogue", "fulfilment", "reconciliation"}
	decoyStreams     = []string{"partner-ledger", "catalogue-delta", "inventory-sync", "billing-feed"}
	catalogTitles    = []string{
		"Regional Data Feed — Standard",
		"Partner Settlement Connector",
		"Archive Manifest Sync",
		"Batch Reconciliation Module",
	}
	ledgerDirections = []string{"credit", "debit"}
)

const defaultRateLimit = 120

func extractEffectiveHost(req *http.Request) string {
	if req == nil {
		return ""
	}
	if xfh := strings.TrimSpace(req.Header.Get("X-Forwarded-Host")); xfh != "" {
		if first := strings.TrimSpace(strings.Split(xfh, ",")[0]); first != "" {
			return first
		}
	}
	return strings.TrimSpace(req.Host)
}

func resolveHostRegion(rawHost string) string {
	host := strings.ToLower(strings.TrimSpace(strings.Split(rawHost, ",")[0]))
	if host == "" {
		return "us-east-1"
	}
	hostname := strings.TrimSpace(strings.Split(host, ":")[0])
	if strings.HasSuffix(hostname, ".co.uk") || strings.HasSuffix(hostname, ".uk") {
		return "eu-west-2"
	}
	if strings.HasSuffix(hostname, ".eu") || strings.HasSuffix(hostname, ".de") || strings.HasSuffix(hostname, ".fr") {
		return "eu-central-1"
	}
	if strings.Contains(host, "cf-edge") || strings.Contains(host, ":8787") || strings.Contains(host, "cloudflare") {
		return "edge-global-01"
	}
	if strings.Contains(host, "nginx-edge") || strings.Contains(host, ":8081") || strings.Contains(host, "openresty") {
		return "eu-west-2"
	}
	if strings.Contains(host, "traefik-edge") || strings.Contains(host, ":8082") || strings.Contains(host, "traefik") {
		return "us-east-1"
	}
	if strings.Contains(host, "py-edge") || strings.Contains(host, ":8083") || strings.Contains(host, "python") {
		return "us-central-1"
	}
	sum := sha256.Sum256([]byte(host))
	return hostFallbackReg[int(sum[0])%len(hostFallbackReg)]
}

func extractPathSlug(reqPath string) string {
	clean := strings.TrimRight(strings.Split(reqPath, "?")[0], "/")
	if clean == "" || clean == "/" {
		return "records"
	}
	parts := strings.Split(clean, "/")
	for i := len(parts) - 1; i >= 0; i-- {
		raw := strings.ToLower(strings.TrimSpace(parts[i]))
		var b strings.Builder
		for j := 0; j < len(raw); j++ {
			c := raw[j]
			if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' {
				b.WriteByte(c)
			}
		}
		seg := b.String()
		if seg == "" || seg == "api" || (len(seg) >= 2 && seg[0] == 'v' && seg[1] >= '0' && seg[1] <= '9') {
			continue
		}
		if len(seg) >= 16 && strings.Count(seg, "-") >= 3 {
			continue
		}
		if len(seg) > 24 {
			seg = seg[:24]
		}
		return seg
	}
	return "catalog"
}

func resolveBrandName(configuredBrand, rawHost string) string {
	if trimmed := strings.TrimSpace(configuredBrand); trimmed != "" {
		return trimmed
	}
	host := strings.ToLower(strings.TrimSpace(strings.Split(rawHost, ",")[0]))
	if host == "" {
		return defaultBrandName
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if host == "" || host == "localhost" || net.ParseIP(host) != nil {
		return defaultBrandName
	}
	labels := strings.Split(host, ".")
	skipPrefixes := map[string]bool{
		"api": true, "gateway": true, "edge": true, "www": true, "app": true,
		"traefik": true, "traefik-edge": true, "cf-edge": true, "nginx-edge": true, "py-edge": true,
		"portal": true, "auth": true,
	}
	tlds := map[string]bool{
		"com": true, "net": true, "org": true, "io": true, "co": true, "uk": true,
		"eu": true, "de": true, "fr": true, "dev": true, "app": true, "internal": true, "local": true,
	}
	forbidden := map[string]bool{
		"northstar": true, "oubliette": true, "example": true, "acme": true,
		"test": true, "mock": true, "dummy": true, "sample": true,
	}
	var chosen string
	for _, lbl := range labels {
		lbl = strings.TrimSpace(lbl)
		if lbl == "" || skipPrefixes[lbl] || tlds[lbl] {
			continue
		}
		if forbidden[lbl] {
			return defaultBrandName
		}
		chosen = lbl
		break
	}
	if chosen == "" {
		return defaultBrandName
	}
	parts := strings.FieldsFunc(chosen, func(r rune) bool {
		return r == '-' || r == '_'
	})
	if len(parts) == 0 {
		return defaultBrandName
	}
	for i, p := range parts {
		if forbidden[p] {
			return defaultBrandName
		}
		if len(p) > 0 {
			parts[i] = strings.ToUpper(p[:1]) + p[1:]
		}
	}
	return strings.Join(parts, " ")
}

func resolveServiceSlug(brandName string) string {
	lower := strings.ToLower(strings.TrimSpace(brandName))
	if lower == "" || lower == strings.ToLower(defaultBrandName) {
		return defaultTelemetryService
	}
	var b strings.Builder
	lastDash := false
	for i := 0; i < len(lower); i++ {
		c := lower[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			b.WriteByte(c)
			lastDash = false
		} else if !lastDash && b.Len() > 0 {
			b.WriteByte('-')
			lastDash = true
		}
	}
	slug := strings.Trim(b.String(), "-")
	if slug == "" || strings.Contains(slug, "northstar") || strings.Contains(slug, "oubliette") {
		return defaultTelemetryService
	}
	return slug + "-gateway"
}

func applyOperationalHeaders(h http.Header, page int, sessionSeed [32]byte, epoch int64, body []byte, apiVersion string, noStore bool) {
	if h.Get("X-Request-Id") == "" {
		h.Set("X-Request-Id", "req_"+deterministicBase62(sessionSeed, "req:"+strconv.Itoa(page), 16))
	}
	if h.Get("RateLimit-Limit") == "" {
		h.Set("RateLimit-Limit", strconv.Itoa(defaultRateLimit))
	}
	if h.Get("RateLimit-Remaining") == "" {
		if page < 1 {
			page = 1
		}
		offset := int(sessionSeed[0]%17) + page
		rem := defaultRateLimit - offset
		if rem < 1 {
			rem = 1
		}
		h.Set("RateLimit-Remaining", strconv.Itoa(rem))
	}
	if h.Get("RateLimit-Reset") == "" {
		resetEpoch := ((time.Now().Unix() / 60) + 1) * 60
		h.Set("RateLimit-Reset", strconv.FormatInt(resetEpoch, 10))
	}
	if len(body) > 0 && h.Get("ETag") == "" {
		sum := sha256.Sum256(body)
		h.Set("ETag", `"`+hex.EncodeToString(sum[:8])+`"`)
	}
	if epoch > 0 && h.Get("Last-Modified") == "" {
		h.Set("Last-Modified", time.Unix(epoch, 0).UTC().Format(http.TimeFormat))
	}
	if h.Get("Vary") == "" {
		h.Set("Vary", "Accept-Encoding, Authorization")
	}
	if h.Get("X-Content-Type-Options") == "" {
		h.Set("X-Content-Type-Options", "nosniff")
	}
	if apiVersion == "" {
		apiVersion = defaultDecoyAPIVersion
	}
	if h.Get("X-Api-Version") == "" {
		h.Set("X-Api-Version", apiVersion)
	}
	if noStore {
		h.Set("Cache-Control", "no-store")
	} else if h.Get("Cache-Control") == "" {
		h.Set("Cache-Control", "private, max-age=15")
	}
}

func defaultPassThroughPaths() []string {
	return []string{"/health", "/ready", "/.well-known", "/auth/refresh", "/login"}
}

func defaultLurePaths() []string {
	return []string{"/api/v1/export/records", "/api/v1/internal/keys", "/api/v1/admin/ledger"}
}

func defaultProtectedPathPrefixes() []string {
	return []string{"/api/"}
}

// Config holds the Traefik plugin configuration.
type Config struct {
	OublietteMode         string   `json:"oublietteMode,omitempty"`
	ExpectedToken         string   `json:"expectedToken,omitempty"`
	AuthorizedToken       string   `json:"authorizedToken,omitempty"`
	AuthorizedTokens      []string `json:"authorizedTokens,omitempty"`
	PassThroughPaths      []string `json:"passThroughPaths,omitempty"`
	ExemptPaths           []string `json:"exemptPaths,omitempty"`
	LurePaths             []string `json:"lurePaths,omitempty"`
	Auth401Paths          []string `json:"auth401Paths,omitempty"`
	Auth401OnExpired      bool     `json:"auth401OnExpired,omitempty"`
	ProtectedPathPrefixes []string `json:"protectedPathPrefixes,omitempty"`
	ShuntHTMLNavigation   bool     `json:"shuntHTMLNavigation,omitempty"`
	VerifiedCrawlerCIDRs  []string `json:"verifiedCrawlerCIDRs,omitempty"`
	DecoyExecution        string   `json:"decoyExecution,omitempty"`
	SchemaProfile         string   `json:"schemaProfile,omitempty"`
	BrandName             string   `json:"brandName,omitempty"`
	TelemetryDecoyStyle   string   `json:"telemetryDecoyStyle,omitempty"`
	DecoyAPIVersion       string   `json:"decoyAPIVersion,omitempty"`
	LatencyJitterMs       string   `json:"latencyJitterMs,omitempty"`
	CanaryEnabled         *bool    `json:"canaryEnabled,omitempty"`
	CanarySecret          string   `json:"canarySecret,omitempty"`
	EdgeMaxShuntRPS       int      `json:"edgeMaxShuntRPS,omitempty"`
	TenantKey             string   `json:"tenantKey,omitempty"`
	TenantID              string   `json:"tenantID,omitempty"`
	IngestSecret          string   `json:"ingestSecret,omitempty"`
	CursorSecret          string   `json:"cursorSecret,omitempty"`
	SandboxURL            string   `json:"sandboxURL,omitempty"`
	SandboxTimeoutMs      int      `json:"sandboxTimeoutMs,omitempty"`
	OriginURL             string   `json:"originURL,omitempty"`
	CFAccessClientID      string   `json:"cfAccessClientId,omitempty"`
	CFAccessClientSecret  string   `json:"cfAccessClientSecret,omitempty"`
}

func boolPtr(v bool) *bool {
	return &v
}

// CreateConfig creates the default plugin configuration.
func CreateConfig() *Config {
	return &Config{
		OublietteMode:         modeShadowLogOnly,
		PassThroughPaths:      defaultPassThroughPaths(),
		LurePaths:             defaultLurePaths(),
		ProtectedPathPrefixes: defaultProtectedPathPrefixes(),
		ShuntHTMLNavigation:   false,
		Auth401OnExpired:      true,
		DecoyExecution:        decoyExecEdgeLocal,
		SchemaProfile:         defaultSchemaProfile,
		TelemetryDecoyStyle:   defaultTelemetryDecoyStyle,
		DecoyAPIVersion:       defaultDecoyAPIVersion,
		LatencyJitterMs:       defaultLatencyJitterMs,
		CanaryEnabled:         boolPtr(true),
		EdgeMaxShuntRPS:       defaultEdgeMaxShuntRPS,
		SandboxURL:            defaultSandboxURL,
		TenantKey:             defaultTenantKey,
		SandboxTimeoutMs:      defaultSandboxTimeoutMs,
	}
}

type tokenBucket struct {
	mu     sync.Mutex
	rate   float64
	burst  float64
	tokens float64
	last   time.Time
}

func newTokenBucket(rps int) *tokenBucket {
	if rps <= 0 {
		rps = defaultEdgeMaxShuntRPS
	}
	rate := float64(rps)
	return &tokenBucket{
		rate:   rate,
		burst:  rate,
		tokens: rate,
		last:   time.Now(),
	}
}

func (tb *tokenBucket) Allow() bool {
	if tb == nil {
		return true
	}
	tb.mu.Lock()
	defer tb.mu.Unlock()
	now := time.Now()
	elapsed := now.Sub(tb.last).Seconds()
	if elapsed > 0 {
		tb.tokens += elapsed * tb.rate
		if tb.tokens > tb.burst {
			tb.tokens = tb.burst
		}
		tb.last = now
	}
	if tb.tokens < 1.0 {
		return false
	}
	tb.tokens -= 1.0
	return true
}

// OublietteShunt is a hardened Traefik HTTP middleware enforcing the SiSu Oubliette invariants.
type OublietteShunt struct {
	next                  http.Handler
	name                  string
	config                *Config
	mode                  string
	decoyExecution        string
	schemaProfile         string
	brandName             string
	telemetryDecoyStyle   string
	decoyAPIVersion       string
	latencyJitterMs       int
	canaryEnabled         bool
	canarySecret          string
	authorizedTokens      []string
	passThroughPaths      []string
	lurePaths             []string
	auth401Paths          []string
	auth401OnExpired      bool
	protectedPathPrefixes []string
	shuntHTMLNavigation   bool
	verifiedCrawlerNets   []*net.IPNet
	tenantKey             string
	tenantID              string
	ingestSecret          string
	cursorSecret          string
	instanceCursorSecret  string
	sandboxBaseURL        string
	sandboxTimeout        time.Duration
	originHost            string
	cfAccessClientID      string
	cfAccessClientSecret  string
	shuntLimiter          *tokenBucket
	proxy                 *httputil.ReverseProxy
	telemetryCh           chan telemetryEvent
	telemetryClient       *http.Client
	warnOnceMu            sync.Mutex
	warnedEvents          map[string]bool
}

type oublietteKeys struct {
	HostSeed         string
	TenantKey        string
	CursorSecret     string
	AuthorizedTokens []string
}

type telemetryEvent struct {
	Event         string   `json:"event"`
	Timestamp     string   `json:"timestamp"`
	Mode          string   `json:"mode"`
	Action        string   `json:"action"`
	Reason        string   `json:"reason"`
	Method        string   `json:"method"`
	Path          string   `json:"path"`
	QueryKeys     []string `json:"query_keys,omitempty"`
	Host          string   `json:"host,omitempty"`
	ClientIPHash  string   `json:"client_ip_hash,omitempty"`
	UserAgent     string   `json:"user_agent,omitempty"`
	CFAccessJWT   bool     `json:"cf_access_jwt_present,omitempty"`
	Plugin        string   `json:"plugin"`
	PluginVersion string   `json:"plugin_version"`
}

// cursorState carries the signed sticky pagination state encoded inside ?cursor=<base64url>.
type cursorState struct {
	Page  int
	Epoch int64
}

type compactCursorPayload struct {
	P int    `json:"p"`
	T int64  `json:"t"`
	S string `json:"s"`
}

// /api/v1/records realistic paginated list item & envelope
type recordListItem struct {
	ID          string `json:"id"`
	Object      string `json:"object"`
	AccountRef  string `json:"account_ref,omitempty"`
	ReferenceID string `json:"reference_id,omitempty"`
	Category    string `json:"category"`
	Region      string `json:"region"`
	Status      string `json:"status"`
	AmountMinor int64  `json:"amount_minor"`
	Currency    string `json:"currency"`
	CreatedAt   string `json:"created_at"`
	UpdatedAt   string `json:"updated_at"`
	Checksum    string `json:"checksum"`
}

type recordsListPayload struct {
	Object           string           `json:"object"`
	Data             []recordListItem `json:"data"`
	HasMore          bool             `json:"has_more"`
	NextCursor       string           `json:"next_cursor"`
	NextURL          string           `json:"next_url"`
	Limit            int              `json:"limit"`
	RequestTimestamp string           `json:"request_timestamp"`
	APIVersion       string           `json:"api_version"`
	Region           string           `json:"region"`
	TraceCode        string           `json:"trace_code,omitempty"`
}

// /api/v1/export/records async export job manifest & batch-chunk envelope
type exportJobManifestPayload struct {
	ID             string `json:"id"`
	Object         string `json:"object"`
	Format         string `json:"format"`
	Status         string `json:"status"`
	RowCount       int    `json:"row_count"`
	ByteSize       int64  `json:"byte_size"`
	CreatedAt      string `json:"created_at"`
	CompletedAt    string `json:"completed_at"`
	ExpiresAt      string `json:"expires_at"`
	ChecksumSHA256 string `json:"checksum_sha256"`
	DownloadURL    string `json:"download_url"`
	ReferenceID    string `json:"reference_id,omitempty"`
	APIVersion     string `json:"api_version"`
}

type exportChunkPayload struct {
	ID               string           `json:"id"`
	Object           string           `json:"object"`
	Part             int              `json:"part"`
	Format           string           `json:"format"`
	Data             []recordListItem `json:"data"`
	HasMore          bool             `json:"has_more"`
	NextCursor       string           `json:"next_cursor"`
	NextURL          string           `json:"next_url"`
	RequestTimestamp string           `json:"request_timestamp"`
	APIVersion       string           `json:"api_version"`
	ExternalRef      string           `json:"external_ref,omitempty"`
}

// Route-shaped /telemetry decoys ("status-summary", "auth-shell", "metrics-stub")
type telemetrySeriesPoint struct {
	Metric  string  `json:"metric"`
	Unit    string  `json:"unit"`
	P50     float64 `json:"p50"`
	P95     float64 `json:"p95"`
	P99     float64 `json:"p99"`
	Samples int     `json:"samples"`
}

type telemetryLinks struct {
	Self string `json:"self"`
	Next string `json:"next"`
}

type telemetryStatusSummaryPayload struct {
	Service    string  `json:"service"`
	Status     string  `json:"status"`
	Region     string  `json:"region"`
	APIVersion string  `json:"api_version"`
	UptimePct  float64 `json:"uptime_pct"`
	Build      string  `json:"build"`
	CheckedAt  string  `json:"checked_at"`
	TraceCode  string  `json:"trace_code,omitempty"`
}

type telemetryAuthShellPayload struct {
	Service    string `json:"service"`
	Status     string `json:"status"`
	AuthMode   string `json:"auth_mode"`
	LoginURL   string `json:"login_url"`
	Region     string `json:"region"`
	APIVersion string `json:"api_version"`
	CheckedAt  string `json:"checked_at"`
	TraceCode  string `json:"trace_code,omitempty"`
}

type telemetryDecoyPayload struct {
	Status        string                 `json:"status"`
	Service       string                 `json:"service"`
	Region        string                 `json:"region"`
	APIVersion    string                 `json:"api_version"`
	WindowSeconds int                    `json:"window_seconds"`
	CheckedAt     string                 `json:"checked_at"`
	TraceCode     string                 `json:"trace_code,omitempty"`
	Series        []telemetrySeriesPoint `json:"series"`
	NextCursor    string                 `json:"next_cursor"`
	Links         telemetryLinks         `json:"links"`
}

// Schema Profile: catalog
type catalogItem struct {
	ID             string `json:"id"`
	SKU            string `json:"sku"`
	Title          string `json:"title"`
	Category       string `json:"category"`
	Region         string `json:"region"`
	UnitPriceMinor int64  `json:"unit_price_minor"`
	Currency       string `json:"currency"`
	InStock        bool   `json:"in_stock"`
	CreatedAt      string `json:"created_at"`
	UpdatedAt      string `json:"updated_at"`
}

type catalogPayload struct {
	Object           string        `json:"object"`
	RequestID        string        `json:"request_id"`
	Region           string        `json:"region"`
	RequestTimestamp string        `json:"request_timestamp"`
	APIVersion       string        `json:"api_version"`
	ReferenceID      string        `json:"reference_id,omitempty"`
	Items            []catalogItem `json:"items"`
	Limit            int           `json:"limit"`
	HasMore          bool          `json:"has_more"`
	NextCursor       string        `json:"next_cursor"`
	NextURL          string        `json:"next_url"`
}

// Schema Profile: ledger
type ledgerEntryItem struct {
	EntryID     string `json:"entry_id"`
	AccountCode string `json:"account_code"`
	Direction   string `json:"direction"`
	AmountMinor int64  `json:"amount_minor"`
	Currency    string `json:"currency"`
	Status      string `json:"status"`
	CreatedAt   string `json:"created_at"`
	PostedAt    string `json:"posted_at"`
	Reference   string `json:"reference"`
}

type ledgerPayload struct {
	Object           string            `json:"object"`
	RequestID        string            `json:"request_id"`
	Region           string            `json:"region"`
	RequestTimestamp string            `json:"request_timestamp"`
	APIVersion       string            `json:"api_version"`
	ExternalRef      string            `json:"external_ref,omitempty"`
	Entries          []ledgerEntryItem `json:"entries"`
	Limit            int               `json:"limit"`
	HasMore          bool              `json:"has_more"`
	NextCursor       string            `json:"next_cursor"`
	NextURL          string            `json:"next_url"`
}

type decoyOptions struct {
	CursorSecret        string
	SchemaProfile       string
	BrandName           string
	TelemetryDecoyStyle string
	DecoyAPIVersion     string
	LatencyJitterMs     int
	CanaryEnabled       bool
	CanarySecret        string
	TenantID            string
}

func normalizeToken(raw string) string {
	tok := strings.TrimSpace(raw)
	if len(tok) >= 7 && strings.EqualFold(tok[:7], "Bearer ") {
		tok = strings.TrimSpace(tok[7:])
	}
	return tok
}

func splitCommaList(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func sha256Hex(input string) string {
	sum := sha256.Sum256([]byte(input))
	return hex.EncodeToString(sum[:])
}

func normalizeHostSeed(rawHost string) string {
	clean := func(s string) string {
		s = strings.TrimSpace(s)
		s = strings.TrimRight(s, "\r\n")
		if s == "" {
			return ""
		}
		if hostOnly, _, err := net.SplitHostPort(s); err == nil {
			s = hostOnly
		}
		s = strings.ToLower(strings.TrimSpace(s))
		s = strings.TrimRight(s, ".\r\n")
		return s
	}

	if seed := clean(rawHost); seed != "" {
		return seed
	}
	if hn, err := os.Hostname(); err == nil {
		if seed := clean(hn); seed != "" {
			return seed
		}
	}
	return "localhost"
}

func cloneConfig(cfg *Config) *Config {
	if cfg == nil {
		return &Config{}
	}
	cp := *cfg
	if cfg.AuthorizedTokens != nil {
		cp.AuthorizedTokens = append([]string(nil), cfg.AuthorizedTokens...)
	}
	if cfg.PassThroughPaths != nil {
		cp.PassThroughPaths = append([]string(nil), cfg.PassThroughPaths...)
	}
	if cfg.ExemptPaths != nil {
		cp.ExemptPaths = append([]string(nil), cfg.ExemptPaths...)
	}
	if cfg.LurePaths != nil {
		cp.LurePaths = append([]string(nil), cfg.LurePaths...)
	}
	if cfg.Auth401Paths != nil {
		cp.Auth401Paths = append([]string(nil), cfg.Auth401Paths...)
	}
	if cfg.ProtectedPathPrefixes != nil {
		cp.ProtectedPathPrefixes = append([]string(nil), cfg.ProtectedPathPrefixes...)
	}
	if cfg.VerifiedCrawlerCIDRs != nil {
		cp.VerifiedCrawlerCIDRs = append([]string(nil), cfg.VerifiedCrawlerCIDRs...)
	}
	if cfg.CanaryEnabled != nil {
		v := *cfg.CanaryEnabled
		cp.CanaryEnabled = &v
	}
	return &cp
}

func collectAuthorizedTokens(config *Config) []string {
	seen := make(map[string]struct{})
	var capHint int
	if config != nil {
		capHint = len(config.AuthorizedTokens) + 2
	}
	tokens := make([]string, 0, capHint)

	addToken := func(raw string) {
		tok := normalizeToken(raw)
		if tok == "" {
			return
		}
		if _, exists := seen[tok]; exists {
			return
		}
		seen[tok] = struct{}{}
		tokens = append(tokens, tok)
	}

	if config != nil {
		addToken(config.ExpectedToken)
		addToken(config.AuthorizedToken)
		for _, tok := range config.AuthorizedTokens {
			addToken(tok)
		}
	}

	if len(tokens) == 0 {
		for _, envName := range []string{"AUTHORIZED_TOKENS", "AUTHORIZED_TOKEN", "OUBLIETTE_BEARER_TOKEN"} {
			for _, tok := range splitCommaList(os.Getenv(envName)) {
				addToken(tok)
			}
		}
	}

	return tokens
}

func resolveOublietteKeys(cfg *Config, host, fallbackCursorSecret string) oublietteKeys {
	hostSeed := normalizeHostSeed(host)

	var tenantKey string
	if cfg != nil {
		tenantKey = strings.TrimSpace(cfg.TenantKey)
		if tenantKey == "" {
			tenantKey = strings.TrimSpace(cfg.TenantID)
		}
	}
	if tenantKey == "" {
		tenantKey = strings.TrimSpace(os.Getenv("SISU_TENANT_KEY"))
	}
	if tenantKey == "" {
		tenantKey = strings.TrimSpace(os.Getenv("SISU_TENANT_ID"))
	}
	if tenantKey == "" {
		tenantKey = strings.TrimSpace(os.Getenv("OUBLIETTE_TENANT_KEY"))
	}
	if tenantKey == "" {
		tenantKey = strings.TrimSpace(os.Getenv("TENANT_KEY"))
	}

	var cursorSecret string
	if cfg != nil {
		cursorSecret = strings.TrimSpace(cfg.CursorSecret)
	}
	if cursorSecret == "" {
		cursorSecret = strings.TrimSpace(os.Getenv("OUBLIETTE_CURSOR_SECRET"))
	}
	if cursorSecret == "" {
		cursorSecret = fallbackCursorSecret
	}
	if cursorSecret == "" {
		cursorSecret = defaultCursorSecret
	}

	tokens := collectAuthorizedTokens(cfg)

	return oublietteKeys{
		HostSeed:         hostSeed,
		TenantKey:        tenantKey,
		CursorSecret:     cursorSecret,
		AuthorizedTokens: tokens,
	}
}

func maskTokenPreview(tok string) string {
	if tok == "" {
		return ""
	}
	if len(tok) <= 12 {
		prefixLen := 4
		if len(tok) < prefixLen {
			prefixLen = len(tok)
		}
		return tok[:prefixLen] + "..."
	}
	return tok[:13] + "..." + tok[len(tok)-4:]
}

func normalizePathEntry(raw string) string {
	entry := strings.TrimSpace(raw)
	if entry == "" {
		return ""
	}
	for strings.HasSuffix(entry, "/*") {
		entry = strings.TrimSuffix(entry, "/*")
	}
	if entry != "/" {
		entry = strings.TrimRight(entry, "/")
	}
	if entry == "" {
		return "/"
	}
	if !strings.HasPrefix(entry, "/") {
		entry = "/" + entry
	}
	return entry
}

func normalizePathList(entries []string) []string {
	if len(entries) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(entries))
	out := make([]string, 0, len(entries))
	for _, raw := range entries {
		norm := normalizePathEntry(raw)
		if norm == "" {
			continue
		}
		if _, exists := seen[norm]; exists {
			continue
		}
		seen[norm] = struct{}{}
		out = append(out, norm)
	}
	return out
}

// matchesPathList performs segment-aware prefix matching against normalized path entries.
func matchesPathList(reqPath string, prefixes []string) bool {
	if len(prefixes) == 0 {
		return false
	}
	if reqPath == "" {
		reqPath = "/"
	}
	for _, raw := range prefixes {
		entry := normalizePathEntry(raw)
		if entry == "" {
			continue
		}
		if entry == "/" {
			return true
		}
		if reqPath == entry || strings.HasPrefix(reqPath, entry+"/") {
			return true
		}
	}
	return false
}

func parseOublietteMode(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case modeAPIClosed:
		return modeAPIClosed
	case modeWebSelective:
		return modeWebSelective
	case modeShadowLogOnly, "":
		return modeShadowLogOnly
	default:
		return modeShadowLogOnly
	}
}

func parseDecoyExecution(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case decoyExecRemote:
		return decoyExecRemote
	case decoyExecEdgeLocal, "":
		return decoyExecEdgeLocal
	default:
		return decoyExecEdgeLocal
	}
}

func parseSchemaProfile(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case schemaProfileCatalog:
		return schemaProfileCatalog
	case schemaProfileLedger:
		return schemaProfileLedger
	case schemaProfileMetrics:
		return schemaProfileMetrics
	case schemaProfileGenericAPI, "":
		return schemaProfileGenericAPI
	default:
		return schemaProfileGenericAPI
	}
}

func parseTelemetryDecoyStyle(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case telemetryStyleAuthShell:
		return telemetryStyleAuthShell
	case telemetryStyleMetricsStub:
		return telemetryStyleMetricsStub
	case telemetryStyleStatus, "":
		return telemetryStyleStatus
	default:
		return telemetryStyleStatus
	}
}

func parseLatencyJitterMs(raw string) int {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0
	}
	v, err := strconv.Atoi(trimmed)
	if err != nil || v <= 0 {
		return 0
	}
	if v > 5000 {
		return 5000
	}
	return v
}

func parseBoolEnv(name string) (bool, bool) {
	raw, ok := os.LookupEnv(name)
	if !ok {
		return false, false
	}
	v := strings.ToLower(strings.TrimSpace(raw))
	return v == "true" || v == "1" || v == "yes", true
}

func parseCIDRList(entries []string) []*net.IPNet {
	if len(entries) == 0 {
		return nil
	}
	out := make([]*net.IPNet, 0, len(entries))
	for _, raw := range entries {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if strings.Contains(s, "/") {
			if _, ipNet, err := net.ParseCIDR(s); err == nil && ipNet != nil {
				out = append(out, ipNet)
			}
			continue
		}
		if ip := net.ParseIP(s); ip != nil {
			bits := 32
			if ip.To4() == nil {
				bits = 128
			}
			out = append(out, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
		}
	}
	return out
}

func parseOriginHost(rawOrigin string) string {
	s := strings.TrimSpace(rawOrigin)
	if s == "" {
		return ""
	}
	if u, err := url.Parse(s); err == nil && u.Host != "" {
		return strings.ToLower(strings.TrimSpace(u.Host))
	}
	return strings.ToLower(strings.TrimSpace(s))
}

func hostOnlyLower(hostPort string) string {
	h := strings.ToLower(strings.TrimSpace(hostPort))
	if h == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(h); err == nil {
		return strings.TrimSpace(host)
	}
	return h
}

func hostMatchesOrigin(reqHost, originHost string) bool {
	if originHost == "" || reqHost == "" {
		return false
	}
	reqLower := strings.ToLower(strings.TrimSpace(reqHost))
	if reqLower == originHost {
		return true
	}
	return hostOnlyLower(reqLower) == hostOnlyLower(originHost)
}

// New creates a new OublietteShunt middleware instance.
func New(_ context.Context, next http.Handler, config *Config, name string) (http.Handler, error) {
	if config == nil {
		config = CreateConfig()
	}
	cfgCopy := cloneConfig(config)
	instanceCursorSecret := randomHex(32)
	initialKeys := resolveOublietteKeys(cfgCopy, "", instanceCursorSecret)

	rawMode := strings.TrimSpace(cfgCopy.OublietteMode)
	if rawMode == "" {
		rawMode = strings.TrimSpace(os.Getenv("OUBLIETTE_MODE"))
	}
	mode := parseOublietteMode(rawMode)

	rawDecoyExec := strings.TrimSpace(cfgCopy.DecoyExecution)
	if rawDecoyExec == "" {
		rawDecoyExec = strings.TrimSpace(os.Getenv("DECOY_EXECUTION"))
	}
	decoyExec := parseDecoyExecution(rawDecoyExec)

	rawSchemaProfile := strings.TrimSpace(cfgCopy.SchemaProfile)
	if rawSchemaProfile == "" {
		rawSchemaProfile = strings.TrimSpace(os.Getenv("OUBLIETTE_SCHEMA_PROFILE"))
	}
	schemaProfile := parseSchemaProfile(rawSchemaProfile)

	brandName := strings.TrimSpace(cfgCopy.BrandName)
	if brandName == "" {
		brandName = strings.TrimSpace(os.Getenv("DECOY_BRAND_NAME"))
	}

	rawTelemetryStyle := strings.TrimSpace(cfgCopy.TelemetryDecoyStyle)
	if envStyle := strings.TrimSpace(os.Getenv("TELEMETRY_DECOY_STYLE")); envStyle != "" && (rawTelemetryStyle == "" || rawTelemetryStyle == defaultTelemetryDecoyStyle) {
		rawTelemetryStyle = envStyle
	}
	telemetryStyle := parseTelemetryDecoyStyle(rawTelemetryStyle)

	decoyAPIVersion := strings.TrimSpace(cfgCopy.DecoyAPIVersion)
	if envVer := strings.TrimSpace(os.Getenv("DECOY_API_VERSION")); envVer != "" && (decoyAPIVersion == "" || decoyAPIVersion == defaultDecoyAPIVersion) {
		decoyAPIVersion = envVer
	}
	if decoyAPIVersion == "" {
		decoyAPIVersion = defaultDecoyAPIVersion
	}

	rawJitter := strings.TrimSpace(cfgCopy.LatencyJitterMs)
	if envJitter := strings.TrimSpace(os.Getenv("DECOY_LATENCY_JITTER_MS")); envJitter != "" && (rawJitter == "" || rawJitter == defaultLatencyJitterMs) {
		rawJitter = envJitter
	}
	latencyJitterMs := parseLatencyJitterMs(rawJitter)

	canaryEnabled := true
	if cfgCopy.CanaryEnabled != nil {
		canaryEnabled = *cfgCopy.CanaryEnabled
	} else if envVal, ok := parseBoolEnv("OUBLIETTE_CANARY_ENABLED"); ok {
		canaryEnabled = envVal
	}

	canarySecret := strings.TrimSpace(cfgCopy.CanarySecret)
	if canarySecret == "" {
		canarySecret = strings.TrimSpace(os.Getenv("OUBLIETTE_CANARY_SECRET"))
	}

	timeoutMs := cfgCopy.SandboxTimeoutMs
	if timeoutMs <= 0 {
		timeoutMs = defaultSandboxTimeoutMs
	}
	timeout := time.Duration(timeoutMs) * time.Millisecond

	rawPassThrough := cfgCopy.PassThroughPaths
	if rawPassThrough == nil {
		if envPaths := splitCommaList(os.Getenv("PASS_THROUGH_PATHS")); len(envPaths) > 0 {
			rawPassThrough = envPaths
		} else {
			rawPassThrough = defaultPassThroughPaths()
		}
	}
	mergedPassThrough := make([]string, 0, len(rawPassThrough)+len(cfgCopy.ExemptPaths))
	mergedPassThrough = append(mergedPassThrough, rawPassThrough...)
	mergedPassThrough = append(mergedPassThrough, cfgCopy.ExemptPaths...)
	passThroughPaths := normalizePathList(mergedPassThrough)

	rawLures := cfgCopy.LurePaths
	if rawLures == nil {
		if envLures := splitCommaList(os.Getenv("LURE_PATHS")); len(envLures) > 0 {
			rawLures = envLures
		} else {
			rawLures = defaultLurePaths()
		}
	}
	lurePaths := normalizePathList(rawLures)

	rawAuth401 := cfgCopy.Auth401Paths
	if rawAuth401 == nil {
		rawAuth401 = splitCommaList(os.Getenv("AUTH_401_PATHS"))
	}
	auth401Paths := normalizePathList(rawAuth401)

	rawProtected := cfgCopy.ProtectedPathPrefixes
	if rawProtected == nil {
		if envProtected := splitCommaList(os.Getenv("PROTECTED_PATH_PREFIXES")); len(envProtected) > 0 {
			rawProtected = envProtected
		} else {
			rawProtected = defaultProtectedPathPrefixes()
		}
	}
	protectedPrefixes := normalizePathList(rawProtected)

	shuntHTMLNav := cfgCopy.ShuntHTMLNavigation
	if !shuntHTMLNav {
		if envVal, ok := parseBoolEnv("SHUNT_HTML_NAVIGATION"); ok {
			shuntHTMLNav = envVal
		}
	}

	rawCrawlerCIDRs := cfgCopy.VerifiedCrawlerCIDRs
	if rawCrawlerCIDRs == nil {
		rawCrawlerCIDRs = splitCommaList(os.Getenv("VERIFIED_CRAWLER_CIDRS"))
	}
	crawlerNets := parseCIDRList(rawCrawlerCIDRs)

	rps := cfgCopy.EdgeMaxShuntRPS
	if rps <= 0 {
		if envRPS, err := strconv.Atoi(strings.TrimSpace(os.Getenv("EDGE_MAX_SHUNT_RPS"))); err == nil && envRPS > 0 {
			rps = envRPS
		} else {
			rps = defaultEdgeMaxShuntRPS
		}
	}

	tenantID := strings.TrimSpace(cfgCopy.TenantID)
	if tenantID == "" {
		tenantID = strings.TrimSpace(os.Getenv("SISU_TENANT_ID"))
	}
	if tenantID == "" {
		tenantID = initialKeys.TenantKey
	}

	ingestSecret := strings.TrimSpace(cfgCopy.IngestSecret)
	if ingestSecret == "" {
		ingestSecret = strings.TrimSpace(os.Getenv("SISU_INGEST_SECRET"))
	}

	originRaw := strings.TrimSpace(cfgCopy.OriginURL)
	if originRaw == "" {
		originRaw = strings.TrimSpace(os.Getenv("ORIGIN_URL"))
	}
	originHost := parseOriginHost(originRaw)

	// Architecture 1 Zero Trust: uppercase CF_ACCESS_CLIENT_ID & CF_ACCESS_CLIENT_SECRET only.
	cfAccessID := strings.TrimSpace(cfgCopy.CFAccessClientID)
	if cfAccessID == "" {
		cfAccessID = strings.TrimSpace(os.Getenv("CF_ACCESS_CLIENT_ID"))
	}
	cfAccessSecret := strings.TrimSpace(cfgCopy.CFAccessClientSecret)
	if cfAccessSecret == "" {
		cfAccessSecret = strings.TrimSpace(os.Getenv("CF_ACCESS_CLIENT_SECRET"))
	}

	sandboxRaw := strings.TrimSpace(cfgCopy.SandboxURL)
	if sandboxRaw == "" {
		sandboxRaw = strings.TrimSpace(os.Getenv("SANDBOX_URL"))
	}
	if sandboxRaw == "" {
		sandboxRaw = defaultSandboxURL
	}
	sandboxBaseURL := strings.TrimRight(sandboxRaw, "/")

	shunt := &OublietteShunt{
		next:                  next,
		name:                  name,
		config:                cfgCopy,
		mode:                  mode,
		decoyExecution:        decoyExec,
		schemaProfile:         schemaProfile,
		brandName:             brandName,
		telemetryDecoyStyle:   telemetryStyle,
		decoyAPIVersion:       decoyAPIVersion,
		latencyJitterMs:       latencyJitterMs,
		canaryEnabled:         canaryEnabled,
		canarySecret:          canarySecret,
		authorizedTokens:      initialKeys.AuthorizedTokens,
		passThroughPaths:      passThroughPaths,
		lurePaths:             lurePaths,
		auth401Paths:          auth401Paths,
		auth401OnExpired:      cfgCopy.Auth401OnExpired,
		protectedPathPrefixes: protectedPrefixes,
		shuntHTMLNavigation:   shuntHTMLNav,
		verifiedCrawlerNets:   crawlerNets,
		tenantKey:             initialKeys.TenantKey,
		tenantID:              tenantID,
		ingestSecret:          ingestSecret,
		cursorSecret:          initialKeys.CursorSecret,
		instanceCursorSecret:  instanceCursorSecret,
		sandboxBaseURL:        sandboxBaseURL,
		sandboxTimeout:        timeout,
		originHost:            originHost,
		cfAccessClientID:      cfAccessID,
		cfAccessClientSecret:  cfAccessSecret,
		shuntLimiter:          newTokenBucket(rps),
		warnedEvents:          make(map[string]bool),
	}

	if (cfAccessID != "") != (cfAccessSecret != "") {
		shunt.warnOnce("oubliette_incomplete_cf_access_pair", "Both CF_ACCESS_CLIENT_ID and CF_ACCESS_CLIENT_SECRET must be non-empty to attach Cloudflare Access headers to ORIGIN_URL.")
		shunt.cfAccessClientID = ""
		shunt.cfAccessClientSecret = ""
	}

	if shunt.mode == modeAPIClosed && len(shunt.authorizedTokens) == 0 {
		shunt.mode = modeShadowLogOnly
		shunt.warnOnce("oubliette_unconfigured_auth_tokens", "AUTHORIZED_TOKENS is empty while OUBLIETTE_MODE=api-closed; failing safe into shadow-log-only mode.")
	}

	if targetURL, err := url.Parse(sandboxBaseURL); err == nil && targetURL.Scheme != "" && targetURL.Host != "" {
		shunt.proxy = buildSandboxProxy(targetURL, timeout, func(req *http.Request) decoyOptions {
			keys := shunt.resolveKeysForRequest(req)
			return shunt.decoyOptionsForKeys(keys)
		})
	}

	if shunt.ingestSecret != "" && shunt.tenantID != "" && shunt.sandboxBaseURL != "" {
		shunt.telemetryCh = make(chan telemetryEvent, telemetryChannelCapacity)
		shunt.telemetryClient = &http.Client{Timeout: telemetryHTTPTimeout}
		go shunt.runTelemetryWorker()
	}

	return shunt, nil
}

func buildSandboxProxy(targetURL *url.URL, timeout time.Duration, optsForRequest func(*http.Request) decoyOptions) *httputil.ReverseProxy {
	proxy := httputil.NewSingleHostReverseProxy(targetURL)

	baseDirector := proxy.Director
	proxy.Director = func(req *http.Request) {
		originalHost := req.Host
		if req.Header.Get("X-Forwarded-Host") == "" && originalHost != "" {
			req.Header.Set("X-Forwarded-Host", originalHost)
		}
		baseDirector(req)
		req.Host = targetURL.Host
		req.Header.Del("X-Oubliette-Layer")
		stripSensitiveAuthHeaders(req.Header)
	}

	dialer := &net.Dialer{
		Timeout: timeout,
	}
	proxy.Transport = &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, addr)
		},
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		ExpectContinueTimeout: 1 * time.Second,
	}

	proxy.ModifyResponse = func(resp *http.Response) error {
		// Pass through both text/html and application/json (and text/plain) 200 OK
		// sandbox responses while stripping all X-Oubliette-* headers.
		stripOublietteHeaders(resp.Header)
		if resp.StatusCode != http.StatusOK {
			_ = resp.Body.Close()
			return errSandboxNon200
		}
		isPublicDir := resp.Request != nil && resp.Request.URL != nil &&
			(resp.Request.URL.Path == "/robots.txt" || resp.Request.URL.Path == "/lure")
		if !isPublicDir {
			page := 1
			var opts decoyOptions
			if optsForRequest != nil && resp.Request != nil {
				opts = optsForRequest(resp.Request)
			}
			if resp.Request != nil && resp.Request.URL != nil {
				cursorSecret := opts.CursorSecret
				if cursorSecret == "" {
					cursorSecret = defaultCursorSecret
				}
				if parsed, ok := decodeCursor(cursorSecret, resp.Request.URL.Query().Get("cursor")); ok {
					page = parsed.Page + 1
				}
			}
			reqPath := "/"
			if resp.Request != nil && resp.Request.URL != nil && resp.Request.URL.Path != "" {
				reqPath = resp.Request.URL.Path
			}
			noStore := isDashboardPath(reqPath) || strings.HasPrefix(reqPath, "/auth") || isExportDownloadRequest(resp.Request)
			seed := deterministicSeed(opts.TenantID, normalizePaginationPath(reqPath), page, currentDailyBucket())
			applyOperationalHeaders(resp.Header, page, seed, dailyAnchorEpoch(seed), nil, opts.DecoyAPIVersion, noStore)
		}
		return nil
	}

	proxy.ErrorHandler = func(rw http.ResponseWriter, req *http.Request, _ error) {
		opts := decoyOptions{
			CursorSecret:        defaultCursorSecret,
			SchemaProfile:       defaultSchemaProfile,
			TelemetryDecoyStyle: defaultTelemetryDecoyStyle,
			DecoyAPIVersion:     defaultDecoyAPIVersion,
			CanaryEnabled:       true,
			CanarySecret:        defaultCursorSecret,
		}
		if optsForRequest != nil {
			opts = optsForRequest(req)
		}
		if (req.Method == http.MethodGet || req.Method == http.MethodHead) && req.URL.Path == "/robots.txt" {
			writeRobotsResponse(rw, req.Method)
			return
		}
		if (req.Method == http.MethodGet || req.Method == http.MethodHead) && req.URL.Path == "/lure" {
			writeLureResponse(rw, req, opts)
			return
		}
		if isDashboardPath(req.URL.Path) || isTelemetryPath(req.URL.Path) ||
			normalizePaginationPath(req.URL.Path) == "/api/v1/export/records" ||
			normalizePaginationPath(req.URL.Path) == "/api/v1/records" {
			writeFallbackTrap(rw, req, opts)
			return
		}
		writeNeutralPaginatedFallback(rw, req, opts)
	}

	return proxy
}

// constantTimeSecretEquals hashes both inputs with SHA-256 and compares the
// fixed 32-byte digests with crypto/subtle.ConstantTimeCompare so length
// differences never short-circuit or leak timing information.
func constantTimeSecretEquals(provided, expected string) bool {
	if len(provided) == 0 || len(expected) == 0 {
		return false
	}
	providedDigest := sha256.Sum256([]byte(provided))
	expectedDigest := sha256.Sum256([]byte(expected))
	return subtle.ConstantTimeCompare(providedDigest[:], expectedDigest[:]) == 1
}

func verifyBearerTokenList(providedToken string, authorizedTokens []string) bool {
	if len(authorizedTokens) == 0 {
		return false
	}
	matched := false
	for _, tok := range authorizedTokens {
		if constantTimeSecretEquals(providedToken, tok) {
			matched = true
		}
	}
	return matched
}

// verifyBearerToken checks providedToken against every configured authorized
// token without early return so token list position never leaks timing info.
func (o *OublietteShunt) verifyBearerToken(providedToken string) bool {
	return verifyBearerTokenList(providedToken, o.authorizedTokens)
}

func (o *OublietteShunt) isLurePath(reqPath string) bool {
	return matchesPathList(reqPath, o.lurePaths) || matchesPathList(reqPath, alwaysLurePaths)
}

func isDashboardPath(reqPath string) bool {
	return matchesPathList(reqPath, dashboardPaths)
}

func isTelemetryPath(reqPath string) bool {
	return matchesPathList(reqPath, telemetryPaths)
}

func (o *OublietteShunt) isDecoyEligiblePath(reqPath string) bool {
	return o.isLurePath(reqPath) || isDashboardPath(reqPath) || isTelemetryPath(reqPath)
}

// stripOublietteHeaders strips all X-Oubliette-* headers (case-insensitive)
// and reports whether any were present.
func stripOublietteHeaders(h http.Header) bool {
	found := false
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	for _, k := range keys {
		if strings.HasPrefix(strings.ToLower(k), "x-oubliette-") {
			h.Del(k)
			found = true
		}
	}
	return found
}

func stripSensitiveAuthHeaders(h http.Header) {
	if h == nil {
		return
	}
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	for _, k := range keys {
		lower := strings.ToLower(k)
		if lower == "authorization" ||
			lower == "proxy-authorization" ||
			lower == "cookie" ||
			lower == "set-cookie" ||
			lower == "cf-access-jwt-assertion" ||
			strings.HasPrefix(lower, "cf-access-client-") {
			h.Del(k)
		}
	}
}

// egressSanitizingResponseWriter guarantees zero X-Oubliette-* headers ever
// leak on external egress responses across production, pass-through, 401, and shunted paths.
type egressSanitizingResponseWriter struct {
	rw             http.ResponseWriter
	wroteHeader    bool
	onOriginStatus func(statusCode int, hdr http.Header)
}

func (w *egressSanitizingResponseWriter) Header() http.Header {
	return w.rw.Header()
}

func (w *egressSanitizingResponseWriter) WriteHeader(statusCode int) {
	if !w.wroteHeader {
		if w.onOriginStatus != nil {
			w.onOriginStatus(statusCode, w.rw.Header())
		}
		stripOublietteHeaders(w.rw.Header())
		w.wroteHeader = true
	}
	w.rw.WriteHeader(statusCode)
}

func (w *egressSanitizingResponseWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		if w.onOriginStatus != nil {
			w.onOriginStatus(http.StatusOK, w.rw.Header())
		}
		stripOublietteHeaders(w.rw.Header())
		w.wroteHeader = true
	}
	return w.rw.Write(p)
}

func (w *egressSanitizingResponseWriter) Flush() {
	if f, ok := w.rw.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *egressSanitizingResponseWriter) Unwrap() http.ResponseWriter {
	return w.rw
}

func extractBearerToken(authHeader string) (string, bool) {
	if len(authHeader) < 7 {
		return "", false
	}
	if !strings.EqualFold(authHeader[:7], "Bearer ") {
		return "", false
	}
	token := strings.TrimSpace(authHeader[7:])
	if len(token) == 0 {
		return "", false
	}
	return token, true
}

func newFragmentUUID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "8b4e2f10-7c3a-4b9d-9e12-6a5c4d3e2f10"
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		sum := sha256.Sum256([]byte(strconv.FormatInt(time.Now().UTC().UnixNano(), 10)))
		for i := range b {
			b[i] = sum[i%len(sum)]
		}
	}
	return b
}

func randomUint32() uint32 {
	b := randomBytes(4)
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

func randomIntRange(minVal, maxVal int) int {
	if maxVal <= minVal {
		return minVal
	}
	span := uint32(maxVal - minVal + 1)
	return minVal + int(randomUint32()%span)
}

func randomInt64Range(minVal, maxVal int64) int64 {
	if maxVal <= minVal {
		return minVal
	}
	span := uint64(maxVal - minVal + 1)
	b := randomBytes(8)
	v := uint64(b[0])<<56 | uint64(b[1])<<48 | uint64(b[2])<<40 | uint64(b[3])<<32 |
		uint64(b[4])<<24 | uint64(b[5])<<16 | uint64(b[6])<<8 | uint64(b[7])
	return minVal + int64(v%span)
}

func randomHex(numBytes int) string {
	return hex.EncodeToString(randomBytes(numBytes))
}

const base62Alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

func formatTimestampISO(epoch int64) string {
	return time.Unix(epoch, 0).UTC().Format("2006-01-02T15:04:05Z")
}

func currentDailyBucket() string {
	return time.Now().UTC().Format("2006-01-02")
}

func deterministicSeed(tenantID, routeKey string, page int, dailyBucket string) [32]byte {
	return sha256.Sum256([]byte(tenantID + "|" + routeKey + "|" + strconv.Itoa(page) + "|" + dailyBucket))
}

func deterministicBase62(seed [32]byte, salt string, length int) string {
	if length <= 0 {
		return ""
	}
	var out strings.Builder
	out.Grow(length)
	counter := 0
	for out.Len() < length {
		h := sha256.Sum256([]byte(string(seed[:]) + "|" + salt + "|" + strconv.Itoa(counter)))
		for _, b := range h {
			if out.Len() >= length {
				break
			}
			out.WriteByte(base62Alphabet[int(b)%len(base62Alphabet)])
		}
		counter++
	}
	return out.String()
}

func deterministicIntRange(seed [32]byte, salt string, minVal, maxVal int) int {
	if maxVal <= minVal {
		return minVal
	}
	h := sha256.Sum256([]byte(string(seed[:]) + "|" + salt))
	v := uint32(h[0])<<24 | uint32(h[1])<<16 | uint32(h[2])<<8 | uint32(h[3])
	return minVal + int(v%uint32(maxVal-minVal+1))
}

func deterministicHex(seed [32]byte, salt string, numBytes int) string {
	var out strings.Builder
	out.Grow(numBytes * 2)
	counter := 0
	for out.Len() < numBytes*2 {
		h := sha256.Sum256([]byte(string(seed[:]) + "|" + salt + "|" + strconv.Itoa(counter)))
		out.WriteString(hex.EncodeToString(h[:]))
		counter++
	}
	return out.String()[:numBytes*2]
}

func dailyAnchorEpoch(seed [32]byte) int64 {
	now := time.Now().UTC()
	dayStart := time.Date(now.Year(), now.Month(), now.Day(), 14, 0, 0, 0, time.UTC)
	offset := int64(deterministicIntRange(seed, "anchor", 60, 7200))
	return dayStart.Unix() - offset
}

func isExportDownloadRequest(req *http.Request) bool {
	if req == nil || req.URL == nil {
		return false
	}
	if normalizePaginationPath(req.URL.Path) != "/api/v1/export/records" {
		return false
	}
	q := req.URL.Query()
	return strings.TrimSpace(q.Get("part")) != "" || strings.TrimSpace(q.Get("cursor")) != ""
}

func applyLatencyJitter(opts decoyOptions, seed [32]byte) {
	if opts.LatencyJitterMs <= 0 {
		return
	}
	ms := deterministicIntRange(seed, "jitter", 1, opts.LatencyJitterMs)
	if ms > 0 {
		time.Sleep(time.Duration(ms) * time.Millisecond)
	}
}

func deriveCanaryKey(secret string) []byte {
	sum := sha256.Sum256([]byte(canaryDomainPrefix + secret))
	return sum[:]
}

func computeCanaryTag(key []byte, prefix, tenantID, nonceHex string) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(prefix))
	mac.Write([]byte("|"))
	mac.Write([]byte(tenantID))
	mac.Write([]byte("|"))
	mac.Write([]byte(nonceHex))
	return hex.EncodeToString(mac.Sum(nil)[:8])
}

func generateDeterministicCanaryToken(secret, tenantID, prefix, seed string) string {
	if secret == "" {
		return ""
	}
	switch prefix {
	case canaryPrefixAcctRef, canaryPrefixTraceCode, canaryPrefixRefID, canaryPrefixExtRef:
	default:
		prefix = canaryPrefixRefID
	}
	nonceSum := sha256.Sum256([]byte("nonce:" + prefix + ":" + seed))
	nonceHex := hex.EncodeToString(nonceSum[:4])
	key := deriveCanaryKey(secret)
	tagHex := computeCanaryTag(key, prefix, tenantID, nonceHex)
	return prefix + nonceHex + tagHex
}

func isLowerHex(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func isAlphaNumOrUnderscore(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
}

func isTokenBoundary(text string, start, end int) bool {
	if start > 0 && isAlphaNumOrUnderscore(text[start-1]) {
		return false
	}
	if end < len(text) && isAlphaNumOrUnderscore(text[end]) {
		return false
	}
	return true
}

// VerifyCanary scans text for format-valid synthetic provenance IDs (acct_ref / trace_code)
// and returns all tokens whose HMAC-SHA256 tag verifies against secret and tenantID.
func VerifyCanary(secret, tenantID, text string) []string {
	if secret == "" || text == "" {
		return nil
	}
	key := deriveCanaryKey(secret)
	seen := make(map[string]struct{})
	var matches []string
	prefixes := []string{canaryPrefixAcctRef, canaryPrefixTraceCode, canaryPrefixRefID, canaryPrefixExtRef}
	const tokenBodyLen = 24

	for _, prefix := range prefixes {
		offset := 0
		for offset < len(text) {
			idx := strings.Index(text[offset:], prefix)
			if idx < 0 {
				break
			}
			start := offset + idx
			end := start + len(prefix) + tokenBodyLen
			if end <= len(text) && isTokenBoundary(text, start, end) {
				body := text[start+len(prefix) : end]
				if isLowerHex(body) {
					nonceHex := body[:8]
					tagHex := body[8:]
					expectedTag := computeCanaryTag(key, prefix, tenantID, nonceHex)
					if subtle.ConstantTimeCompare([]byte(tagHex), []byte(expectedTag)) == 1 {
						tok := text[start:end]
						if _, exists := seen[tok]; !exists {
							seen[tok] = struct{}{}
							matches = append(matches, tok)
						}
					}
				}
			}
			offset = start + len(prefix)
		}
	}
	return matches
}

func computeCompactCursorTag(secret string, page int, epoch int64) string {
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(fmt.Sprintf("%d|%d", page, epoch)))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil)[:cursorHMACLen])
}

// encodeCursor signs and encodes sticky cursor state as compact base64url JSON:
// base64url({"p": <page>, "t": <epoch>, "s": <8-byte-hmac-tag>}).
func encodeCursor(secret string, state cursorState) string {
	if secret == "" {
		secret = defaultCursorSecret
	}
	if state.Page < 1 {
		state.Page = 1
	}
	if state.Epoch <= 0 {
		state.Epoch = time.Now().UTC().Unix()
	}
	payload := compactCursorPayload{
		P: state.Page,
		T: state.Epoch,
		S: computeCompactCursorTag(secret, state.Page, state.Epoch),
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(raw)
}

// decodeCursor verifies an incoming compact base64url cursor token with constant-time
// HMAC-SHA256 verification and returns the decoded cursorState. Returns (zero, false)
// if missing, malformed, or forged.
func decodeCursor(secret, rawCursor string) (cursorState, bool) {
	trimmed := strings.TrimSpace(rawCursor)
	if trimmed == "" {
		return cursorState{}, false
	}
	if secret == "" {
		secret = defaultCursorSecret
	}

	decoded, err := base64.RawURLEncoding.DecodeString(trimmed)
	if err != nil || len(decoded) == 0 {
		return cursorState{}, false
	}

	var payload compactCursorPayload
	if err := json.Unmarshal(decoded, &payload); err != nil {
		return cursorState{}, false
	}
	if payload.P < 1 || payload.T <= 0 || payload.S == "" {
		return cursorState{}, false
	}

	expectedTag := computeCompactCursorTag(secret, payload.P, payload.T)
	if subtle.ConstantTimeCompare([]byte(payload.S), []byte(expectedTag)) != 1 {
		return cursorState{}, false
	}

	return cursorState{
		Page:  payload.P,
		Epoch: payload.T,
	}, true
}

func buildContinuationURL(reqPath, cursor, nextFragmentID string) string {
	if reqPath == "" {
		reqPath = "/"
	}
	if reqPath == "/api/v1/keys/fragment" || strings.HasPrefix(reqPath, "/api/v1/keys/fragment/") {
		return fmt.Sprintf("/api/v1/keys/fragment/%s?cursor=%s", nextFragmentID, cursor)
	}
	if reqPath == "/" {
		return fmt.Sprintf("/api/v1/records?cursor=%s", cursor)
	}
	clean := strings.TrimRight(reqPath, "/")
	if clean == "" {
		clean = "/api/v1/records"
	}
	return fmt.Sprintf("%s?cursor=%s", clean, cursor)
}

func resolveCursorState(req *http.Request, opts decoyOptions, isTelemetry bool) (reqPath, region string, state cursorState, nextCursor, nextURL string, seed [32]byte) {
	reqPath = "/"
	var incomingCursor string
	if req != nil && req.URL != nil {
		if req.URL.Path != "" {
			reqPath = req.URL.Path
		}
		incomingCursor = req.URL.Query().Get("cursor")
	}

	region = resolveHostRegion(extractEffectiveHost(req))
	cleanPath := normalizePaginationPath(reqPath)
	dailyBucket := currentDailyBucket()

	if parsed, ok := decodeCursor(opts.CursorSecret, incomingCursor); ok {
		state = parsed
		state.Page++
		seed = deterministicSeed(opts.TenantID, cleanPath, state.Page, dailyBucket)
		stepSec := int64(deterministicIntRange(seed, "step", 120, 419))
		if isTelemetry {
			state.Epoch += stepSec
		} else {
			if state.Epoch > stepSec {
				state.Epoch -= stepSec
			} else {
				state.Epoch = 1
			}
		}
	} else {
		seed = deterministicSeed(opts.TenantID, cleanPath, 1, dailyBucket)
		state = cursorState{
			Page:  1,
			Epoch: dailyAnchorEpoch(seed),
		}
	}

	nextCursor = encodeCursor(opts.CursorSecret, state)
	fragID := deterministicBase62(seed, "frag", 12)
	nextURL = buildContinuationURL(reqPath, nextCursor, fragID)
	return reqPath, region, state, nextCursor, nextURL, seed
}

func normalizePaginationPath(reqPath string) string {
	clean := strings.TrimRight(strings.Split(reqPath, "?")[0], "/")
	if clean == "" || clean == "/" {
		return "/api/v1/records"
	}
	if clean == "/api/v1/keys/fragment" || strings.HasPrefix(clean, "/api/v1/keys/fragment/") {
		return "/api/v1/keys/fragment"
	}
	return clean
}

// pageItemCount deterministically computes a realistic batch size in {3, 4, 5}
// for a given seed so pagination counts remain consistent across repeat hits
// while varying across pages and routes.
func pageItemCount(seed [32]byte) int {
	return 3 + int(seed[0]%3)
}

// pageStartOffset sums pageItemCount for all preceding pages (capped at 500
// hashed pages, plus 4 items per page beyond 500) to produce strictly contiguous
// 1-based item sequences across cursor hops.
func pageStartOffset(tenantID, cleanPath, dailyBucket string, page int) int {
	offset := 0
	for p := 1; p < page && p <= 500; p++ {
		s := deterministicSeed(tenantID, cleanPath, p, dailyBucket)
		offset += pageItemCount(s)
	}
	if page > 501 {
		offset += (page - 501) * 4
	}
	return offset
}

func buildRecordListItems(seed [32]byte, state cursorState, region, pathSlug, cleanPath, dailyBucket string, opts decoyOptions, itemCount int) []recordListItem {
	statuses := []string{"settled", "posted", "reconciled", "pending_review"}
	currencies := []string{"USD", "GBP", "EUR"}
	records := make([]recordListItem, 0, itemCount)
	itemEpoch := state.Epoch

	for i := 0; i < itemCount; i++ {
		itemSalt := fmt.Sprintf("item:%d", i)
		step := int64(deterministicIntRange(seed, itemSalt+":ts", 11, 79))
		if itemEpoch > step {
			itemEpoch -= step
		} else {
			itemEpoch = 1
		}
		cat := pathSlug
		if cat == "records" || cat == "" {
			cat = decoyCategories[deterministicIntRange(seed, itemSalt+":cat", 0, len(decoyCategories)-1)]
		}
		// Non-round amounts (never multiples of 100)
		baseAmt := deterministicIntRange(seed, itemSalt+":amt", 1420, 98450)
		if baseAmt%100 == 0 {
			baseAmt += 37
		} else if baseAmt%10 == 0 {
			baseAmt += 3
		}
		var refID string
		if opts.CanaryEnabled && i == 0 {
			canarySeed := fmt.Sprintf("%s|%s|%d|%s|%d", opts.TenantID, cleanPath, state.Page, dailyBucket, i)
			refID = generateDeterministicCanaryToken(opts.CanarySecret, opts.TenantID, canaryPrefixRefID, canarySeed)
		}
		records = append(records, recordListItem{
			ID:          "rec_" + deterministicBase62(seed, itemSalt+":id", 10),
			Object:      "record",
			ReferenceID: refID,
			Category:    cat,
			Region:      region,
			Status:      statuses[deterministicIntRange(seed, itemSalt+":st", 0, len(statuses)-1)],
			AmountMinor: int64(baseAmt),
			Currency:    currencies[deterministicIntRange(seed, itemSalt+":cur", 0, len(currencies)-1)],
			CreatedAt:   formatTimestampISO(itemEpoch),
			UpdatedAt:   formatTimestampISO(itemEpoch + int64(deterministicIntRange(seed, itemSalt+":upd", 5, 45))),
			Checksum:    "sha256:" + deterministicHex(seed, itemSalt+":chk", 8),
		})
	}
	return records
}

func buildPolymorphicDecoyPayload(req *http.Request, opts decoyOptions) (any, cursorState, [32]byte) {
	reqPath, region, state, nextCursor, nextURL, seed := resolveCursorState(req, opts, false)
	cleanPath := normalizePaginationPath(reqPath)
	dailyBucket := currentDailyBucket()
	pageTsStr := formatTimestampISO(state.Epoch)
	pathSlug := extractPathSlug(reqPath)
	codePrefix := strings.ToUpper(strings.ReplaceAll(pathSlug, "-", ""))
	if len(codePrefix) > 4 {
		codePrefix = codePrefix[:4]
	}
	if codePrefix == "" {
		codePrefix = "AP"
	}
	apiVersion := opts.DecoyAPIVersion
	if apiVersion == "" {
		apiVersion = defaultDecoyAPIVersion
	}

	// Differentiate /api/v1/export/records: manifest vs batch-chunk download
	if cleanPath == "/api/v1/export/records" {
		exportSeed := deterministicSeed(opts.TenantID, cleanPath, 1, dailyBucket)
		exportID := "exp_" + deterministicBase62(exportSeed, "expid", 10)
		if isExportDownloadRequest(req) {
			part := state.Page
			if req != nil && req.URL != nil {
				if pRaw := strings.TrimSpace(req.URL.Query().Get("part")); pRaw != "" {
					if parsedPart, err := strconv.Atoi(pRaw); err == nil && parsedPart > 0 {
						part = parsedPart
					}
				}
			}
			itemCount := pageItemCount(seed)
			records := buildRecordListItems(seed, state, region, "records", cleanPath, dailyBucket, opts, itemCount)
			var extRef string
			if opts.CanaryEnabled {
				canarySeed := fmt.Sprintf("%s|%s|%d|%s|chunk", opts.TenantID, cleanPath, state.Page, dailyBucket)
				extRef = generateDeterministicCanaryToken(opts.CanarySecret, opts.TenantID, canaryPrefixExtRef, canarySeed)
			}
			return exportChunkPayload{
				ID:               exportID,
				Object:           "export_chunk",
				Part:             part,
				Format:           "jsonl",
				Data:             records,
				HasMore:          true,
				NextCursor:       nextCursor,
				NextURL:          fmt.Sprintf("/api/v1/export/records?part=%d&cursor=%s", part+1, nextCursor),
				RequestTimestamp: pageTsStr,
				APIVersion:       apiVersion,
				ExternalRef:      extRef,
			}, state, seed
		}

		createdEpoch := dailyAnchorEpoch(exportSeed) - 42
		completedEpoch := createdEpoch + 37
		expiresEpoch := completedEpoch + 86400
		var refID string
		if opts.CanaryEnabled {
			canarySeed := fmt.Sprintf("%s|%s|manifest|%s", opts.TenantID, cleanPath, dailyBucket)
			refID = generateDeterministicCanaryToken(opts.CanarySecret, opts.TenantID, canaryPrefixRefID, canarySeed)
		}
		return exportJobManifestPayload{
			ID:             exportID,
			Object:         "export_job",
			Format:         "jsonl",
			Status:         "completed",
			RowCount:       deterministicIntRange(exportSeed, "rows", 12413, 28947),
			ByteSize:       int64(deterministicIntRange(exportSeed, "bytes", 3841209, 9418273)),
			CreatedAt:      formatTimestampISO(createdEpoch),
			CompletedAt:    formatTimestampISO(completedEpoch),
			ExpiresAt:      formatTimestampISO(expiresEpoch),
			ChecksumSHA256: deterministicHex(exportSeed, "sha256", 32),
			DownloadURL:    fmt.Sprintf("/api/v1/export/records?part=1&cursor=%s", nextCursor),
			ReferenceID:    refID,
			APIVersion:     apiVersion,
		}, state, exportSeed
	}

	itemCount := pageItemCount(seed)
	startOffset := pageStartOffset(opts.TenantID, cleanPath, dailyBucket, state.Page)
	itemEpoch := state.Epoch

	switch parseSchemaProfile(opts.SchemaProfile) {
	case schemaProfileCatalog:
		items := make([]catalogItem, 0, itemCount)
		for i := 0; i < itemCount; i++ {
			itemSalt := fmt.Sprintf("cat:%d", i)
			step := int64(deterministicIntRange(seed, itemSalt+":ts", 11, 79))
			if itemEpoch > step {
				itemEpoch -= step
			} else {
				itemEpoch = 1
			}
			seq := startOffset + i + 1
			cat := pathSlug
			if cat == "records" || cat == "" {
				cat = decoyCategories[deterministicIntRange(seed, itemSalt+":cat", 0, len(decoyCategories)-1)]
			}
			price := deterministicIntRange(seed, itemSalt+":price", 1543, 49487)
			if price%100 == 0 {
				price += 29
			}
			items = append(items, catalogItem{
				ID:             "cat_" + deterministicBase62(seed, itemSalt+":id", 10),
				SKU:            fmt.Sprintf("SKU-%s-%03d", codePrefix, seq),
				Title:          catalogTitles[(seq-1)%len(catalogTitles)],
				Category:       cat,
				Region:         region,
				UnitPriceMinor: int64(price),
				Currency:       "GBP",
				InStock:        seq%5 != 0,
				CreatedAt:      formatTimestampISO(itemEpoch),
				UpdatedAt:      formatTimestampISO(itemEpoch + 12),
			})
		}
		var refID string
		if opts.CanaryEnabled {
			canarySeed := fmt.Sprintf("%s|%s|%d|%s|cat", opts.TenantID, cleanPath, state.Page, dailyBucket)
			refID = generateDeterministicCanaryToken(opts.CanarySecret, opts.TenantID, canaryPrefixRefID, canarySeed)
		}
		return catalogPayload{
			Object:           "list",
			RequestID:        "req_" + deterministicBase62(seed, "reqid", 12),
			Region:           region,
			RequestTimestamp: pageTsStr,
			APIVersion:       apiVersion,
			ReferenceID:      refID,
			Items:            items,
			Limit:            len(items),
			HasMore:          true,
			NextCursor:       nextCursor,
			NextURL:          nextURL,
		}, state, seed

	case schemaProfileLedger:
		entries := make([]ledgerEntryItem, 0, itemCount)
		statuses := []string{"posted", "settled", "reconciled"}
		for i := 0; i < itemCount; i++ {
			itemSalt := fmt.Sprintf("led:%d", i)
			step := int64(deterministicIntRange(seed, itemSalt+":ts", 11, 79))
			if itemEpoch > step {
				itemEpoch -= step
			} else {
				itemEpoch = 1
			}
			seq := startOffset + i + 1
			amt := deterministicIntRange(seed, itemSalt+":amt", 2541, 124987)
			if amt%100 == 0 {
				amt += 43
			}
			entries = append(entries, ledgerEntryItem{
				EntryID:     "led_" + deterministicBase62(seed, itemSalt+":id", 10),
				AccountCode: fmt.Sprintf("%s-%04d", codePrefix, 1000+seq),
				Direction:   ledgerDirections[i%len(ledgerDirections)],
				AmountMinor: int64(amt),
				Currency:    "GBP",
				Status:      statuses[i%len(statuses)],
				CreatedAt:   formatTimestampISO(itemEpoch),
				PostedAt:    formatTimestampISO(itemEpoch + 8),
				Reference:   "ref_" + deterministicBase62(seed, itemSalt+":ref", 10),
			})
		}
		var extRef string
		if opts.CanaryEnabled {
			canarySeed := fmt.Sprintf("%s|%s|%d|%s|led", opts.TenantID, cleanPath, state.Page, dailyBucket)
			extRef = generateDeterministicCanaryToken(opts.CanarySecret, opts.TenantID, canaryPrefixExtRef, canarySeed)
		}
		return ledgerPayload{
			Object:           "list",
			RequestID:        "req_" + deterministicBase62(seed, "reqid", 12),
			Region:           region,
			RequestTimestamp: pageTsStr,
			APIVersion:       apiVersion,
			ExternalRef:      extRef,
			Entries:          entries,
			Limit:            len(entries),
			HasMore:          true,
			NextCursor:       nextCursor,
			NextURL:          nextURL,
		}, state, seed

	case schemaProfileMetrics:
		optsMetrics := opts
		optsMetrics.TelemetryDecoyStyle = telemetryStyleMetricsStub
		payload, st, mSeed := buildTelemetryDecoyPayload(req, optsMetrics)
		return payload, st, mSeed
	}

	// Default / generic-api & /api/v1/records: realistic paginated list envelope
	records := buildRecordListItems(seed, state, region, pathSlug, cleanPath, dailyBucket, opts, itemCount)
	var traceCode string
	if opts.CanaryEnabled {
		canarySeed := fmt.Sprintf("%s|%s|%d|%s|list", opts.TenantID, cleanPath, state.Page, dailyBucket)
		traceCode = generateDeterministicCanaryToken(opts.CanarySecret, opts.TenantID, canaryPrefixTraceCode, canarySeed)
	}
	return recordsListPayload{
		Object:           "list",
		Data:             records,
		HasMore:          true,
		NextCursor:       nextCursor,
		NextURL:          nextURL,
		Limit:            len(records),
		RequestTimestamp: pageTsStr,
		APIVersion:       apiVersion,
		Region:           region,
		TraceCode:        traceCode,
	}, state, seed
}

func buildTelemetryDecoyPayload(req *http.Request, opts decoyOptions) (any, cursorState, [32]byte) {
	reqPath, region, state, nextCursor, nextURL, seed := resolveCursorState(req, opts, true)
	checkedAt := formatTimestampISO(state.Epoch)
	brand := resolveBrandName(opts.BrandName, extractEffectiveHost(req))
	serviceName := resolveServiceSlug(brand)
	apiVersion := opts.DecoyAPIVersion
	if apiVersion == "" {
		apiVersion = defaultDecoyAPIVersion
	}

	var traceCode string
	if opts.CanaryEnabled {
		canarySeed := fmt.Sprintf("%s|%s|%d|%s|tel", opts.TenantID, normalizePaginationPath(reqPath), state.Page, currentDailyBucket())
		traceCode = generateDeterministicCanaryToken(opts.CanarySecret, opts.TenantID, canaryPrefixTraceCode, canarySeed)
	}

	switch parseTelemetryDecoyStyle(opts.TelemetryDecoyStyle) {
	case telemetryStyleAuthShell:
		return telemetryAuthShellPayload{
			Service:    serviceName,
			Status:     "auth_required",
			AuthMode:   "sso",
			LoginURL:   "/dashboard",
			Region:     region,
			APIVersion: apiVersion,
			CheckedAt:  checkedAt,
			TraceCode:  traceCode,
		}, state, seed

	case telemetryStyleMetricsStub:
		selfURL := reqPath
		if req != nil && req.URL != nil && req.URL.RawQuery != "" {
			selfURL = reqPath + "?" + req.URL.RawQuery
		}
		baseP50 := float64(110+deterministicIntRange(seed, "p50", 0, 65)) / 10.0
		baseP95 := float64(260+deterministicIntRange(seed, "p95", 0, 120)) / 10.0
		baseP99 := float64(450+deterministicIntRange(seed, "p99", 0, 190)) / 10.0
		poolPct := 38 + deterministicIntRange(seed, "pool", 0, 34)
		cacheHitTenth := 915 + deterministicIntRange(seed, "cache", 0, 72)

		return telemetryDecoyPayload{
			Status:        "operational",
			Service:       serviceName,
			Region:        region,
			APIVersion:    apiVersion,
			WindowSeconds: 300,
			CheckedAt:     checkedAt,
			TraceCode:     traceCode,
			Series: []telemetrySeriesPoint{
				{
					Metric:  "edge_request_duration_ms",
					Unit:    "ms",
					P50:     baseP50,
					P95:     baseP95,
					P99:     baseP99,
					Samples: deterministicIntRange(seed, "s1", 950, 2600),
				},
				{
					Metric:  "upstream_pool_utilisation",
					Unit:    "ratio",
					P50:     float64(poolPct) / 100.0,
					P95:     float64(poolPct+11) / 100.0,
					P99:     float64(poolPct+17) / 100.0,
					Samples: deterministicIntRange(seed, "s2", 480, 1400),
				},
				{
					Metric:  "cache_hit_ratio",
					Unit:    "percent",
					P50:     float64(cacheHitTenth) / 10.0,
					P95:     float64(cacheHitTenth) / 10.0,
					P99:     float64(cacheHitTenth) / 10.0,
					Samples: deterministicIntRange(seed, "s3", 950, 2600),
				},
			},
			NextCursor: nextCursor,
			Links: telemetryLinks{
				Self: selfURL,
				Next: nextURL,
			},
		}, state, seed

	default:
		return telemetryStatusSummaryPayload{
			Service:    serviceName,
			Status:     "operational",
			Region:     region,
			APIVersion: apiVersion,
			UptimePct:  99.98,
			Build:      defaultBuildTag,
			CheckedAt:  checkedAt,
			TraceCode:  traceCode,
		}, state, seed
	}
}

func buildDashboardDecoyHTML(req *http.Request, opts decoyOptions) (string, cursorState, [32]byte) {
	_, region, state, nextCursor, _, seed := resolveCursorState(req, opts, false)
	brand := resolveBrandName(opts.BrandName, extractEffectiveHost(req))
	csrfToken := deterministicHex(seed, "csrf:"+extractEffectiveHost(req), 16)
	traceInput := ""
	if opts.CanaryEnabled {
		canarySeed := fmt.Sprintf("%s|/dashboard|%d|%s", opts.TenantID, state.Page, currentDailyBucket())
		if traceCode := generateDeterministicCanaryToken(opts.CanarySecret, opts.TenantID, canaryPrefixTraceCode, canarySeed); traceCode != "" {
			traceInput = fmt.Sprintf("\n      <input type=\"hidden\" name=\"trace_code\" value=\"%s\">", traceCode)
		}
	}
	return fmt.Sprintf(dashboardHTMLTemplate, brand, region, brand, csrfToken, nextCursor, traceInput, region), state, seed
}

func writeRobotsResponse(rw http.ResponseWriter, method string) {
	stripOublietteHeaders(rw.Header())
	rw.Header().Set("Content-Type", "text/plain; charset=utf-8")
	rw.Header().Set("Cache-Control", "public, max-age=300")
	rw.WriteHeader(http.StatusOK)
	if method != http.MethodHead {
		_, _ = rw.Write([]byte(robotsTxtPayload))
	}
}

func writeLureResponse(rw http.ResponseWriter, req *http.Request, opts decoyOptions) {
	method := http.MethodGet
	if req != nil {
		method = req.Method
	}
	brand := resolveBrandName(opts.BrandName, extractEffectiveHost(req))
	body := fmt.Sprintf(lureHTMLTemplate, brand, brand)
	stripOublietteHeaders(rw.Header())
	rw.Header().Set("Content-Type", "text/html; charset=utf-8")
	rw.Header().Set("Cache-Control", "public, max-age=300")
	rw.WriteHeader(http.StatusOK)
	if method != http.MethodHead {
		_, _ = rw.Write([]byte(body))
	}
}

func writeUnauthorized(rw http.ResponseWriter) {
	stripOublietteHeaders(rw.Header())
	rw.Header().Set("WWW-Authenticate", wwwAuthenticateHeaderValue)
	rw.Header().Set("Content-Type", "application/json; charset=utf-8")
	rw.Header().Set("Cache-Control", "no-store")
	rw.WriteHeader(http.StatusUnauthorized)
	_, _ = rw.Write([]byte(unauthorizedJSONPayload))
}

func writeFallbackTrap(rw http.ResponseWriter, req *http.Request, opts decoyOptions) {
	reqPath := "/"
	method := http.MethodGet
	if req != nil {
		method = req.Method
		if req.URL != nil && req.URL.Path != "" {
			reqPath = req.URL.Path
		}
	}

	stripOublietteHeaders(rw.Header())

	if isDashboardPath(reqPath) {
		bodyStr, state, seed := buildDashboardDecoyHTML(req, opts)
		bodyBytes := []byte(bodyStr)
		applyLatencyJitter(opts, seed)
		applyOperationalHeaders(rw.Header(), state.Page, seed, state.Epoch, bodyBytes, opts.DecoyAPIVersion, true)
		rw.Header().Set("Content-Type", "text/html; charset=utf-8")
		rw.Header().Set("X-Frame-Options", "DENY")
		rw.Header().Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'self'")
		rw.Header().Set("Referrer-Policy", "no-referrer")
		rw.WriteHeader(http.StatusOK)
		if method != http.MethodHead {
			_, _ = rw.Write(bodyBytes)
		}
		return
	}

	if isTelemetryPath(reqPath) {
		payload, state, seed := buildTelemetryDecoyPayload(req, opts)
		encoded, err := json.Marshal(payload)
		if err != nil {
			encoded = []byte(`{"service":"api-gateway","status":"operational","region":"us-east-1","api_version":"2026-04-01","uptime_pct":99.98}`)
		}
		applyLatencyJitter(opts, seed)
		applyOperationalHeaders(rw.Header(), state.Page, seed, state.Epoch, encoded, opts.DecoyAPIVersion, false)
		rw.Header().Set("Content-Type", "application/json; charset=utf-8")
		rw.WriteHeader(http.StatusOK)
		if method != http.MethodHead {
			_, _ = rw.Write(encoded)
		}
		return
	}

	payload, state, seed := buildPolymorphicDecoyPayload(req, opts)
	encoded, err := json.Marshal(payload)
	if err != nil {
		encoded = []byte(`{"object":"list","data":[],"has_more":false}`)
	}
	noStore := strings.HasPrefix(reqPath, "/auth") || isExportDownloadRequest(req)
	applyLatencyJitter(opts, seed)
	applyOperationalHeaders(rw.Header(), state.Page, seed, state.Epoch, encoded, opts.DecoyAPIVersion, noStore)
	rw.Header().Set("Content-Type", "application/json; charset=utf-8")
	rw.WriteHeader(http.StatusOK)
	if method != http.MethodHead {
		_, _ = rw.Write(encoded)
	}
}

func writeNeutralPaginatedFallback(rw http.ResponseWriter, req *http.Request, opts decoyOptions) {
	method := http.MethodGet
	if req != nil {
		method = req.Method
	}
	_, _, state, nextCursor, _, seed := resolveCursorState(req, opts, false)
	apiVersion := opts.DecoyAPIVersion
	if apiVersion == "" {
		apiVersion = defaultDecoyAPIVersion
	}

	type neutralPayload struct {
		Object           string `json:"object"`
		Data             []any  `json:"data"`
		HasMore          bool   `json:"has_more"`
		NextCursor       string `json:"next_cursor"`
		Limit            int    `json:"limit"`
		RequestTimestamp string `json:"request_timestamp"`
		APIVersion       string `json:"api_version"`
	}
	encoded, err := json.Marshal(neutralPayload{
		Object:           "list",
		Data:             []any{},
		HasMore:          false,
		NextCursor:       nextCursor,
		Limit:            0,
		RequestTimestamp: formatTimestampISO(state.Epoch),
		APIVersion:       apiVersion,
	})
	if err != nil {
		encoded = []byte(`{"object":"list","data":[],"has_more":false}`)
	}

	stripOublietteHeaders(rw.Header())
	applyLatencyJitter(opts, seed)
	applyOperationalHeaders(rw.Header(), state.Page, seed, state.Epoch, encoded, apiVersion, false)
	rw.Header().Set("Content-Type", "application/json; charset=utf-8")
	rw.WriteHeader(http.StatusOK)
	if method != http.MethodHead {
		_, _ = rw.Write(encoded)
	}
}

func writeRateLimited(rw http.ResponseWriter) {
	stripOublietteHeaders(rw.Header())
	rw.Header().Set("Retry-After", "1")
	rw.Header().Set("Content-Type", "application/json; charset=utf-8")
	rw.Header().Set("Cache-Control", "no-store")
	rw.WriteHeader(http.StatusTooManyRequests)
	_, _ = rw.Write([]byte(`{"error":"rate_limit_exceeded"}`))
}

func (o *OublietteShunt) resolveKeysForRequest(req *http.Request) oublietteKeys {
	return resolveOublietteKeys(o.config, extractEffectiveHost(req), o.instanceCursorSecret)
}

func (o *OublietteShunt) effectiveCanarySecret(keys oublietteKeys) string {
	if o != nil && o.canarySecret != "" {
		return o.canarySecret
	}
	if keys.CursorSecret != "" {
		return keys.CursorSecret
	}
	return defaultCursorSecret
}

func (o *OublietteShunt) decoyOptionsForKeys(keys oublietteKeys) decoyOptions {
	profile := defaultSchemaProfile
	brandName := ""
	telemetryStyle := defaultTelemetryDecoyStyle
	decoyAPIVersion := defaultDecoyAPIVersion
	latencyJitterMs := 0
	canaryEnabled := true
	tenantID := keys.TenantKey
	if o != nil {
		profile = o.schemaProfile
		brandName = o.brandName
		telemetryStyle = o.telemetryDecoyStyle
		decoyAPIVersion = o.decoyAPIVersion
		latencyJitterMs = o.latencyJitterMs
		canaryEnabled = o.canaryEnabled
		if o.tenantID != "" {
			tenantID = o.tenantID
		}
	}
	return decoyOptions{
		CursorSecret:        keys.CursorSecret,
		SchemaProfile:       profile,
		BrandName:           brandName,
		TelemetryDecoyStyle: telemetryStyle,
		DecoyAPIVersion:     decoyAPIVersion,
		LatencyJitterMs:     latencyJitterMs,
		CanaryEnabled:       canaryEnabled,
		CanarySecret:        o.effectiveCanarySecret(keys),
		TenantID:            tenantID,
	}
}

func (o *OublietteShunt) warnOnce(eventName, message string) {
	o.warnOnceMu.Lock()
	if o.warnedEvents == nil {
		o.warnedEvents = make(map[string]bool)
	}
	if o.warnedEvents[eventName] {
		o.warnOnceMu.Unlock()
		return
	}
	o.warnedEvents[eventName] = true
	o.warnOnceMu.Unlock()

	payload, err := json.Marshal(map[string]string{
		"event":   eventName,
		"level":   "warning",
		"plugin":  pluginHeaderValue,
		"version": pluginVersion,
		"warning": message,
	})
	if err == nil {
		log.Printf("%s", payload)
	}
}

func (o *OublietteShunt) attachOriginAccessHeaders(req *http.Request) {
	if req == nil || o.cfAccessClientID == "" || o.cfAccessClientSecret == "" || o.originHost == "" {
		return
	}
	if hostMatchesOrigin(extractEffectiveHost(req), o.originHost) {
		req.Header.Set("CF-Access-Client-Id", o.cfAccessClientID)
		req.Header.Set("CF-Access-Client-Secret", o.cfAccessClientSecret)
	}
}

func (o *OublietteShunt) checkOriginAccessStatus(statusCode int, hdr http.Header) {
	if statusCode == http.StatusFound && hdr != nil {
		loc := strings.ToLower(hdr.Get("Location"))
		if strings.Contains(loc, ".cloudflareaccess.com") {
			o.warnOnce("oubliette_origin_access_rejected", "Origin returned 302 redirect to *.cloudflareaccess.com; verify CF_ACCESS_CLIENT_ID / CF_ACCESS_CLIENT_SECRET and Cloudflare Access Service Auth policy.")
		}
		return
	}
	if statusCode == http.StatusUnauthorized || statusCode == http.StatusForbidden {
		o.warnOnce("oubliette_origin_access_rejected", fmt.Sprintf("Origin returned %d; verify CF_ACCESS_CLIENT_ID / CF_ACCESS_CLIENT_SECRET and Cloudflare Access Service Auth policy.", statusCode))
	}
}

func extractClientIP(req *http.Request) string {
	if req == nil {
		return ""
	}
	if cfIP := strings.TrimSpace(req.Header.Get("CF-Connecting-IP")); cfIP != "" {
		return cfIP
	}
	if xff := strings.TrimSpace(req.Header.Get("X-Forwarded-For")); xff != "" {
		first := strings.TrimSpace(strings.Split(xff, ",")[0])
		if first != "" {
			return first
		}
	}
	host, _, err := net.SplitHostPort(strings.TrimSpace(req.RemoteAddr))
	if err == nil && host != "" {
		return host
	}
	return strings.TrimSpace(req.RemoteAddr)
}

func hashClientIPDaily(ip, secret string, now time.Time) string {
	if ip == "" {
		return ""
	}
	day := now.UTC().Format("2006-01-02")
	dailySalt := sha256Hex(secret + ":" + day)
	return sha256Hex(dailySalt + ":" + ip)[:16]
}

func scrubQueryKeys(rawQuery string) []string {
	if rawQuery == "" {
		return nil
	}
	parsed, err := url.ParseQuery(rawQuery)
	if err != nil || len(parsed) == 0 {
		return nil
	}
	keys := make([]string, 0, len(parsed))
	for k := range parsed {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func signTelemetryPayload(secret, timestamp, nonce string, body []byte) string {
	bodySum := sha256.Sum256(body)
	bodyHex := hex.EncodeToString(bodySum[:])
	msg := timestamp + "." + nonce + "." + bodyHex
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(msg))
	return hex.EncodeToString(mac.Sum(nil))
}

func (o *OublietteShunt) emitTelemetry(req *http.Request, action, reason string) {
	if o.telemetryCh == nil || req == nil {
		return
	}
	now := time.Now().UTC()
	var reqPath, rawQuery string
	if req.URL != nil {
		reqPath = req.URL.Path
		rawQuery = req.URL.RawQuery
	}
	secretForSalt := o.ingestSecret
	if secretForSalt == "" {
		secretForSalt = o.instanceCursorSecret
	}
	evt := telemetryEvent{
		Event:         "oubliette_edge_decision",
		Timestamp:     now.Format(time.RFC3339Nano),
		Mode:          o.mode,
		Action:        action,
		Reason:        reason,
		Method:        req.Method,
		Path:          reqPath,
		QueryKeys:     scrubQueryKeys(rawQuery),
		Host:          extractEffectiveHost(req),
		ClientIPHash:  hashClientIPDaily(extractClientIP(req), secretForSalt, now),
		UserAgent:     req.Header.Get("User-Agent"),
		CFAccessJWT:   hasCFAccessJWT(req),
		Plugin:        pluginHeaderValue,
		PluginVersion: pluginVersion,
	}
	select {
	case o.telemetryCh <- evt:
	default:
	}
}

func (o *OublietteShunt) runTelemetryWorker() {
	endpoint := o.sandboxBaseURL + "/api/v1/ingest/events"
	for evt := range o.telemetryCh {
		body, err := json.Marshal(evt)
		if err != nil {
			continue
		}
		ts := strconv.FormatInt(time.Now().UTC().Unix(), 10)
		nonce := randomHex(16)
		sig := signTelemetryPayload(o.ingestSecret, ts, nonce, body)

		ctx, cancel := context.WithTimeout(context.Background(), telemetryHTTPTimeout)
		httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
		if err != nil {
			cancel()
			continue
		}
		httpReq.Header.Set("Content-Type", "application/json")
		httpReq.Header.Set("X-SiSu-Tenant-Id", o.tenantID)
		httpReq.Header.Set("X-SiSu-Timestamp", ts)
		httpReq.Header.Set("X-SiSu-Nonce", nonce)
		httpReq.Header.Set("X-SiSu-Signature", sig)
		httpReq.Header.Set(pluginHeader, pluginHeaderValue)

		resp, err := o.telemetryClient.Do(httpReq)
		if err == nil && resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		cancel()
	}
}

func hasCFAccessJWT(req *http.Request) bool {
	if req == nil {
		return false
	}
	jwt := strings.TrimSpace(req.Header.Get("Cf-Access-Jwt-Assertion"))
	if jwt == "" {
		return false
	}
	return strings.Count(jwt, ".") == 2
}

func isHTMLNavigation(req *http.Request) bool {
	if req == nil {
		return false
	}
	if req.Method != http.MethodGet && req.Method != http.MethodHead {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(req.Header.Get("Sec-Fetch-Mode")), "navigate") {
		return true
	}
	accept := strings.ToLower(req.Header.Get("Accept"))
	return strings.Contains(accept, "text/html")
}

func (o *OublietteShunt) isVerifiedCrawler(req *http.Request) bool {
	if len(o.verifiedCrawlerNets) == 0 || req == nil {
		return false
	}
	ip := net.ParseIP(extractClientIP(req))
	if ip == nil {
		return false
	}
	for _, ipNet := range o.verifiedCrawlerNets {
		if ipNet.Contains(ip) {
			return true
		}
	}
	return false
}

func (o *OublietteShunt) shuntWithKeys(rw http.ResponseWriter, req *http.Request, reason string, keys oublietteKeys) {
	o.emitTelemetry(req, "shunted", reason)

	if !o.shuntLimiter.Allow() {
		writeRateLimited(rw)
		return
	}

	stripOublietteHeaders(req.Header)
	stripSensitiveAuthHeaders(req.Header)
	req.Header.Del("X-2KKET-Tenant-Key")
	if keys.TenantKey != "" {
		req.Header.Set(tenantKeyHeader, keys.TenantKey)
	} else {
		req.Header.Del(tenantKeyHeader)
	}
	req.Header.Set(pluginHeader, pluginHeaderValue)
	req.Header.Set(schemaProfileHeader, o.schemaProfile)
	req.Header.Set("X-Oubliette-Shunt-Reason", reason)

	if o.decoyExecution == decoyExecRemote && o.proxy != nil {
		ctx, cancel := context.WithTimeout(req.Context(), o.sandboxTimeout)
		defer cancel()
		o.proxy.ServeHTTP(rw, req.WithContext(ctx))
		return
	}

	if (req.Method == http.MethodGet || req.Method == http.MethodHead) && req.URL != nil {
		if req.URL.Path == "/robots.txt" {
			writeRobotsResponse(rw, req.Method)
			return
		}
		if req.URL.Path == "/lure" {
			writeLureResponse(rw, req, o.decoyOptionsForKeys(keys))
			return
		}
	}

	writeFallbackTrap(rw, req, o.decoyOptionsForKeys(keys))
}

func (o *OublietteShunt) shunt(rw http.ResponseWriter, req *http.Request, reason string) {
	o.shuntWithKeys(rw, req, reason, o.resolveKeysForRequest(req))
}

func (o *OublietteShunt) servePublicDirectoryPath(rw http.ResponseWriter, req *http.Request) {
	if o.decoyExecution == decoyExecRemote && o.proxy != nil {
		ctx, cancel := context.WithTimeout(req.Context(), o.sandboxTimeout)
		defer cancel()
		o.proxy.ServeHTTP(rw, req.WithContext(ctx))
		return
	}
	if req.URL.Path == "/robots.txt" {
		writeRobotsResponse(rw, req.Method)
	} else {
		writeLureResponse(rw, req, o.decoyOptionsForKeys(o.resolveKeysForRequest(req)))
	}
}

func (o *OublietteShunt) forwardToOrigin(wrappedRW *egressSanitizingResponseWriter, req *http.Request, attachLayer0 bool) {
	if attachLayer0 {
		req.Header.Set("X-Oubliette-Layer", productionLayerHeader)
	}
	o.attachOriginAccessHeaders(req)
	wrappedRW.onOriginStatus = o.checkOriginAccessStatus
	o.next.ServeHTTP(wrappedRW, req)
}

func (o *OublietteShunt) classifyShadowReason(req *http.Request, spoofed bool, keys oublietteKeys) (action, reason string) {
	if spoofed {
		return "would_shunt", "spoofed_oubliette_header"
	}
	if matchesPathList(req.URL.Path, o.passThroughPaths) {
		return "allowed", "pass_through"
	}
	authHeader := req.Header.Get("Authorization")
	if authHeader == "" {
		if hasCFAccessJWT(req) && !o.isDecoyEligiblePath(req.URL.Path) {
			return "allowed", "cf_access_jwt"
		}
		return "would_shunt", "missing_authorization"
	}
	tok, ok := extractBearerToken(authHeader)
	if !ok {
		return "would_shunt", "malformed_authorization"
	}
	if !verifyBearerTokenList(tok, keys.AuthorizedTokens) {
		return "would_shunt", "invalid_bearer_token"
	}
	return "allowed", "valid_bearer_token"
}

func (o *OublietteShunt) ServeHTTP(rw http.ResponseWriter, req *http.Request) {
	// 0. Wrap ResponseWriter so zero X-Oubliette-* headers ever leak on egress.
	wrappedRW := &egressSanitizingResponseWriter{rw: rw}

	// 1. Untrusted Header Sanitization BEFORE authentication
	spoofedHeaderDetected := stripOublietteHeaders(req.Header)

	// 2. Public directory endpoints (/robots.txt and /lure) handled before auth
	if (req.Method == http.MethodGet || req.Method == http.MethodHead) &&
		(req.URL.Path == "/robots.txt" || req.URL.Path == "/lure") {
		o.servePublicDirectoryPath(wrappedRW, req)
		return
	}

	keys := o.resolveKeysForRequest(req)

	// 3. shadow-log-only (default): observe and emit telemetry without blocking or shunting
	if o.mode == modeShadowLogOnly {
		action, reason := o.classifyShadowReason(req, spoofedHeaderDetected, keys)
		o.emitTelemetry(req, action, reason)
		o.forwardToOrigin(wrappedRW, req, action == "allowed" && reason != "pass_through")
		return
	}

	// 4. Spoofed internal Oubliette headers ALWAYS shunt regardless of path or credentials
	if spoofedHeaderDetected {
		o.shuntWithKeys(wrappedRW, req, "spoofed_oubliette_header", keys)
		return
	}

	// 5. Pass-through paths (including backward-compatible exemptPaths) bypass auth without setting X-Oubliette-Layer
	if matchesPathList(req.URL.Path, o.passThroughPaths) {
		o.emitTelemetry(req, "allowed", "pass_through")
		o.forwardToOrigin(wrappedRW, req, false)
		return
	}

	// 6. web-selective mode: allow verified crawlers and non-protected web traffic (including HTML navigation when ShuntHTMLNavigation=false)
	if o.mode == modeWebSelective {
		if o.isVerifiedCrawler(req) {
			o.emitTelemetry(req, "allowed", "verified_crawler_cidr")
			o.forwardToOrigin(wrappedRW, req, false)
			return
		}
		if !o.isDecoyEligiblePath(req.URL.Path) && !matchesPathList(req.URL.Path, o.protectedPathPrefixes) {
			if !o.shuntHTMLNavigation || !isHTMLNavigation(req) {
				o.emitTelemetry(req, "allowed", "web_selective_passthrough")
				o.forwardToOrigin(wrappedRW, req, false)
				return
			}
		}
	}

	// 7. Extract and verify Bearer token in constant time (with Cf-Access-Jwt-Assertion awareness)
	authHeader := req.Header.Get("Authorization")
	if authHeader == "" {
		if hasCFAccessJWT(req) && !o.isDecoyEligiblePath(req.URL.Path) {
			o.emitTelemetry(req, "allowed", "cf_access_jwt")
			o.forwardToOrigin(wrappedRW, req, true)
			return
		}
		if matchesPathList(req.URL.Path, o.auth401Paths) && !o.isDecoyEligiblePath(req.URL.Path) {
			o.emitTelemetry(req, "challenge_401", "missing_authorization")
			writeUnauthorized(wrappedRW)
			return
		}
		o.shuntWithKeys(wrappedRW, req, "missing_authorization", keys)
		return
	}

	providedToken, ok := extractBearerToken(authHeader)
	if !ok {
		if o.isDecoyEligiblePath(req.URL.Path) {
			o.shuntWithKeys(wrappedRW, req, "malformed_authorization", keys)
			return
		}
		if o.auth401OnExpired || matchesPathList(req.URL.Path, o.auth401Paths) {
			o.emitTelemetry(req, "challenge_401", "malformed_authorization")
			writeUnauthorized(wrappedRW)
			return
		}
		o.shuntWithKeys(wrappedRW, req, "malformed_authorization", keys)
		return
	}

	if !verifyBearerTokenList(providedToken, keys.AuthorizedTokens) {
		if o.isDecoyEligiblePath(req.URL.Path) {
			o.shuntWithKeys(wrappedRW, req, "invalid_bearer_token", keys)
			return
		}
		if o.auth401OnExpired || matchesPathList(req.URL.Path, o.auth401Paths) {
			o.emitTelemetry(req, "challenge_401", "invalid_bearer_token")
			writeUnauthorized(wrappedRW)
			return
		}
		o.shuntWithKeys(wrappedRW, req, "invalid_bearer_token", keys)
		return
	}

	// Authorized: attach Layer-0-Production internally for downstream origin;
	// wrappedRW strips all X-Oubliette-* headers from the external egress response.
	o.emitTelemetry(req, "allowed", "valid_bearer_token")
	o.forwardToOrigin(wrappedRW, req, true)
}
