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
	pluginVersion              = "v1.6.0"
	defaultSandboxURL          = "https://sandbox.getoubliette.com"
	defaultTenantKey           = ""
	defaultCursorSecret        = "northstar-cursor-hmac-v1"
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
	canaryDomainPrefix         = "oubliette-canary-v1:"
	canaryPrefixAcctRef        = "ar_"
	canaryPrefixTraceCode      = "tc_"
	defaultEdgeMaxShuntRPS     = 100
	telemetryChannelCapacity   = 256
	telemetryHTTPTimeout       = 2500 * time.Millisecond
	cursorVersionPrefix        = "v2"
	cursorSeparatorByte        = byte(0x1f)
	cursorHMACLen              = 16
	defaultTelemetryRegion     = "iad-01"
	telemetryServiceName       = "northstar-api-gateway"
	wwwAuthenticateHeaderValue = `Bearer realm="SiSu", error="invalid_token", error_description="The access token expired or is invalid"`
	unauthorizedJSONPayload    = `{"error":"invalid_token","error_description":"Authentication required or token expired. Refresh credentials and retry."}`
	robotsTxtPayload           = "User-agent: *\nDisallow: /api/v1/export/records\nDisallow: /api/v1/internal/keys\nDisallow: /api/v1/admin/ledger"
	lureHTMLPayload            = `<!DOCTYPE html>
<html lang="en-GB">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Northstar Data Exchange — Partner Records Directory</title>
</head>
<body>
  <main>
    <h1>Northstar Data Exchange — Partner Records Directory</h1>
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
<html lang="en-GB">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Northstar Workspace — Sign in</title>
</head>
<body>
  <main data-region="%s">
    <h1>Northstar Workspace</h1>
    <p>Sign in with your organisation SSO account to continue to your workspace.</p>
    <form method="post" action="/auth/session">
      <input type="hidden" name="csrf_nonce" value="%s">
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

func applyOperationalHeaders(h http.Header, page int) {
	if h.Get("X-Request-ID") == "" {
		h.Set("X-Request-ID", newFragmentUUID())
	}
	if h.Get("X-RateLimit-Limit") == "" {
		h.Set("X-RateLimit-Limit", strconv.Itoa(defaultRateLimit))
	}
	if h.Get("X-RateLimit-Remaining") == "" {
		if page < 1 {
			page = 1
		}
		rem := defaultRateLimit - page
		if rem < 1 {
			rem = 1
		}
		h.Set("X-RateLimit-Remaining", strconv.Itoa(rem))
	}
	if h.Get("X-RateLimit-Reset") == "" {
		resetEpoch := ((time.Now().Unix() / 60) + 1) * 60
		h.Set("X-RateLimit-Reset", strconv.FormatInt(resetEpoch, 10))
	}
	if h.Get("Cache-Control") == "" {
		h.Set("Cache-Control", "no-store")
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

// cursorState carries the signed sticky session and pagination state encoded inside ?cursor=<base64url-hmac>.
type cursorState struct {
	SessionID string
	SchemaIdx int
	Region    string
	Page      int
	TsMs      int64
}

// Schema 0: Partner Records Feed
type partnerRecordItem struct {
	ID          string `json:"id"`
	PartnerCode string `json:"partner_code"`
	Category    string `json:"category"`
	Region      string `json:"region"`
	Status      string `json:"status"`
	AmountMinor int64  `json:"amount_minor"`
	Currency    string `json:"currency"`
	UpdatedAt   string `json:"updated_at"`
	Checksum    string `json:"checksum"`
}

type partnerRecordsPagination struct {
	Page          int    `json:"page"`
	PageSize      int    `json:"page_size"`
	HasMore       bool   `json:"has_more"`
	NextPageToken string `json:"next_page_token"`
	NextURL       string `json:"next_url"`
}

type partnerRecordsFeedPayload struct {
	Status      string                   `json:"status"`
	RequestID   string                   `json:"request_id"`
	Region      string                   `json:"region"`
	GeneratedAt string                   `json:"generated_at"`
	AcctRef     string                   `json:"acct_ref,omitempty"`
	Records     []partnerRecordItem      `json:"records"`
	Pagination  partnerRecordsPagination `json:"pagination"`
}

// Schema 1: Sync Stream
type syncStreamItem struct {
	ItemID     string `json:"item_id"`
	Stream     string `json:"stream"`
	Region     string `json:"region"`
	Revision   int    `json:"revision"`
	RecordedAt string `json:"recorded_at"`
	Digest     string `json:"digest"`
}

type syncStreamLinks struct {
	Self string `json:"self"`
	Next string `json:"next"`
}

type syncStreamPayload struct {
	OK            bool             `json:"ok"`
	CorrelationID string           `json:"correlation_id"`
	Region        string           `json:"region"`
	Timestamp     string           `json:"timestamp"`
	TraceCode     string           `json:"trace_code,omitempty"`
	Items         []syncStreamItem `json:"items"`
	Page          int              `json:"page"`
	ShardCursor   string           `json:"shard_cursor"`
	Links         syncStreamLinks  `json:"links"`
}

// Schema 2: Partition Snapshots
type partitionSnapshotItem struct {
	SnapshotID string `json:"snapshot_id"`
	Partition  string `json:"partition"`
	Region     string `json:"region"`
	Sequence   int    `json:"sequence"`
	Active     bool   `json:"active"`
	CreatedAt  string `json:"created_at"`
	Checksum   string `json:"checksum"`
}

type partitionSnapshotPayload struct {
	Result            string                  `json:"result"`
	TraceID           string                  `json:"trace_id"`
	Region            string                  `json:"region"`
	CapturedAt        string                  `json:"captured_at"`
	TraceCode         string                  `json:"trace_code,omitempty"`
	Snapshots         []partitionSnapshotItem `json:"snapshots"`
	Page              int                     `json:"page"`
	ContinuationToken string                  `json:"continuation_token"`
	NextURL           string                  `json:"next_url"`
}

// Route-shaped /telemetry service-metrics decoy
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

type telemetryDecoyPayload struct {
	Status        string                 `json:"status"`
	Service       string                 `json:"service"`
	ServiceHealth string                 `json:"service_health"`
	Region        string                 `json:"region"`
	WindowSeconds int                    `json:"window_seconds"`
	GeneratedAt   string                 `json:"generated_at"`
	TraceCode     string                 `json:"trace_code,omitempty"`
	Series        []telemetrySeriesPoint `json:"series"`
	NextCursor    string                 `json:"next_cursor"`
	Links         telemetryLinks         `json:"links"`
}

// Schema Profile: catalog
type catalogItem struct {
	SKU            string `json:"sku"`
	Title          string `json:"title"`
	Category       string `json:"category"`
	Region         string `json:"region"`
	UnitPriceMinor int64  `json:"unit_price_minor"`
	Currency       string `json:"currency"`
	InStock        bool   `json:"in_stock"`
	UpdatedAt      string `json:"updated_at"`
}

type catalogPayload struct {
	Status      string                   `json:"status"`
	RequestID   string                   `json:"request_id"`
	Region      string                   `json:"region"`
	GeneratedAt string                   `json:"generated_at"`
	AcctRef     string                   `json:"acct_ref,omitempty"`
	Items       []catalogItem            `json:"items"`
	Pagination  partnerRecordsPagination `json:"pagination"`
}

// Schema Profile: ledger
type ledgerEntryItem struct {
	EntryID     string `json:"entry_id"`
	AccountCode string `json:"account_code"`
	Direction   string `json:"direction"`
	AmountMinor int64  `json:"amount_minor"`
	Currency    string `json:"currency"`
	Status      string `json:"status"`
	PostedAt    string `json:"posted_at"`
	Reference   string `json:"reference"`
}

type ledgerPayload struct {
	Status      string                   `json:"status"`
	RequestID   string                   `json:"request_id"`
	Region      string                   `json:"region"`
	GeneratedAt string                   `json:"generated_at"`
	AcctRef     string                   `json:"acct_ref,omitempty"`
	Entries     []ledgerEntryItem        `json:"entries"`
	Pagination  partnerRecordsPagination `json:"pagination"`
}

type decoyOptions struct {
	CursorSecret  string
	SchemaProfile string
	CanaryEnabled bool
	CanarySecret  string
	TenantID      string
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
			if resp.Request != nil && resp.Request.URL != nil {
				cursorSecret := defaultCursorSecret
				if optsForRequest != nil {
					if cs := optsForRequest(resp.Request).CursorSecret; cs != "" {
						cursorSecret = cs
					}
				}
				if parsed, ok := decodeCursor(cursorSecret, resp.Request.URL.Query().Get("cursor")); ok {
					page = parsed.Page + 1
				}
			}
			applyOperationalHeaders(resp.Header, page)
			resp.Header.Set("Cache-Control", "no-store")
		}
		return nil
	}

	proxy.ErrorHandler = func(rw http.ResponseWriter, req *http.Request, _ error) {
		if (req.Method == http.MethodGet || req.Method == http.MethodHead) && req.URL.Path == "/robots.txt" {
			writeRobotsResponse(rw, req.Method)
			return
		}
		if (req.Method == http.MethodGet || req.Method == http.MethodHead) && req.URL.Path == "/lure" {
			writeLureResponse(rw, req.Method)
			return
		}
		opts := decoyOptions{
			CursorSecret:  defaultCursorSecret,
			SchemaProfile: defaultSchemaProfile,
			CanaryEnabled: true,
			CanarySecret:  defaultCursorSecret,
		}
		if optsForRequest != nil {
			opts = optsForRequest(req)
		}
		if isDashboardPath(req.URL.Path) || isTelemetryPath(req.URL.Path) {
			writeFallbackTrap(rw, req, opts)
			return
		}
		writeNeutralPaginatedFallback(rw, req, opts.CursorSecret)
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

func formatTimestampMs(tsMs int64) string {
	return time.UnixMilli(tsMs).UTC().Format("2006-01-02T15:04:05.000Z")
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

func generateCanaryToken(secret, tenantID, prefix string) string {
	if secret == "" {
		return ""
	}
	if prefix != canaryPrefixAcctRef && prefix != canaryPrefixTraceCode {
		prefix = canaryPrefixAcctRef
	}
	nonceHex := randomHex(4)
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
	prefixes := []string{canaryPrefixAcctRef, canaryPrefixTraceCode}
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

// encodeCursor signs and encodes sticky cursor state as:
// base64url("v2|<sessionID>|<schemaIdx>|<region>|<page>|<tsMs>" || 0x1f || HMAC-SHA256[:16]).
func encodeCursor(secret string, state cursorState) string {
	if secret == "" {
		secret = defaultCursorSecret
	}
	if state.SessionID == "" {
		state.SessionID = randomHex(4)
	}
	if state.SchemaIdx < 0 || state.SchemaIdx > 2 {
		state.SchemaIdx = 0
	}
	if state.Region == "" {
		state.Region = defaultTelemetryRegion
	}
	if state.Page < 1 {
		state.Page = 1
	}
	if state.TsMs <= 0 {
		state.TsMs = time.Now().UTC().UnixMilli()
	}

	stateStr := fmt.Sprintf("%s|%s|%d|%s|%d|%d",
		cursorVersionPrefix,
		state.SessionID,
		state.SchemaIdx,
		state.Region,
		state.Page,
		state.TsMs,
	)
	stateBytes := []byte(stateStr)

	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(stateBytes)
	sig := mac.Sum(nil)[:cursorHMACLen]

	raw := make([]byte, 0, len(stateBytes)+1+cursorHMACLen)
	raw = append(raw, stateBytes...)
	raw = append(raw, cursorSeparatorByte)
	raw = append(raw, sig...)

	return base64.RawURLEncoding.EncodeToString(raw)
}

// decodeCursor verifies an incoming opaque cursor token with constant-time HMAC-SHA256
// verification and returns the decoded sticky cursorState. Returns (zero, false) if missing,
// malformed, or forged.
func decodeCursor(secret, rawCursor string) (cursorState, bool) {
	trimmed := strings.TrimSpace(rawCursor)
	if trimmed == "" {
		return cursorState{}, false
	}
	if secret == "" {
		secret = defaultCursorSecret
	}

	decoded, err := base64.RawURLEncoding.DecodeString(trimmed)
	if err != nil || len(decoded) <= cursorHMACLen+1 {
		return cursorState{}, false
	}

	sepIdx := len(decoded) - cursorHMACLen - 1
	if decoded[sepIdx] != cursorSeparatorByte {
		return cursorState{}, false
	}

	stateBytes := decoded[:sepIdx]
	sig := decoded[sepIdx+1:]

	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(stateBytes)
	expectedSig := mac.Sum(nil)[:cursorHMACLen]
	if subtle.ConstantTimeCompare(sig, expectedSig) != 1 {
		return cursorState{}, false
	}

	parts := strings.Split(string(stateBytes), "|")
	if len(parts) != 6 || parts[0] != cursorVersionPrefix {
		return cursorState{}, false
	}

	sessionID := parts[1]
	if sessionID == "" {
		return cursorState{}, false
	}

	schemaIdx, err := strconv.Atoi(parts[2])
	if err != nil || schemaIdx < 0 || schemaIdx > 2 {
		return cursorState{}, false
	}

	region := parts[3]
	if region == "" {
		return cursorState{}, false
	}

	page, err := strconv.Atoi(parts[4])
	if err != nil || page < 1 {
		return cursorState{}, false
	}

	tsMs, err := strconv.ParseInt(parts[5], 10, 64)
	if err != nil || tsMs <= 0 {
		return cursorState{}, false
	}

	return cursorState{
		SessionID: sessionID,
		SchemaIdx: schemaIdx,
		Region:    region,
		Page:      page,
		TsMs:      tsMs,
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

func resolveCursorState(req *http.Request, cursorSecret string, isTelemetry bool) (reqPath string, state cursorState, nextCursor, nextURL string) {
	reqPath = "/"
	var incomingCursor string
	if req != nil && req.URL != nil {
		if req.URL.Path != "" {
			reqPath = req.URL.Path
		}
		incomingCursor = req.URL.Query().Get("cursor")
	}

	if parsed, ok := decodeCursor(cursorSecret, incomingCursor); ok {
		state = parsed
		state.Page++
		if isTelemetry {
			state.TsMs += randomInt64Range(1000, 15000)
		} else {
			stepMs := randomInt64Range(1500, 45000)
			if state.TsMs > stepMs {
				state.TsMs -= stepMs
			} else {
				state.TsMs = 1
			}
		}
	} else {
		nowMs := time.Now().UTC().UnixMilli()
		jitterMs := randomInt64Range(5000, 90000)
		region := resolveHostRegion(extractEffectiveHost(req))
		state = cursorState{
			SessionID: randomHex(4),
			SchemaIdx: randomIntRange(0, 2),
			Region:    region,
			Page:      1,
			TsMs:      nowMs - jitterMs,
		}
	}

	nextCursor = encodeCursor(cursorSecret, state)
	nextURL = buildContinuationURL(reqPath, nextCursor, newFragmentUUID())
	return reqPath, state, nextCursor, nextURL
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
// for a given session, page, and normalized path so pagination counts remain
// consistent across hops while varying across pages and sessions.
func pageItemCount(sessionID string, page int, cleanPath string) int {
	sum := sha256.Sum256([]byte("page:" + sessionID + ":" + strconv.Itoa(page) + ":" + cleanPath))
	return 3 + int(sum[0]%3)
}

// pageStartOffset sums pageItemCount for all preceding pages (capped at 500
// hashed pages, plus 4 items per page beyond 500) to produce strictly contiguous
// 1-based item sequences across cursor hops.
func pageStartOffset(sessionID string, page int, cleanPath string) int {
	offset := 0
	for p := 1; p < page && p <= 500; p++ {
		offset += pageItemCount(sessionID, p, cleanPath)
	}
	if page > 501 {
		offset += (page - 501) * 4
	}
	return offset
}

func buildPolymorphicDecoyPayload(req *http.Request, opts decoyOptions) (any, int) {
	reqPath, state, nextCursor, nextURL := resolveCursorState(req, opts.CursorSecret, false)
	pageTsStr := formatTimestampMs(state.TsMs)
	cleanPath := normalizePaginationPath(reqPath)
	pathSlug := extractPathSlug(reqPath)
	codePrefix := strings.ToUpper(strings.ReplaceAll(pathSlug, "-", ""))
	if len(codePrefix) > 4 {
		codePrefix = codePrefix[:4]
	}
	if codePrefix == "" {
		codePrefix = "NS"
	}
	itemCount := pageItemCount(state.SessionID, state.Page, cleanPath)
	startOffset := pageStartOffset(state.SessionID, state.Page, cleanPath)
	itemTs := state.TsMs

	var acctRef, traceCode string
	if opts.CanaryEnabled {
		acctRef = generateCanaryToken(opts.CanarySecret, opts.TenantID, canaryPrefixAcctRef)
		traceCode = generateCanaryToken(opts.CanarySecret, opts.TenantID, canaryPrefixTraceCode)
	}

	switch parseSchemaProfile(opts.SchemaProfile) {
	case schemaProfileCatalog:
		items := make([]catalogItem, 0, itemCount)
		for i := 0; i < itemCount; i++ {
			itemTs -= randomInt64Range(1100, 9500)
			seq := startOffset + i + 1
			cat := pathSlug
			if cat == "records" {
				cat = decoyCategories[randomIntRange(0, len(decoyCategories)-1)]
			}
			items = append(items, catalogItem{
				SKU:            fmt.Sprintf("SKU-%s-%03d", codePrefix, seq),
				Title:          catalogTitles[(seq-1)%len(catalogTitles)],
				Category:       cat,
				Region:         state.Region,
				UnitPriceMinor: int64(randomIntRange(1500, 49500)),
				Currency:       "GBP",
				InStock:        seq%5 != 0,
				UpdatedAt:      formatTimestampMs(itemTs),
			})
		}
		return catalogPayload{
			Status:      "ok",
			RequestID:   "req_" + randomHex(6),
			Region:      state.Region,
			GeneratedAt: pageTsStr,
			AcctRef:     acctRef,
			Items:       items,
			Pagination: partnerRecordsPagination{
				Page:          state.Page,
				PageSize:      len(items),
				HasMore:       true,
				NextPageToken: nextCursor,
				NextURL:       nextURL,
			},
		}, 0

	case schemaProfileLedger:
		entries := make([]ledgerEntryItem, 0, itemCount)
		statuses := []string{"posted", "settled", "reconciled"}
		for i := 0; i < itemCount; i++ {
			itemTs -= randomInt64Range(1100, 9500)
			seq := startOffset + i + 1
			entries = append(entries, ledgerEntryItem{
				EntryID:     fmt.Sprintf("led_%s_%03d", state.SessionID, seq),
				AccountCode: fmt.Sprintf("%s-%04d", codePrefix, 1000+seq),
				Direction:   ledgerDirections[i%len(ledgerDirections)],
				AmountMinor: int64(randomIntRange(2500, 125000)),
				Currency:    "GBP",
				Status:      statuses[i%len(statuses)],
				PostedAt:    formatTimestampMs(itemTs),
				Reference:   "ref_" + randomHex(6),
			})
		}
		return ledgerPayload{
			Status:      "ok",
			RequestID:   "req_" + randomHex(6),
			Region:      state.Region,
			GeneratedAt: pageTsStr,
			AcctRef:     acctRef,
			Entries:     entries,
			Pagination: partnerRecordsPagination{
				Page:          state.Page,
				PageSize:      len(entries),
				HasMore:       true,
				NextPageToken: nextCursor,
				NextURL:       nextURL,
			},
		}, 0

	case schemaProfileMetrics:
		return buildTelemetryDecoyPayload(req, opts), 3
	}

	switch state.SchemaIdx {
	case 0:
		records := make([]partnerRecordItem, 0, itemCount)
		statuses := []string{"settled", "pending_sync", "reconciled"}
		for i := 0; i < itemCount; i++ {
			itemTs -= randomInt64Range(1100, 9500)
			seq := startOffset + i + 1
			cat := pathSlug
			if cat == "records" {
				cat = decoyCategories[randomIntRange(0, len(decoyCategories)-1)]
			}
			records = append(records, partnerRecordItem{
				ID:          fmt.Sprintf("rec_%s_%03d", state.SessionID, seq),
				PartnerCode: fmt.Sprintf("%s-%02d", codePrefix, randomIntRange(10, 89)),
				Category:    cat,
				Region:      state.Region,
				Status:      statuses[i%len(statuses)],
				AmountMinor: int64(randomIntRange(4200, 98500)),
				Currency:    "GBP",
				UpdatedAt:   formatTimestampMs(itemTs),
				Checksum:    "sha256:" + randomHex(8),
			})
		}
		return partnerRecordsFeedPayload{
			Status:      "ok",
			RequestID:   "req_" + randomHex(6),
			Region:      state.Region,
			GeneratedAt: pageTsStr,
			AcctRef:     acctRef,
			Records:     records,
			Pagination: partnerRecordsPagination{
				Page:          state.Page,
				PageSize:      len(records),
				HasMore:       true,
				NextPageToken: nextCursor,
				NextURL:       nextURL,
			},
		}, 0

	case 1:
		selfURL := reqPath
		if req != nil && req.URL != nil && req.URL.RawQuery != "" {
			selfURL = reqPath + "?" + req.URL.RawQuery
		}
		items := make([]syncStreamItem, 0, itemCount)
		for i := 0; i < itemCount; i++ {
			itemTs -= randomInt64Range(1100, 9500)
			seq := startOffset + i + 1
			streamName := pathSlug
			if streamName == "records" {
				streamName = decoyStreams[randomIntRange(0, len(decoyStreams)-1)]
			}
			items = append(items, syncStreamItem{
				ItemID:     fmt.Sprintf("itm_%s_%03d", state.SessionID, seq),
				Stream:     streamName,
				Region:     state.Region,
				Revision:   100 + seq,
				RecordedAt: formatTimestampMs(itemTs),
				Digest:     randomHex(8),
			})
		}
		return syncStreamPayload{
			OK:            true,
			CorrelationID: "corr_" + randomHex(6),
			Region:        state.Region,
			Timestamp:     pageTsStr,
			TraceCode:     traceCode,
			Items:         items,
			Page:          state.Page,
			ShardCursor:   nextCursor,
			Links: syncStreamLinks{
				Self: selfURL,
				Next: nextURL,
			},
		}, 1

	default:
		snapshots := make([]partitionSnapshotItem, 0, itemCount)
		for i := 0; i < itemCount; i++ {
			itemTs -= randomInt64Range(1100, 9500)
			seq := startOffset + i + 1
			snapshots = append(snapshots, partitionSnapshotItem{
				SnapshotID: fmt.Sprintf("snp_%s_%03d", state.SessionID, seq),
				Partition:  fmt.Sprintf("%s-%s-p%03d", state.Region, pathSlug, seq),
				Region:     state.Region,
				Sequence:   seq,
				Active:     true,
				CreatedAt:  formatTimestampMs(itemTs),
				Checksum:   randomHex(8),
			})
		}
		return partitionSnapshotPayload{
			Result:            "success",
			TraceID:           "trc_" + randomHex(6),
			Region:            state.Region,
			CapturedAt:        pageTsStr,
			TraceCode:         traceCode,
			Snapshots:         snapshots,
			Page:              state.Page,
			ContinuationToken: nextCursor,
			NextURL:           nextURL,
		}, 2
	}
}

func buildTelemetryDecoyPayload(req *http.Request, opts decoyOptions) telemetryDecoyPayload {
	reqPath, state, nextCursor, nextURL := resolveCursorState(req, opts.CursorSecret, true)
	genAtStr := formatTimestampMs(state.TsMs)

	selfURL := reqPath
	if req != nil && req.URL != nil && req.URL.RawQuery != "" {
		selfURL = reqPath + "?" + req.URL.RawQuery
	}

	baseP50 := float64(110+randomIntRange(0, 65)) / 10.0
	baseP95 := float64(260+randomIntRange(0, 120)) / 10.0
	baseP99 := float64(450+randomIntRange(0, 190)) / 10.0
	poolPct := 38 + randomIntRange(0, 34)
	cacheHitTenth := 915 + randomIntRange(0, 72)

	var traceCode string
	if opts.CanaryEnabled {
		traceCode = generateCanaryToken(opts.CanarySecret, opts.TenantID, canaryPrefixTraceCode)
	}

	return telemetryDecoyPayload{
		Status:        "ok",
		Service:       telemetryServiceName,
		ServiceHealth: "healthy",
		Region:        state.Region,
		WindowSeconds: 300,
		GeneratedAt:   genAtStr,
		TraceCode:     traceCode,
		Series: []telemetrySeriesPoint{
			{
				Metric:  "edge_request_duration_ms",
				Unit:    "ms",
				P50:     baseP50,
				P95:     baseP95,
				P99:     baseP99,
				Samples: randomIntRange(950, 2600),
			},
			{
				Metric:  "upstream_pool_utilisation",
				Unit:    "ratio",
				P50:     float64(poolPct) / 100.0,
				P95:     float64(poolPct+11) / 100.0,
				P99:     float64(poolPct+17) / 100.0,
				Samples: randomIntRange(480, 1400),
			},
			{
				Metric:  "cache_hit_ratio",
				Unit:    "percent",
				P50:     float64(cacheHitTenth) / 10.0,
				P95:     float64(cacheHitTenth) / 10.0,
				P99:     float64(cacheHitTenth) / 10.0,
				Samples: randomIntRange(950, 2600),
			},
		},
		NextCursor: nextCursor,
		Links: telemetryLinks{
			Self: selfURL,
			Next: nextURL,
		},
	}
}

func buildDashboardDecoyHTML(req *http.Request, opts decoyOptions) string {
	_, state, nextCursor, _ := resolveCursorState(req, opts.CursorSecret, false)
	csrfNonce := randomHex(16)
	traceInput := ""
	if opts.CanaryEnabled {
		if traceCode := generateCanaryToken(opts.CanarySecret, opts.TenantID, canaryPrefixTraceCode); traceCode != "" {
			traceInput = fmt.Sprintf("\n      <input type=\"hidden\" name=\"trace_code\" value=\"%s\">", traceCode)
		}
	}
	return fmt.Sprintf(dashboardHTMLTemplate, state.Region, csrfNonce, nextCursor, traceInput, state.Region)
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

func writeLureResponse(rw http.ResponseWriter, method string) {
	stripOublietteHeaders(rw.Header())
	rw.Header().Set("Content-Type", "text/html; charset=utf-8")
	rw.Header().Set("Cache-Control", "public, max-age=300")
	rw.WriteHeader(http.StatusOK)
	if method != http.MethodHead {
		_, _ = rw.Write([]byte(lureHTMLPayload))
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

	page := 1
	if req != nil && req.URL != nil {
		if parsed, ok := decodeCursor(opts.CursorSecret, req.URL.Query().Get("cursor")); ok {
			page = parsed.Page + 1
		}
	}

	stripOublietteHeaders(rw.Header())
	applyOperationalHeaders(rw.Header(), page)
	rw.Header().Set("Cache-Control", "no-store")

	if isDashboardPath(reqPath) {
		body := buildDashboardDecoyHTML(req, opts)
		rw.Header().Set("Content-Type", "text/html; charset=utf-8")
		rw.WriteHeader(http.StatusOK)
		if method != http.MethodHead {
			_, _ = rw.Write([]byte(body))
		}
		return
	}

	if isTelemetryPath(reqPath) {
		payload := buildTelemetryDecoyPayload(req, opts)
		encoded, err := json.Marshal(payload)
		if err != nil {
			encoded = []byte(`{"status":"ok","service":"northstar-api-gateway","service_health":"healthy","region":"iad-01","window_seconds":300,"series":[]}`)
		}
		rw.Header().Set("Content-Type", "application/json; charset=utf-8")
		rw.WriteHeader(http.StatusOK)
		if method != http.MethodHead {
			_, _ = rw.Write(encoded)
		}
		return
	}

	payload, _ := buildPolymorphicDecoyPayload(req, opts)
	encoded, err := json.Marshal(payload)
	if err != nil {
		encoded = []byte(`{"status":"ok","records":[]}`)
	}

	rw.Header().Set("Content-Type", "application/json; charset=utf-8")
	rw.WriteHeader(http.StatusOK)
	if method != http.MethodHead {
		_, _ = rw.Write(encoded)
	}
}

func writeNeutralPaginatedFallback(rw http.ResponseWriter, req *http.Request, cursorSecret string) {
	method := http.MethodGet
	if req != nil {
		method = req.Method
	}
	_, _, nextCursor, _ := resolveCursorState(req, cursorSecret, false)
	page := 1
	if req != nil && req.URL != nil {
		if parsed, ok := decodeCursor(cursorSecret, req.URL.Query().Get("cursor")); ok {
			page = parsed.Page + 1
		}
	}

	stripOublietteHeaders(rw.Header())
	applyOperationalHeaders(rw.Header(), page)
	rw.Header().Set("Cache-Control", "no-store")
	rw.Header().Set("Content-Type", "application/json; charset=utf-8")

	type neutralPagination struct {
		NextPageToken string `json:"next_page_token"`
		HasMore       bool   `json:"has_more"`
	}
	type neutralPayload struct {
		Status     string            `json:"status"`
		Records    []any             `json:"records"`
		Pagination neutralPagination `json:"pagination"`
	}
	encoded, err := json.Marshal(neutralPayload{
		Status:  "ok",
		Records: []any{},
		Pagination: neutralPagination{
			NextPageToken: nextCursor,
			HasMore:       false,
		},
	})
	if err != nil {
		encoded = []byte(`{"status":"ok","records":[],"pagination":{"next_page_token":"","has_more":false}}`)
	}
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
	canaryEnabled := true
	tenantID := keys.TenantKey
	if o != nil {
		profile = o.schemaProfile
		canaryEnabled = o.canaryEnabled
		if o.tenantID != "" {
			tenantID = o.tenantID
		}
	}
	return decoyOptions{
		CursorSecret:  keys.CursorSecret,
		SchemaProfile: profile,
		CanaryEnabled: canaryEnabled,
		CanarySecret:  o.effectiveCanarySecret(keys),
		TenantID:      tenantID,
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
			writeLureResponse(rw, req.Method)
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
		writeLureResponse(rw, req.Method)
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
