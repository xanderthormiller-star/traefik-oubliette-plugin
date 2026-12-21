package traefik_oubliette_plugin

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

func assertNoOublietteEgressHeaders(t *testing.T, h http.Header) {
	t.Helper()
	for k := range h {
		if strings.HasPrefix(strings.ToLower(k), "x-oubliette-") {
			t.Fatalf("egress response leaked X-Oubliette-* header %q=%v", k, h.Values(k))
		}
	}
}

func assertOperationalHeaders(t *testing.T, h http.Header, wantRemaining string) {
	t.Helper()
	if h.Get("X-Request-ID") == "" {
		t.Fatalf("expected non-empty X-Request-ID header, got headers=%+v", h)
	}
	if got := h.Get("Cache-Control"); got != "no-store" {
		t.Fatalf("expected Cache-Control=no-store, got %q", got)
	}
	if got := h.Get("X-RateLimit-Limit"); got != "120" {
		t.Fatalf("expected X-RateLimit-Limit=120, got %q", got)
	}
	if wantRemaining != "" {
		if got := h.Get("X-RateLimit-Remaining"); got != wantRemaining {
			t.Fatalf("expected X-RateLimit-Remaining=%q, got %q", wantRemaining, got)
		}
	} else if h.Get("X-RateLimit-Remaining") == "" {
		t.Fatalf("expected non-empty X-RateLimit-Remaining header")
	}
	resetRaw := h.Get("X-RateLimit-Reset")
	if resetRaw == "" {
		t.Fatalf("expected non-empty X-RateLimit-Reset header, got headers=%+v", h)
	}
	resetEpoch, err := strconv.ParseInt(resetRaw, 10, 64)
	now := time.Now().Unix()
	if err != nil || resetEpoch < now || resetEpoch > now+120 {
		t.Fatalf("expected X-RateLimit-Reset to be a near-future Unix epoch near %d, got %q (err=%v)", now, resetRaw, err)
	}
}

func TestCreateConfigDefaults(t *testing.T) {
	cfg := CreateConfig()
	if cfg.SandboxURL != "https://sandbox.getoubliette.com" {
		t.Fatalf("expected default SandboxURL=https://sandbox.getoubliette.com, got %q", cfg.SandboxURL)
	}
	if cfg.TenantKey != "" {
		t.Fatalf("expected default TenantKey=\"\", got %q", cfg.TenantKey)
	}
	if cfg.SandboxTimeoutMs != 4500 {
		t.Fatalf("expected default SandboxTimeoutMs=4500, got %d", cfg.SandboxTimeoutMs)
	}
	if !cfg.Auth401OnExpired {
		t.Fatalf("expected default Auth401OnExpired=true, got false")
	}
	wantPassThrough := []string{"/health", "/ready", "/.well-known", "/auth/refresh", "/login"}
	if !reflect.DeepEqual(cfg.PassThroughPaths, wantPassThrough) {
		t.Fatalf("expected default PassThroughPaths=%v, got %v", wantPassThrough, cfg.PassThroughPaths)
	}
	wantLures := []string{"/api/v1/export/records", "/api/v1/internal/keys", "/api/v1/admin/ledger"}
	if !reflect.DeepEqual(cfg.LurePaths, wantLures) {
		t.Fatalf("expected default LurePaths=%v, got %v", wantLures, cfg.LurePaths)
	}
}

func TestTenantKeyEnvPrecedence(t *testing.T) {
	origin := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	t.Run("config_overrides_env", func(t *testing.T) {
		t.Setenv("SISU_TENANT_KEY", "env-sisu")
		t.Setenv("OUBLIETTE_TENANT_KEY", "env-oubliette")
		t.Setenv("TENANT_KEY", "env-generic")

		mw, err := New(context.Background(), origin, &Config{TenantKey: "cfg-tenant"}, "oubliette")
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		if got := mw.(*OublietteShunt).tenantKey; got != "cfg-tenant" {
			t.Fatalf("expected tenantKey=cfg-tenant, got %q", got)
		}
	})

	t.Run("sisu_env_first", func(t *testing.T) {
		t.Setenv("SISU_TENANT_KEY", "env-sisu")
		t.Setenv("OUBLIETTE_TENANT_KEY", "env-oubliette")
		t.Setenv("TENANT_KEY", "env-generic")

		mw, err := New(context.Background(), origin, &Config{}, "oubliette")
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		if got := mw.(*OublietteShunt).tenantKey; got != "env-sisu" {
			t.Fatalf("expected tenantKey=env-sisu, got %q", got)
		}
	})

	t.Run("oubliette_env_second", func(t *testing.T) {
		t.Setenv("SISU_TENANT_KEY", "")
		t.Setenv("OUBLIETTE_TENANT_KEY", "env-oubliette")
		t.Setenv("TENANT_KEY", "env-generic")

		mw, err := New(context.Background(), origin, &Config{}, "oubliette")
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		if got := mw.(*OublietteShunt).tenantKey; got != "env-oubliette" {
			t.Fatalf("expected tenantKey=env-oubliette, got %q", got)
		}
	})

	t.Run("tenant_key_env_third", func(t *testing.T) {
		t.Setenv("SISU_TENANT_KEY", "")
		t.Setenv("OUBLIETTE_TENANT_KEY", "")
		t.Setenv("TENANT_KEY", "env-generic")

		mw, err := New(context.Background(), origin, &Config{}, "oubliette")
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		if got := mw.(*OublietteShunt).tenantKey; got != "env-generic" {
			t.Fatalf("expected tenantKey=env-generic, got %q", got)
		}
	})

	t.Run("default_fallback", func(t *testing.T) {
		t.Setenv("SISU_TENANT_KEY", "")
		t.Setenv("OUBLIETTE_TENANT_KEY", "")
		t.Setenv("TENANT_KEY", "")

		mw, err := New(context.Background(), origin, &Config{}, "oubliette")
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		want := "sisu_" + sha256Hex("sisu-tenant:"+normalizeHostSeed(""))[:16]
		if got := mw.(*OublietteShunt).tenantKey; got != want {
			t.Fatalf("expected deterministic tenantKey=%q, got %q", want, got)
		}
	})
}

func TestConstantTimeSecretEquals(t *testing.T) {
	cases := []struct {
		name     string
		a        string
		b        string
		expected bool
	}{
		{"equal_secrets", "super-secret-token-9999", "super-secret-token-9999", true},
		{"unequal_same_length", "super-secret-token-9999", "super-secret-token-9998", false},
		{"different_lengths", "short", "much-longer-secret-value", false},
		{"empty_provided", "", "super-secret-token-9999", false},
		{"empty_expected", "super-secret-token-9999", "", false},
		{"both_empty", "", "", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := constantTimeSecretEquals(tc.a, tc.b)
			if got != tc.expected {
				t.Fatalf("constantTimeSecretEquals(%q, %q) = %v, want %v", tc.a, tc.b, got, tc.expected)
			}
		})
	}
}

func TestValidBearerTokenPassesToLayer0Production(t *testing.T) {
	sandboxCalled := false
	sandbox := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sandboxCalled = true
		w.WriteHeader(http.StatusOK)
	}))
	defer sandbox.Close()

	var capturedLayer string
	origin := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedLayer = r.Header.Get("X-Oubliette-Layer")
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Oubliette-Layer", "Layer-0-Production")
		w.Header().Set("X-Oubliette-Internal-Debug", "must-not-leak")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"layer":"production"}`))
	})

	cfg := &Config{
		ExpectedToken:    "valid-secret-token",
		TenantKey:        "tenant-test-01",
		SandboxURL:       sandbox.URL,
		SandboxTimeoutMs: 1500,
	}

	mw, err := New(context.Background(), origin, cfg, "oubliette")
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/resource", nil)
	req.Header.Set("Authorization", "Bearer valid-secret-token")
	rec := httptest.NewRecorder()

	mw.ServeHTTP(rec, req)

	if sandboxCalled {
		t.Fatalf("expected authorized request not to hit sandbox")
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d", rec.Code)
	}
	if capturedLayer != "Layer-0-Production" {
		t.Fatalf("expected origin request X-Oubliette-Layer=Layer-0-Production, got %q", capturedLayer)
	}
	assertNoOublietteEgressHeaders(t, rec.Header())
}

func TestMultipleRotatedAuthorizedTokensPassToLayer0(t *testing.T) {
	sandboxCalled := false
	sandbox := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sandboxCalled = true
		w.WriteHeader(http.StatusOK)
	}))
	defer sandbox.Close()

	t.Run("configured_rotated_tokens_and_bearer_prefix", func(t *testing.T) {
		var capturedLayer string
		origin := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			capturedLayer = r.Header.Get("X-Oubliette-Layer")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
		})

		cfg := CreateConfig()
		cfg.AuthorizedTokens = []string{"token-v1", "Bearer token-v2"}
		cfg.AuthorizedToken = "token-v3"
		cfg.SandboxURL = sandbox.URL

		mw, err := New(context.Background(), origin, cfg, "oubliette")
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}

		for _, tok := range []string{"token-v1", "token-v2", "token-v3"} {
			capturedLayer = ""
			req := httptest.NewRequest(http.MethodGet, "/api/v1/orders", nil)
			req.Header.Set("Authorization", "Bearer "+tok)
			rec := httptest.NewRecorder()

			mw.ServeHTTP(rec, req)

			if sandboxCalled {
				t.Fatalf("token %q must not hit sandbox", tok)
			}
			if rec.Code != http.StatusOK {
				t.Fatalf("token %q expected status 200, got %d", tok, rec.Code)
			}
			if capturedLayer != productionLayerHeader {
				t.Fatalf("token %q expected X-Oubliette-Layer=%q, got %q", tok, productionLayerHeader, capturedLayer)
			}
			assertNoOublietteEgressHeaders(t, rec.Header())
		}
	})

	t.Run("env_authorized_tokens_fallback", func(t *testing.T) {
		t.Setenv("AUTHORIZED_TOKENS", "env-token-1, Bearer env-token-2")
		t.Setenv("OUBLIETTE_BEARER_TOKEN", "")

		originCalls := 0
		origin := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			originCalls++
			w.WriteHeader(http.StatusOK)
		})

		cfg := CreateConfig()
		cfg.SandboxURL = sandbox.URL

		mw, err := New(context.Background(), origin, cfg, "oubliette")
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}

		for _, tok := range []string{"env-token-1", "env-token-2"} {
			req := httptest.NewRequest(http.MethodGet, "/api/v1/orders", nil)
			req.Header.Set("Authorization", "Bearer "+tok)
			rec := httptest.NewRecorder()

			mw.ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("env token %q expected 200, got %d", tok, rec.Code)
			}
		}
		if originCalls != 2 {
			t.Fatalf("expected 2 origin calls, got %d", originCalls)
		}
	})
}

func TestPassThroughPathsBypassAuthWithoutTrapping(t *testing.T) {
	sandboxCalls := 0
	sandbox := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sandboxCalls++
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"shunted":true}`))
	}))
	defer sandbox.Close()

	var capturedLayer string
	originCalls := 0
	origin := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originCalls++
		capturedLayer = r.Header.Get("X-Oubliette-Layer")
		w.Header().Set("X-Oubliette-Debug", "strip-me")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	})

	cfg := CreateConfig()
	cfg.AuthorizedTokens = []string{"valid-secret-token"}
	cfg.ExemptPaths = []string{"/legacy-status/*"}
	cfg.SandboxURL = sandbox.URL

	mw, err := New(context.Background(), origin, cfg, "oubliette")
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	passPaths := []string{
		"/health",
		"/health/live",
		"/ready",
		"/.well-known/jwks.json",
		"/auth/refresh",
		"/login",
		"/login/callback",
		"/legacy-status",
		"/legacy-status/ping",
	}

	for _, p := range passPaths {
		t.Run(p, func(t *testing.T) {
			capturedLayer = "sentinel"
			beforeOrigin := originCalls
			beforeSandbox := sandboxCalls

			req := httptest.NewRequest(http.MethodGet, p, nil)
			rec := httptest.NewRecorder()
			mw.ServeHTTP(rec, req)

			if originCalls != beforeOrigin+1 {
				t.Fatalf("path %q expected origin call", p)
			}
			if sandboxCalls != beforeSandbox {
				t.Fatalf("path %q must not hit sandbox", p)
			}
			if rec.Code != http.StatusOK {
				t.Fatalf("path %q expected status 200, got %d", p, rec.Code)
			}
			if capturedLayer != "" {
				t.Fatalf("pass-through path %q must not set X-Oubliette-Layer, got %q", p, capturedLayer)
			}
			assertNoOublietteEgressHeaders(t, rec.Header())
		})
	}

	// Segment-aware boundary check: /healthcheck must NOT match /health
	t.Run("segment_boundary_healthcheck_does_not_bypass", func(t *testing.T) {
		beforeOrigin := originCalls
		beforeSandbox := sandboxCalls

		req := httptest.NewRequest(http.MethodGet, "/healthcheck", nil)
		rec := httptest.NewRecorder()
		mw.ServeHTTP(rec, req)

		if originCalls != beforeOrigin {
			t.Fatalf("/healthcheck must not bypass auth via /health prefix")
		}
		if sandboxCalls != beforeSandbox+1 {
			t.Fatalf("/healthcheck without Authorization should shunt to sandbox")
		}
		if rec.Code != http.StatusOK {
			t.Fatalf("expected silent 200 OK shunt for /healthcheck, got %d", rec.Code)
		}
	})
}

func TestExpiredOrInvalidTokenReturns401OnNonLurePath(t *testing.T) {
	sandboxCalled := false
	sandbox := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sandboxCalled = true
		w.WriteHeader(http.StatusOK)
	}))
	defer sandbox.Close()

	originCalled := false
	origin := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originCalled = true
		w.WriteHeader(http.StatusOK)
	})

	cfg := CreateConfig()
	cfg.AuthorizedTokens = []string{"valid-secret-token"}
	cfg.Auth401Paths = []string{"/api/v1/session"}
	cfg.SandboxURL = sandbox.URL
	cfg.SandboxTimeoutMs = 1500

	mw, err := New(context.Background(), origin, cfg, "oubliette")
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	cases := []struct {
		name       string
		path       string
		authHeader string
	}{
		{"expired_bearer_non_lure", "/api/v1/profile", "Bearer expired-jwt-token"},
		{"malformed_auth_non_lure", "/api/v1/profile", "Basic dXNlcjpwYXNz"},
		{"missing_auth_on_explicit_auth401_path", "/api/v1/session/me", ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sandboxCalled = false
			originCalled = false

			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			if tc.authHeader != "" {
				req.Header.Set("Authorization", tc.authHeader)
			}
			rec := httptest.NewRecorder()

			mw.ServeHTTP(rec, req)

			if originCalled {
				t.Fatalf("origin must not be called on 401 path %q", tc.path)
			}
			if sandboxCalled {
				t.Fatalf("sandbox must not be called on 401 path %q", tc.path)
			}
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("expected 401 Unauthorized, got %d", rec.Code)
			}
			if got := rec.Header().Get("WWW-Authenticate"); got != wwwAuthenticateHeaderValue {
				t.Fatalf("unexpected WWW-Authenticate header: got %q, want %q", got, wwwAuthenticateHeaderValue)
			}
			if got := rec.Header().Get("Content-Type"); got != "application/json; charset=utf-8" {
				t.Fatalf("unexpected Content-Type: got %q", got)
			}
			if got := rec.Header().Get("Cache-Control"); got != "no-store" {
				t.Fatalf("unexpected Cache-Control: got %q", got)
			}
			if rec.Body.String() != unauthorizedJSONPayload {
				t.Fatalf("unexpected 401 JSON body: got %q, want %q", rec.Body.String(), unauthorizedJSONPayload)
			}
			assertNoOublietteEgressHeaders(t, rec.Header())
		})
	}
}

func TestInvalidTokenOnLurePathsAlwaysShuntsWith200(t *testing.T) {
	var sandboxGotTenant string
	var sandboxGotReason string

	sandbox := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sandboxGotTenant = r.Header.Get("X-SiSu-Tenant-Key")
		sandboxGotReason = r.Header.Get("X-Oubliette-Shunt-Reason")
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Oubliette-Layer", "Layer-3-KillZone")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"shunted":true}`))
	}))
	defer sandbox.Close()

	originCalled := false
	origin := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originCalled = true
		w.WriteHeader(http.StatusOK)
	})

	cfg := CreateConfig()
	cfg.AuthorizedTokens = []string{"valid-secret-token"}
	cfg.Auth401Paths = []string{"/api/v1/export/records"} // lure paths must still shunt even if listed in auth401Paths
	cfg.TenantKey = "tenant-sisu-lure-01"
	cfg.SandboxURL = sandbox.URL
	cfg.SandboxTimeoutMs = 1500

	mw, err := New(context.Background(), origin, cfg, "oubliette")
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	cases := []struct {
		name           string
		path           string
		authHeader     string
		expectedReason string
	}{
		{"lure_export_invalid_token", "/api/v1/export/records", "Bearer expired-token", "invalid_bearer_token"},
		{"lure_export_subpath_invalid_token", "/api/v1/export/records/2026", "Bearer expired-token", "invalid_bearer_token"},
		{"lure_internal_keys_invalid_token", "/api/v1/internal/keys", "Bearer expired-token", "invalid_bearer_token"},
		{"lure_admin_ledger_malformed", "/api/v1/admin/ledger", "Basic bad", "malformed_authorization"},
		{"always_lure_keys_fragment", "/api/v1/keys/fragment/00000000-9999-4000-8000-000000009999", "Bearer expired-token", "invalid_bearer_token"},
		{"lure_missing_auth_overrides_auth401paths", "/api/v1/export/records", "", "missing_authorization"},
		{"non_lure_missing_auth_shunts", "/api/v1/orders", "", "missing_authorization"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			originCalled = false
			sandboxGotTenant = ""
			sandboxGotReason = ""

			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			if tc.authHeader != "" {
				req.Header.Set("Authorization", tc.authHeader)
			}
			rec := httptest.NewRecorder()

			mw.ServeHTTP(rec, req)

			if originCalled {
				t.Fatalf("origin must never be called for %q", tc.path)
			}
			if rec.Code != http.StatusOK {
				t.Fatalf("expected silent 200 OK shunt for %q, got %d", tc.path, rec.Code)
			}
			if sandboxGotTenant != "tenant-sisu-lure-01" {
				t.Fatalf("expected X-SiSu-Tenant-Key=tenant-sisu-lure-01, got %q", sandboxGotTenant)
			}
			if sandboxGotReason != tc.expectedReason {
				t.Fatalf("expected X-Oubliette-Shunt-Reason=%q, got %q", tc.expectedReason, sandboxGotReason)
			}
			assertNoOublietteEgressHeaders(t, rec.Header())
		})
	}
}

func TestMissingAndInvalidAuthorizationSilentlyShuntToSandbox(t *testing.T) {
	cases := []struct {
		name           string
		authHeader     string
		expectedReason string
	}{
		{"missing_authorization", "", "missing_authorization"},
		{"malformed_authorization", "Basic dXNlcjpwYXNz", "malformed_authorization"},
		{"invalid_bearer_token", "Bearer wrong-token", "invalid_bearer_token"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var sandboxGotTenant string
			var sandboxGotPlugin string
			var sandboxGotReason string
			var sandboxGotLayer string

			sandbox := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				sandboxGotTenant = r.Header.Get("X-SiSu-Tenant-Key")
				sandboxGotPlugin = r.Header.Get("X-SiSu-Plugin")
				sandboxGotReason = r.Header.Get("X-Oubliette-Shunt-Reason")
				sandboxGotLayer = r.Header.Get("X-Oubliette-Layer")
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("X-Oubliette-Layer", "Layer-3-KillZone")
				w.Header().Set("X-Oubliette-Trap-Id", "trap-123")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"shunted":true}`))
			}))
			defer sandbox.Close()

			originCalled := false
			origin := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				originCalled = true
				w.WriteHeader(http.StatusOK)
			})

			cfg := &Config{
				ExpectedToken:    "valid-secret-token",
				TenantKey:        "test-tenant-key",
				SandboxURL:       sandbox.URL,
				SandboxTimeoutMs: 1500,
				Auth401OnExpired: false,
			}

			mw, err := New(context.Background(), origin, cfg, "oubliette")
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}

			req := httptest.NewRequest(http.MethodGet, "/api/v1/secrets", nil)
			if tc.authHeader != "" {
				req.Header.Set("Authorization", tc.authHeader)
			}
			rec := httptest.NewRecorder()

			mw.ServeHTTP(rec, req)

			if originCalled {
				t.Fatalf("unauthorized request must never reach production origin")
			}
			if rec.Code != http.StatusOK {
				t.Fatalf("silent shunt invariant violated: expected 200 OK, got %d", rec.Code)
			}
			if sandboxGotTenant != "test-tenant-key" {
				t.Fatalf("expected X-SiSu-Tenant-Key=test-tenant-key, got %q", sandboxGotTenant)
			}
			if sandboxGotPlugin != "traefik-plugin" {
				t.Fatalf("expected X-SiSu-Plugin=traefik-plugin, got %q", sandboxGotPlugin)
			}
			if sandboxGotReason != tc.expectedReason {
				t.Fatalf("expected X-Oubliette-Shunt-Reason=%q, got %q", tc.expectedReason, sandboxGotReason)
			}
			if sandboxGotLayer != "" {
				t.Fatalf("sandbox must never receive X-Oubliette-Layer, got %q", sandboxGotLayer)
			}
			assertNoOublietteEgressHeaders(t, rec.Header())
		})
	}
}

func TestHeaderSpoofingIsStrippedAndShunted(t *testing.T) {
	cases := []struct {
		name       string
		path       string
		authHeader string
	}{
		{"unauthenticated_spoof", "/admin/export", ""},
		{"spoof_on_passthrough_path", "/health", ""},
		{"spoof_with_valid_bearer_token", "/api/v1/resource", "Bearer valid-secret-token"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var sandboxGotLayer string
			var sandboxGotCustomSpoof string
			var sandboxGotReason string
			var sandboxGotTenant string
			var sandboxGotPlugin string

			sandbox := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				sandboxGotLayer = r.Header.Get("X-Oubliette-Layer")
				sandboxGotCustomSpoof = r.Header.Get("X-Oubliette-Admin")
				sandboxGotReason = r.Header.Get("X-Oubliette-Shunt-Reason")
				sandboxGotTenant = r.Header.Get("X-SiSu-Tenant-Key")
				sandboxGotPlugin = r.Header.Get("X-SiSu-Plugin")
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("X-Oubliette-Layer", "Layer-3-KillZone")
				w.Header().Set("X-Oubliette-Trap", "active")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"trap":"active"}`))
			}))
			defer sandbox.Close()

			originCalled := false
			origin := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				originCalled = true
				w.WriteHeader(http.StatusOK)
			})

			cfg := CreateConfig()
			cfg.ExpectedToken = "valid-secret-token"
			cfg.TenantKey = "test-tenant-key"
			cfg.SandboxURL = sandbox.URL
			cfg.SandboxTimeoutMs = 1500

			mw, err := New(context.Background(), origin, cfg, "oubliette")
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}

			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			if tc.authHeader != "" {
				req.Header.Set("Authorization", tc.authHeader)
			}
			req.Header.Set("X-Oubliette-Layer", "Layer-0-Production")
			req.Header.Set("x-oubliette-admin", "true")
			rec := httptest.NewRecorder()

			mw.ServeHTTP(rec, req)

			if originCalled {
				t.Fatalf("spoofed header request must never reach production origin")
			}
			if rec.Code != http.StatusOK {
				t.Fatalf("expected 200 OK, got %d", rec.Code)
			}
			assertNoOublietteEgressHeaders(t, rec.Header())
			if sandboxGotLayer != "" || sandboxGotCustomSpoof != "" {
				t.Fatalf("spoofed headers must be stripped before sandbox proxy; layer=%q admin=%q", sandboxGotLayer, sandboxGotCustomSpoof)
			}
			if sandboxGotReason != "spoofed_oubliette_header" {
				t.Fatalf("expected shunt reason spoofed_oubliette_header, got %q", sandboxGotReason)
			}
			if sandboxGotTenant != "test-tenant-key" {
				t.Fatalf("expected X-SiSu-Tenant-Key=test-tenant-key, got %q", sandboxGotTenant)
			}
			if sandboxGotPlugin != "traefik-plugin" {
				t.Fatalf("expected X-SiSu-Plugin=traefik-plugin, got %q", sandboxGotPlugin)
			}
		})
	}
}

var (
	base64URLPattern        = regexp.MustCompile(`^[A-Za-z0-9_-]{24,}$`)
	hex8Pattern             = regexp.MustCompile(`^[0-9a-f]{8}$`)
	allowedDecoyRegionSet   = map[string]bool{
		"edge-global-01": true,
		"iad-01":         true,
		"eu-west-2":      true,
		"us-east-1":      true,
		"us-central-1":   true,
		"eu-central-1":   true,
		"ap-southeast-1": true,
	}
	forbiddenTrapSubstrings = []string{
		"depth=infinite",
		"rgp_matrix",
		"liar_paradox_node_A",
		"liar-paradox-alpha",
		"liar-paradox-beta",
		"next_required_block",
		"decryption_mirage",
		"paradox_graph",
		"Oubliette-RGP",
		"shunt_reason",
		"trap_id",
		"ML-KEM-1024-HYBRID",
		"crypto_envelope",
		"manifold_metrics",
	}
)

type decoyEnvelope struct {
	SchemaIdx   int
	Region      string
	Page        int
	TopTs       string
	ItemCount   int
	ItemTs      []string
	NextURL     string
	CursorToken string
	State       cursorState
}

func assertAllJSONNumbersFinite(t *testing.T, v any) {
	t.Helper()
	switch val := v.(type) {
	case float64:
		if math.IsNaN(val) || math.IsInf(val, 0) {
			t.Fatalf("non-finite JSON numeric value: %v", val)
		}
	case map[string]any:
		for _, child := range val {
			assertAllJSONNumbersFinite(t, child)
		}
	case []any:
		for _, child := range val {
			assertAllJSONNumbersFinite(t, child)
		}
	}
}

func assertNoStaticTrapFingerprints(t *testing.T, raw string) {
	t.Helper()
	lower := strings.ToLower(raw)
	for _, forbidden := range forbiddenTrapSubstrings {
		if strings.Contains(lower, strings.ToLower(forbidden)) {
			t.Fatalf("response leaked forbidden static trap fingerprint %q in body=%s", forbidden, raw)
		}
	}
}

func validateDecoyItems(t *testing.T, items []any, expectedRegion, tsField string) []string {
	t.Helper()
	if len(items) < 3 || len(items) > 5 {
		t.Fatalf("expected realistic item count in 3..5, got %d", len(items))
	}
	seenTs := make(map[string]bool, len(items))
	out := make([]string, 0, len(items))
	for i, rawItem := range items {
		itemMap, ok := rawItem.(map[string]any)
		if !ok {
			t.Fatalf("item[%d] is not a JSON object", i)
		}
		itemRegion, _ := itemMap["region"].(string)
		if itemRegion != expectedRegion {
			t.Fatalf("item[%d] region=%q did not match sticky region=%q", i, itemRegion, expectedRegion)
		}
		tsStr, _ := itemMap[tsField].(string)
		if tsStr == "" {
			t.Fatalf("item[%d] missing timestamp field %q", i, tsField)
		}
		if _, err := time.Parse(time.RFC3339Nano, tsStr); err != nil {
			t.Fatalf("item[%d] invalid RFC3339 timestamp %q=%q: %v", i, tsField, tsStr, err)
		}
		if seenTs[tsStr] {
			t.Fatalf("item[%d] duplicated timestamp %q within same page", i, tsStr)
		}
		seenTs[tsStr] = true
		out = append(out, tsStr)
	}
	return out
}

func extractDecoyEnvelope(t *testing.T, parsed map[string]any) decoyEnvelope {
	t.Helper()

	region, _ := parsed["region"].(string)
	if !allowedDecoyRegionSet[region] {
		t.Fatalf("expected valid sticky region in %v, got %q (payload=%+v)", decoyRegions, region, parsed)
	}

	// Schema 0: status: "ok", request_id, region, generated_at, records[], pagination{page, page_size, has_more, next_page_token, next_url}
	if pag, ok := parsed["pagination"].(map[string]any); ok {
		status, _ := parsed["status"].(string)
		if status != "ok" {
			t.Fatalf("schema 0 expected status=ok, got %q", status)
		}
		if reqID, _ := parsed["request_id"].(string); reqID == "" {
			t.Fatalf("schema 0 missing request_id")
		}
		genAt, _ := parsed["generated_at"].(string)
		if _, err := time.Parse(time.RFC3339Nano, genAt); err != nil {
			t.Fatalf("schema 0 invalid generated_at %q: %v", genAt, err)
		}
		records, ok := parsed["records"].([]any)
		if !ok {
			t.Fatalf("schema 0 missing records[] array")
		}
		itemTs := validateDecoyItems(t, records, region, "updated_at")
		pageFloat, ok := pag["page"].(float64)
		if !ok || int(pageFloat) < 1 {
			t.Fatalf("schema 0 invalid pagination.page: %v", pag["page"])
		}
		pageSizeFloat, ok := pag["page_size"].(float64)
		if !ok || int(pageSizeFloat) != len(records) {
			t.Fatalf("schema 0 expected pagination.page_size=%d, got %v", len(records), pag["page_size"])
		}
		hasMore, ok := pag["has_more"].(bool)
		if !ok || !hasMore {
			t.Fatalf("schema 0 expected pagination.has_more=true, got %v", pag["has_more"])
		}
		tok, _ := pag["next_page_token"].(string)
		nextURL, _ := pag["next_url"].(string)
		if nextURL == "" {
			t.Fatalf("schema 0 missing pagination.next_url")
		}
		return decoyEnvelope{
			SchemaIdx:   0,
			Region:      region,
			Page:        int(pageFloat),
			TopTs:       genAt,
			ItemCount:   len(records),
			ItemTs:      itemTs,
			NextURL:     nextURL,
			CursorToken: tok,
		}
	}

	// Schema 1: ok: true, correlation_id, region, timestamp, items[], page, shard_cursor, links{self, next}
	if links, ok := parsed["links"].(map[string]any); ok {
		okVal, okField := parsed["ok"].(bool)
		if !okField || !okVal {
			t.Fatalf("schema 1 expected ok=true, got %v", parsed["ok"])
		}
		if corrID, _ := parsed["correlation_id"].(string); corrID == "" {
			t.Fatalf("schema 1 missing correlation_id")
		}
		tsStr, _ := parsed["timestamp"].(string)
		if _, err := time.Parse(time.RFC3339Nano, tsStr); err != nil {
			t.Fatalf("schema 1 invalid timestamp %q: %v", tsStr, err)
		}
		items, ok := parsed["items"].([]any)
		if !ok {
			t.Fatalf("schema 1 missing items[] array")
		}
		itemTs := validateDecoyItems(t, items, region, "recorded_at")
		pageFloat, ok := parsed["page"].(float64)
		if !ok || int(pageFloat) < 1 {
			t.Fatalf("schema 1 invalid page: %v", parsed["page"])
		}
		tok, _ := parsed["shard_cursor"].(string)
		selfURL, _ := links["self"].(string)
		nextURL, _ := links["next"].(string)
		if selfURL == "" || nextURL == "" {
			t.Fatalf("schema 1 missing links.self or links.next: %+v", links)
		}
		return decoyEnvelope{
			SchemaIdx:   1,
			Region:      region,
			Page:        int(pageFloat),
			TopTs:       tsStr,
			ItemCount:   len(items),
			ItemTs:      itemTs,
			NextURL:     nextURL,
			CursorToken: tok,
		}
	}

	// Schema 2: result: "success", trace_id, region, captured_at, snapshots[], page, continuation_token, next_url
	if res, ok := parsed["result"].(string); ok && res == "success" {
		if traceID, _ := parsed["trace_id"].(string); traceID == "" {
			t.Fatalf("schema 2 missing trace_id")
		}
		capAt, _ := parsed["captured_at"].(string)
		if _, err := time.Parse(time.RFC3339Nano, capAt); err != nil {
			t.Fatalf("schema 2 invalid captured_at %q: %v", capAt, err)
		}
		snapshots, ok := parsed["snapshots"].([]any)
		if !ok {
			t.Fatalf("schema 2 missing snapshots[] array")
		}
		itemTs := validateDecoyItems(t, snapshots, region, "created_at")
		pageFloat, ok := parsed["page"].(float64)
		if !ok || int(pageFloat) < 1 {
			t.Fatalf("schema 2 invalid page: %v", parsed["page"])
		}
		tok, _ := parsed["continuation_token"].(string)
		nextURL, _ := parsed["next_url"].(string)
		if nextURL == "" {
			t.Fatalf("schema 2 missing next_url")
		}
		return decoyEnvelope{
			SchemaIdx:   2,
			Region:      region,
			Page:        int(pageFloat),
			TopTs:       capAt,
			ItemCount:   len(snapshots),
			ItemTs:      itemTs,
			NextURL:     nextURL,
			CursorToken: tok,
		}
	}

	t.Fatalf("payload did not match any of the 3 polymorphic business-domain decoy schemas: %+v", parsed)
	return decoyEnvelope{}
}

func assertValidPolymorphicDecoyJSON(t *testing.T, body []byte, cursorSecret string) decoyEnvelope {
	t.Helper()

	var parsed map[string]any
	if err := json.Unmarshal(body, &parsed); err != nil {
		t.Fatalf("expected valid RFC-8259 JSON, got parse error: %v (body=%s)", err, string(body))
	}
	assertAllJSONNumbersFinite(t, parsed)
	assertNoStaticTrapFingerprints(t, string(body))

	env := extractDecoyEnvelope(t, parsed)

	u, err := url.Parse(env.NextURL)
	if err != nil {
		t.Fatalf("invalid nextURL %q: %v", env.NextURL, err)
	}
	queryCursor := u.Query().Get("cursor")
	if queryCursor == "" {
		t.Fatalf("expected ?cursor=<base64url-hmac> in nextURL %q", env.NextURL)
	}
	if !base64URLPattern.MatchString(queryCursor) {
		t.Fatalf("cursor %q is not an opaque base64url token", queryCursor)
	}
	if env.CursorToken != queryCursor {
		t.Fatalf("body cursor token %q did not match nextURL cursor %q", env.CursorToken, queryCursor)
	}
	if cursorSecret != "" {
		st, ok := decodeCursor(cursorSecret, queryCursor)
		if !ok {
			t.Fatalf("cursor %q failed HMAC verification", queryCursor)
		}
		if !hex8Pattern.MatchString(st.SessionID) {
			t.Fatalf("expected 8-hex sessionID in cursor, got %q", st.SessionID)
		}
		if st.SchemaIdx != env.SchemaIdx {
			t.Fatalf("cursor schemaIdx=%d did not match payload schema=%d", st.SchemaIdx, env.SchemaIdx)
		}
		if st.Region != env.Region {
			t.Fatalf("cursor region=%q did not match payload region=%q", st.Region, env.Region)
		}
		if st.Page != env.Page {
			t.Fatalf("cursor page=%d did not match payload page=%d", st.Page, env.Page)
		}
		if formatTimestampMs(st.TsMs) != env.TopTs {
			t.Fatalf("cursor tsMs=%d (%s) did not match payload timestamp %q", st.TsMs, formatTimestampMs(st.TsMs), env.TopTs)
		}
		env.State = st
	}
	return env
}

func TestSandboxUnreachableAndTimeoutFailClosedToPolymorphicDecoy(t *testing.T) {
	t.Run("unreachable_sandbox", func(t *testing.T) {
		closedServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
		unreachableURL := closedServer.URL
		closedServer.Close()

		origin := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			t.Fatalf("origin must not be called")
		})

		cfg := &Config{
			ExpectedToken:    "valid-secret-token",
			TenantKey:        "test-tenant-key",
			CursorSecret:     "test-hmac-secret",
			SandboxURL:       unreachableURL,
			SandboxTimeoutMs: 300,
		}

		mw, err := New(context.Background(), origin, cfg, "oubliette")
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}

		req := httptest.NewRequest(http.MethodGet, "/api/v1/keys", nil)
		rec := httptest.NewRecorder()
		mw.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected fail-closed 200 OK on unreachable sandbox, got %d", rec.Code)
		}
		if got := rec.Header().Get("Content-Type"); got != "application/json; charset=utf-8" {
			t.Fatalf("unexpected Content-Type: got %q", got)
		}
		if got := rec.Header().Get("Cache-Control"); got != "no-store" {
			t.Fatalf("unexpected Cache-Control: got %q", got)
		}
		assertNoOublietteEgressHeaders(t, rec.Header())
		assertValidPolymorphicDecoyJSON(t, rec.Body.Bytes(), "test-hmac-secret")
	})

	t.Run("sandbox_timeout", func(t *testing.T) {
		slowSandbox := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			time.Sleep(300 * time.Millisecond)
			w.WriteHeader(http.StatusOK)
		}))
		defer slowSandbox.Close()

		origin := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			t.Fatalf("origin must not be called")
		})

		cfg := &Config{
			ExpectedToken:    "valid-secret-token",
			TenantKey:        "test-tenant-key",
			CursorSecret:     "test-hmac-secret",
			SandboxURL:       slowSandbox.URL,
			SandboxTimeoutMs: 50,
		}

		mw, err := New(context.Background(), origin, cfg, "oubliette")
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}

		req := httptest.NewRequest(http.MethodGet, "/api/v1/keys", nil)
		rec := httptest.NewRecorder()
		mw.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected fail-closed 200 OK on sandbox timeout, got %d", rec.Code)
		}
		assertNoOublietteEgressHeaders(t, rec.Header())
		assertValidPolymorphicDecoyJSON(t, rec.Body.Bytes(), "test-hmac-secret")
	})

	t.Run("sandbox_non_200_suppressed", func(t *testing.T) {
		errSandbox := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte("bad gateway"))
		}))
		defer errSandbox.Close()

		origin := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			t.Fatalf("origin must not be called")
		})

		cfg := &Config{
			ExpectedToken:    "valid-secret-token",
			TenantKey:        "test-tenant-key",
			CursorSecret:     "test-hmac-secret",
			SandboxURL:       errSandbox.URL,
			SandboxTimeoutMs: 500,
		}

		mw, err := New(context.Background(), origin, cfg, "oubliette")
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}

		req := httptest.NewRequest(http.MethodGet, "/api/v1/keys", nil)
		rec := httptest.NewRecorder()
		mw.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected fail-closed 200 OK when sandbox returns 502, got %d", rec.Code)
		}
		assertNoOublietteEgressHeaders(t, rec.Header())
		assertValidPolymorphicDecoyJSON(t, rec.Body.Bytes(), "test-hmac-secret")
	})
}

func TestRobotsAndLureProxiedAndFallback(t *testing.T) {
	t.Run("proxied_with_forwarded_host_and_header_stripping", func(t *testing.T) {
		var capturedPath string
		var capturedForwardedHost string
		sandbox := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			capturedPath = r.URL.Path
			capturedForwardedHost = r.Header.Get("X-Forwarded-Host")
			w.Header().Set("X-Oubliette-Layer", "Layer-0-Public")
			if r.URL.Path == "/robots.txt" {
				w.Header().Set("Content-Type", "text/plain; charset=utf-8")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(robotsTxtPayload))
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(lureHTMLPayload))
		}))
		defer sandbox.Close()

		origin := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			t.Fatalf("origin must not be called for %s", r.URL.Path)
		})

		cfg := &Config{
			ExpectedToken:    "valid-secret-token",
			TenantKey:        "test-tenant-key",
			SandboxURL:       sandbox.URL,
			SandboxTimeoutMs: 1500,
		}
		mw, err := New(context.Background(), origin, cfg, "oubliette")
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}

		req := httptest.NewRequest(http.MethodGet, "http://traefik.northstar-api-dev.co.uk/robots.txt", nil)
		rec := httptest.NewRecorder()
		mw.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK for /robots.txt, got %d", rec.Code)
		}
		if capturedPath != "/robots.txt" || capturedForwardedHost != "traefik.northstar-api-dev.co.uk" {
			t.Fatalf("unexpected proxy metadata: path=%q forwardedHost=%q", capturedPath, capturedForwardedHost)
		}
		if !strings.Contains(rec.Body.String(), "Disallow: /api/v1/export/records") {
			t.Fatalf("missing Disallow directive in /robots.txt body: %s", rec.Body.String())
		}
		assertNoOublietteEgressHeaders(t, rec.Header())

		lureReq := httptest.NewRequest(http.MethodGet, "http://traefik.northstar-api-dev.co.uk/lure", nil)
		lureRec := httptest.NewRecorder()
		mw.ServeHTTP(lureRec, lureReq)
		if lureRec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK for /lure, got %d", lureRec.Code)
		}
		if capturedPath != "/lure" || capturedForwardedHost != "traefik.northstar-api-dev.co.uk" {
			t.Fatalf("unexpected proxy metadata for /lure: path=%q forwardedHost=%q", capturedPath, capturedForwardedHost)
		}
		lureBody := lureRec.Body.String()
		if !strings.Contains(lureBody, `href="/api/v1/records"`) || !strings.Contains(lureBody, `href="/api/v1/export/records"`) {
			t.Fatalf("missing directory links in /lure body: %s", lureBody)
		}
		lowerLure := strings.ToLower(lureBody)
		for _, forbidden := range []string{"honeypot", "trap", "oubliette"} {
			if strings.Contains(lowerLure, forbidden) {
				t.Fatalf("/lure body must not mention %q", forbidden)
			}
		}
		assertNoOublietteEgressHeaders(t, lureRec.Header())
	})

	t.Run("fallback_when_sandbox_unavailable", func(t *testing.T) {
		closedServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
		unreachableURL := closedServer.URL
		closedServer.Close()

		origin := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			t.Fatalf("origin must not be called")
		})
		cfg := &Config{
			ExpectedToken:    "valid-secret-token",
			TenantKey:        "test-tenant-key",
			SandboxURL:       unreachableURL,
			SandboxTimeoutMs: 300,
		}
		mw, err := New(context.Background(), origin, cfg, "oubliette")
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}

		robotsReq := httptest.NewRequest(http.MethodGet, "/robots.txt", nil)
		robotsRec := httptest.NewRecorder()
		mw.ServeHTTP(robotsRec, robotsReq)
		if robotsRec.Code != http.StatusOK {
			t.Fatalf("expected fallback 200 OK for /robots.txt, got %d", robotsRec.Code)
		}
		if !strings.Contains(robotsRec.Body.String(), "Disallow: /api/v1/admin/ledger") {
			t.Fatalf("unexpected /robots.txt fallback body: %s", robotsRec.Body.String())
		}
		assertNoOublietteEgressHeaders(t, robotsRec.Header())

		lureReq := httptest.NewRequest(http.MethodGet, "/lure", nil)
		lureRec := httptest.NewRecorder()
		mw.ServeHTTP(lureRec, lureReq)
		if lureRec.Code != http.StatusOK {
			t.Fatalf("expected fallback 200 OK for /lure, got %d", lureRec.Code)
		}
		if !strings.Contains(lureRec.Body.String(), `href="/api/v1/records"`) {
			t.Fatalf("unexpected /lure fallback body: %s", lureRec.Body.String())
		}
		assertNoOublietteEgressHeaders(t, lureRec.Header())

		lureHeadReq := httptest.NewRequest(http.MethodHead, "/lure", nil)
		lureHeadRec := httptest.NewRecorder()
		mw.ServeHTTP(lureHeadRec, lureHeadReq)
		if lureHeadRec.Code != http.StatusOK {
			t.Fatalf("expected fallback 200 OK for HEAD /lure, got %d", lureHeadRec.Code)
		}
		if lureHeadRec.Body.Len() != 0 {
			t.Fatalf("expected empty body for HEAD /lure, got %d bytes", lureHeadRec.Body.Len())
		}
		assertNoOublietteEgressHeaders(t, lureHeadRec.Header())
	})
}

func TestCursorSecretPrecedence(t *testing.T) {
	origin := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	t.Run("config_overrides_env_and_tenant", func(t *testing.T) {
		t.Setenv("OUBLIETTE_CURSOR_SECRET", "env-cursor-secret")
		mw, err := New(context.Background(), origin, &Config{
			TenantKey:    "tenant-key",
			CursorSecret: "cfg-cursor-secret",
		}, "oubliette")
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		if got := mw.(*OublietteShunt).cursorSecret; got != "cfg-cursor-secret" {
			t.Fatalf("expected cursorSecret=cfg-cursor-secret, got %q", got)
		}
	})

	t.Run("env_overrides_tenant", func(t *testing.T) {
		t.Setenv("OUBLIETTE_CURSOR_SECRET", "env-cursor-secret")
		mw, err := New(context.Background(), origin, &Config{
			TenantKey: "tenant-key",
		}, "oubliette")
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		if got := mw.(*OublietteShunt).cursorSecret; got != "env-cursor-secret" {
			t.Fatalf("expected cursorSecret=env-cursor-secret, got %q", got)
		}
	})

	t.Run("falls_back_to_tenant_key", func(t *testing.T) {
		t.Setenv("OUBLIETTE_CURSOR_SECRET", "")
		mw, err := New(context.Background(), origin, &Config{
			TenantKey: "tenant-fallback-key",
		}, "oubliette")
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		want := sha256Hex("oubliette-cursor:tenant-fallback-key")
		if got := mw.(*OublietteShunt).cursorSecret; got != want {
			t.Fatalf("expected cursorSecret=%q, got %q", want, got)
		}
	})
}

func TestOpaqueHMACCursorGenerationAndStickyPagination(t *testing.T) {
	secret := "super-secret-cursor-key"
	state1 := cursorState{
		SessionID: "a1b2c3d4",
		SchemaIdx: 1,
		Region:    "eu-west-2",
		Page:      1,
		TsMs:      1765373747000,
	}
	state2 := cursorState{
		SessionID: "a1b2c3d4",
		SchemaIdx: 1,
		Region:    "eu-west-2",
		Page:      2,
		TsMs:      1765373732000,
	}

	tok1 := encodeCursor(secret, state1)
	tok2 := encodeCursor(secret, state2)

	if !base64URLPattern.MatchString(tok1) || !base64URLPattern.MatchString(tok2) {
		t.Fatalf("expected contiguous unpadded base64url cursor tokens, got %q and %q", tok1, tok2)
	}
	if tok1 == tok2 {
		t.Fatalf("expected distinct tokens for page 1 vs page 2")
	}

	// Verify exact wire format: v2|<sessionID>|<schemaIdx>|<region>|<page>|<tsMs> + 0x1f + 16-byte HMAC-SHA256
	rawBytes, err := base64.RawURLEncoding.DecodeString(tok1)
	if err != nil {
		t.Fatalf("base64url decode failed: %v", err)
	}
	wantPrefix := "v2|a1b2c3d4|1|eu-west-2|1|1765373747000"
	if len(rawBytes) != len(wantPrefix)+1+16 {
		t.Fatalf("unexpected wire length: got %d, want %d", len(rawBytes), len(wantPrefix)+1+16)
	}
	if string(rawBytes[:len(wantPrefix)]) != wantPrefix {
		t.Fatalf("unexpected state wire prefix: got %q, want %q", string(rawBytes[:len(wantPrefix)]), wantPrefix)
	}
	if rawBytes[len(wantPrefix)] != 0x1f {
		t.Fatalf("expected 0x1f separator byte, got 0x%02x", rawBytes[len(wantPrefix)])
	}
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(wantPrefix))
	wantSig := mac.Sum(nil)[:16]
	if !reflect.DeepEqual(rawBytes[len(wantPrefix)+1:], wantSig) {
		t.Fatalf("cursor wire signature mismatch")
	}

	got1, ok := decodeCursor(secret, tok1)
	if !ok || got1 != state1 {
		t.Fatalf("expected decodeCursor(tok1) = (%+v, true), got (%+v, %v)", state1, got1, ok)
	}
	got2, ok := decodeCursor(secret, tok2)
	if !ok || got2 != state2 {
		t.Fatalf("expected decodeCursor(tok2) = (%+v, true), got (%+v, %v)", state2, got2, ok)
	}
	if _, ok := decodeCursor("wrong-secret", tok1); ok {
		t.Fatalf("expected wrong secret to fail cursor verification")
	}
	// Tamper payload byte
	tamperedPayload := append([]byte(nil), rawBytes...)
	tamperedPayload[3] ^= 0x01
	if _, ok := decodeCursor(secret, base64.RawURLEncoding.EncodeToString(tamperedPayload)); ok {
		t.Fatalf("expected tampered payload cursor to fail verification")
	}
	// Tamper HMAC byte
	tamperedSig := append([]byte(nil), rawBytes...)
	tamperedSig[len(tamperedSig)-1] ^= 0x01
	if _, ok := decodeCursor(secret, base64.RawURLEncoding.EncodeToString(tamperedSig)); ok {
		t.Fatalf("expected tampered signature cursor to fail verification")
	}
	if _, ok := decodeCursor(secret, ""); ok {
		t.Fatalf("expected empty cursor to fail verification")
	}

	// Multi-hop pagination across /, /api/..., and /api/v1/keys/fragment/...
	closedServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	unreachableURL := closedServer.URL
	closedServer.Close()

	origin := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatalf("origin must not be called")
	})

	cfg := &Config{
		ExpectedToken:    "valid-secret-token",
		TenantKey:        "tenant-cursor-test",
		CursorSecret:     secret,
		SandboxURL:       unreachableURL,
		SandboxTimeoutMs: 200,
	}
	mw, err := New(context.Background(), origin, cfg, "oubliette")
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	pathCases := []struct {
		reqPath        string
		expectedPrefix string
	}{
		{"/", "/api/v1/records?cursor="},
		{"/api/v1/records", "/api/v1/records?cursor="},
		{"/api/v1/export/records", "/api/v1/export/records?cursor="},
		{"/api/v1/keys/fragment/12345678-1234-4123-8123-1234567890ab", "/api/v1/keys/fragment/"},
	}

	for _, tc := range pathCases {
		t.Run("sticky_multihop_"+tc.reqPath, func(t *testing.T) {
			nextTarget := tc.reqPath
			var stickySession string
			var stickySchema int
			var stickyRegion string
			var prevTsMs int64
			seenTopTs := make(map[string]bool)

			for hop := 1; hop <= 4; hop++ {
				req := httptest.NewRequest(http.MethodGet, nextTarget, nil)
				rec := httptest.NewRecorder()
				mw.ServeHTTP(rec, req)

				if rec.Code != http.StatusOK {
					t.Fatalf("hop %d (%q): expected 200 OK, got %d", hop, nextTarget, rec.Code)
				}
				assertNoOublietteEgressHeaders(t, rec.Header())

				env := assertValidPolymorphicDecoyJSON(t, rec.Body.Bytes(), secret)
				if !strings.HasPrefix(env.NextURL, tc.expectedPrefix) {
					t.Fatalf("hop %d: expected nextURL prefix %q, got %q", hop, tc.expectedPrefix, env.NextURL)
				}
				if env.Page != hop {
					t.Fatalf("hop %d: expected monotonic page=%d, got %d", hop, hop, env.Page)
				}
				if seenTopTs[env.TopTs] {
					t.Fatalf("hop %d: timestamp froze identically at %q", hop, env.TopTs)
				}
				seenTopTs[env.TopTs] = true

				if hop == 1 {
					stickySession = env.State.SessionID
					stickySchema = env.SchemaIdx
					stickyRegion = env.Region
				} else {
					if env.State.SessionID != stickySession {
						t.Fatalf("hop %d: sessionID drifted from %q to %q", hop, stickySession, env.State.SessionID)
					}
					if env.SchemaIdx != stickySchema {
						t.Fatalf("hop %d: schemaIdx drifted from %d to %d", hop, stickySchema, env.SchemaIdx)
					}
					if env.Region != stickyRegion {
						t.Fatalf("hop %d: region drifted from %q to %q", hop, stickyRegion, env.Region)
					}
					deltaMs := prevTsMs - env.State.TsMs
					if deltaMs < 1500 || deltaMs > 45000 {
						t.Fatalf("hop %d: expected paginated timestamp step in [1500..45000]ms backwards, got delta=%dms", hop, deltaMs)
					}
				}
				prevTsMs = env.State.TsMs
				nextTarget = env.NextURL
			}
		})
	}

	// Forged cursor resets cleanly to page 1 without failing
	t.Run("forged_cursor_mints_fresh_session", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/records?cursor=forged_invalid_token_1234567890", nil)
		rec := httptest.NewRecorder()
		mw.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK on forged cursor, got %d", rec.Code)
		}
		assertNoOublietteEgressHeaders(t, rec.Header())
		env := assertValidPolymorphicDecoyJSON(t, rec.Body.Bytes(), secret)
		if env.Page != 1 {
			t.Fatalf("expected forged cursor to reset to page 1, got page %d", env.Page)
		}
	})
}

func TestPolymorphicBusinessDomainSchemaRotationAndZeroStaticTrapKeys(t *testing.T) {
	closedServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	unreachableURL := closedServer.URL
	closedServer.Close()

	origin := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatalf("origin must not be called")
	})

	secret := "poly-schema-secret"
	cfg := &Config{
		ExpectedToken:    "valid-secret-token",
		TenantKey:        "tenant-poly-01",
		CursorSecret:     secret,
		SandboxURL:       unreachableURL,
		SandboxTimeoutMs: 200,
	}
	mw, err := New(context.Background(), origin, cfg, "oubliette")
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	seenSchemas := make(map[int]bool)
	seenCounts := make(map[int]bool)
	seenSessions := make(map[string]bool)
	seenRegions := make(map[string]bool)

	hostPool := []string{
		"traefik-edge.example.com",
		"nginx-edge.northstar-api-dev.co.uk",
		"py-edge.example.com",
		"cf-edge.example.com",
	}

	for i := 0; i < 60; i++ {
		req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/v1/records?session=%d", i), nil)
		req.Host = hostPool[i%len(hostPool)]
		req.Header.Set("X-Forwarded-For", fmt.Sprintf("203.0.113.%d", i+1))
		req.Header.Set("User-Agent", fmt.Sprintf("probe-agent/%d.0", i))
		rec := httptest.NewRecorder()
		mw.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("iteration %d: expected 200 OK, got %d", i, rec.Code)
		}
		assertNoOublietteEgressHeaders(t, rec.Header())
		assertOperationalHeaders(t, rec.Header(), "119")
		env := assertValidPolymorphicDecoyJSON(t, rec.Body.Bytes(), secret)
		seenSchemas[env.SchemaIdx] = true
		seenCounts[env.ItemCount] = true
		seenSessions[env.State.SessionID] = true
		seenRegions[env.Region] = true
	}

	for s := 0; s < 3; s++ {
		if !seenSchemas[s] {
			t.Fatalf("expected polymorphic schema rotation to hit schema %d (records/items/snapshots) across sessions; seen=%v", s, seenSchemas)
		}
	}
	if len(seenCounts) < 2 {
		t.Fatalf("expected varying item counts in 3..5 across sessions, saw only %v", seenCounts)
	}
	if len(seenSessions) < 50 {
		t.Fatalf("expected freshly minted unique sessionIDs across distinct sessions, got %d unique out of 60", len(seenSessions))
	}
	if len(seenRegions) < 2 {
		t.Fatalf("expected multiple sticky regions selected across sessions, saw only %v", seenRegions)
	}
}

func TestRouteShapedDashboardAndTelemetryDecoys(t *testing.T) {
	secret := "route-shaped-secret"
	forbiddenDashboardWords := []string{
		"trap", "honeypot", "oubliette", "killzone", "kill zone",
		"admin-console", "admin console", "depth=infinite", "rgp", "paradox",
	}

	t.Run("sandbox_proxy_passthrough_html_and_json_strips_oubliette_headers", func(t *testing.T) {
		var sandboxPaths []string
		sandbox := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			sandboxPaths = append(sandboxPaths, r.URL.Path)
			w.Header().Set("X-Oubliette-Layer", "Layer-3-KillZone")
			w.Header().Set("X-Oubliette-Trap-Id", "strip-me")
			if strings.HasPrefix(r.URL.Path, "/dashboard") {
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`<!DOCTYPE html><html><body><form><input type="hidden" name="state" value="abc"></form></body></html>`))
				return
			}
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"service_health":"healthy","region":"eu-west-2","window_seconds":300,"series":[],"next_cursor":"tok","links":{"next":"/telemetry?cursor=tok"}}`))
		}))
		defer sandbox.Close()

		originCalls := 0
		origin := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			originCalls++
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"origin":true}`))
		})

		cfg := CreateConfig()
		cfg.AuthorizedTokens = []string{"valid-secret-token"}
		cfg.Auth401Paths = []string{"/dashboard", "/telemetry"} // route-shaped decoys still shunt even if listed in auth401Paths
		cfg.CursorSecret = secret
		cfg.SandboxURL = sandbox.URL
		cfg.SandboxTimeoutMs = 1500

		mw, err := New(context.Background(), origin, cfg, "oubliette")
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}

		// Unauthenticated, invalid Bearer, and malformed Authorization on /dashboard and /telemetry must shunt with 200 OK
		shuntCases := []struct {
			path       string
			authHeader string
			wantCT     string
		}{
			{"/dashboard", "", "text/html; charset=utf-8"},
			{"/dashboard/overview", "Bearer expired-token", "text/html; charset=utf-8"},
			{"/dashboard", "Basic dXNlcjpwYXNz", "text/html; charset=utf-8"},
			{"/telemetry", "", "application/json; charset=utf-8"},
			{"/telemetry/metrics", "Bearer expired-token", "application/json; charset=utf-8"},
			{"/telemetry", "Basic dXNlcjpwYXNz", "application/json; charset=utf-8"},
		}

		for _, tc := range shuntCases {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			if tc.authHeader != "" {
				req.Header.Set("Authorization", tc.authHeader)
			}
			rec := httptest.NewRecorder()
			mw.ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("path %q auth %q: expected 200 OK route-shaped shunt, got %d", tc.path, tc.authHeader, rec.Code)
			}
			if got := rec.Header().Get("Content-Type"); got != tc.wantCT {
				t.Fatalf("path %q: expected Content-Type %q, got %q", tc.path, tc.wantCT, got)
			}
			assertNoOublietteEgressHeaders(t, rec.Header())
		}
		if originCalls != 0 {
			t.Fatalf("expected 0 origin calls for unauthenticated/invalid-token /dashboard and /telemetry probes, got %d", originCalls)
		}
		if len(sandboxPaths) != len(shuntCases) {
			t.Fatalf("expected %d sandbox calls, got %d", len(shuntCases), len(sandboxPaths))
		}

		// Valid Bearer token on /dashboard and /telemetry still reaches production origin
		for _, p := range []string{"/dashboard", "/telemetry"} {
			req := httptest.NewRequest(http.MethodGet, p, nil)
			req.Header.Set("Authorization", "Bearer valid-secret-token")
			rec := httptest.NewRecorder()
			mw.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("valid token on %q expected 200 OK, got %d", p, rec.Code)
			}
			assertNoOublietteEgressHeaders(t, rec.Header())
		}
		if originCalls != 2 {
			t.Fatalf("expected 2 origin calls for valid Bearer token on /dashboard and /telemetry, got %d", originCalls)
		}

		// Segment boundary checks: /dashboards and /telemetry2 with invalid token return 401
		for _, p := range []string{"/dashboards", "/telemetry2"} {
			req := httptest.NewRequest(http.MethodGet, p, nil)
			req.Header.Set("Authorization", "Bearer expired-token")
			rec := httptest.NewRecorder()
			mw.ServeHTTP(rec, req)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("segment boundary %q with expired token expected 401, got %d", p, rec.Code)
			}
			assertNoOublietteEgressHeaders(t, rec.Header())
		}
	})

	t.Run("fail_closed_fallback_dashboard_html_and_telemetry_json", func(t *testing.T) {
		errSandbox := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusBadGateway)
		}))
		defer errSandbox.Close()

		origin := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			t.Fatalf("origin must not be called")
		})

		cfg := CreateConfig()
		cfg.AuthorizedTokens = []string{"valid-secret-token"}
		cfg.CursorSecret = secret
		cfg.TenantKey = "tenant-route-fallback"
		cfg.SandboxURL = errSandbox.URL
		cfg.SandboxTimeoutMs = 500

		mw, err := New(context.Background(), origin, cfg, "oubliette")
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}

		// /dashboard and /dashboard/settings fallback HTML SSO shell
		csrfRe := regexp.MustCompile(`<input[^>]*type="hidden"[^>]*name="csrf_nonce"[^>]*value="([0-9a-f]{32})"`)
		stateRe := regexp.MustCompile(`<input[^>]*type="hidden"[^>]*name="state"[^>]*value="([A-Za-z0-9_-]+)"`)
		seenNonces := make(map[string]bool)
		for _, p := range []string{"/dashboard", "/dashboard", "/dashboard/settings"} {
			req := httptest.NewRequest(http.MethodGet, p, nil)
			req.Host = "traefik-edge.northstar-api-dev.co.uk"
			req.Header.Set("Authorization", "Bearer expired-token")
			rec := httptest.NewRecorder()
			mw.ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("fallback %q expected 200 OK, got %d", p, rec.Code)
			}
			if got := rec.Header().Get("Content-Type"); got != "text/html; charset=utf-8" {
				t.Fatalf("fallback %q expected text/html; charset=utf-8, got %q", p, got)
			}
			assertOperationalHeaders(t, rec.Header(), "119")
			assertNoOublietteEgressHeaders(t, rec.Header())

			body := rec.Body.String()
			if !strings.Contains(body, `data-region="eu-west-2"`) || !strings.Contains(body, `Region: eu-west-2`) {
				t.Fatalf("fallback %q missing host-aligned eu-west-2 region metadata in HTML", p)
			}
			if !strings.Contains(body, `<form method="post" action="/auth/session">`) {
				t.Fatalf("fallback %q missing <form method=\"post\" action=\"/auth/session\">: %s", p, body)
			}
			csrfMatch := csrfRe.FindStringSubmatch(body)
			if len(csrfMatch) != 2 {
				t.Fatalf("fallback %q missing hidden csrf_nonce input: %s", p, body)
			}
			if seenNonces[csrfMatch[1]] {
				t.Fatalf("fallback %q reused csrf_nonce %q across requests", p, csrfMatch[1])
			}
			seenNonces[csrfMatch[1]] = true

			m := stateRe.FindStringSubmatch(body)
			if len(m) != 2 {
				t.Fatalf("fallback %q missing hidden state cursor input: %s", p, body)
			}
			st, ok := decodeCursor(secret, m[1])
			if !ok || st.Page != 1 {
				t.Fatalf("fallback %q hidden state token %q failed HMAC verification (state=%+v, ok=%v)", p, m[1], st, ok)
			}
			lower := strings.ToLower(body)
			for _, bad := range forbiddenDashboardWords {
				if strings.Contains(lower, bad) {
					t.Fatalf("fallback %q HTML leaked forbidden keyword %q", p, bad)
				}
			}
		}

		// HEAD /dashboard returns 200 OK with empty body
		headDash := httptest.NewRequest(http.MethodHead, "/dashboard", nil)
		headDashRec := httptest.NewRecorder()
		mw.ServeHTTP(headDashRec, headDash)
		if headDashRec.Code != http.StatusOK || headDashRec.Body.Len() != 0 {
			t.Fatalf("HEAD /dashboard expected 200 with empty body, got status=%d len=%d", headDashRec.Code, headDashRec.Body.Len())
		}

		// /telemetry and /telemetry/series fallback synthetic service-metrics JSON + multi-hop pagination
		for _, basePath := range []string{"/telemetry", "/telemetry/series"} {
			nextTarget := basePath
			var stickySession string
			var prevTsMs int64
			seenGenAt := make(map[string]bool)
			seenSampleCounts := make(map[int]bool)

			for hop := 1; hop <= 4; hop++ {
				req := httptest.NewRequest(http.MethodGet, nextTarget, nil)
				req.Host = "traefik-edge.northstar-api-dev.co.uk"
				req.Header.Set("Authorization", "Bearer expired-token")
				rec := httptest.NewRecorder()
				mw.ServeHTTP(rec, req)

				if rec.Code != http.StatusOK {
					t.Fatalf("fallback %q hop %d expected 200 OK, got %d", basePath, hop, rec.Code)
				}
				if got := rec.Header().Get("Content-Type"); got != "application/json; charset=utf-8" {
					t.Fatalf("fallback %q hop %d expected application/json; charset=utf-8, got %q", basePath, hop, got)
				}
				assertOperationalHeaders(t, rec.Header(), fmt.Sprintf("%d", 120-hop))
				assertNoOublietteEgressHeaders(t, rec.Header())
				assertNoStaticTrapFingerprints(t, rec.Body.String())

				var parsed map[string]any
				if err := json.Unmarshal(rec.Body.Bytes(), &parsed); err != nil {
					t.Fatalf("fallback %q hop %d invalid JSON: %v", basePath, hop, err)
				}
				assertAllJSONNumbersFinite(t, parsed)

				if status, _ := parsed["status"].(string); status != "ok" {
					t.Fatalf("fallback %q hop %d expected status=ok, got %v", basePath, hop, parsed["status"])
				}
				if svc, _ := parsed["service"].(string); svc != "northstar-api-gateway" {
					t.Fatalf("fallback %q hop %d expected service=northstar-api-gateway, got %v", basePath, hop, parsed["service"])
				}
				if health, _ := parsed["service_health"].(string); health != "healthy" {
					t.Fatalf("fallback %q hop %d expected service_health=healthy, got %v", basePath, hop, parsed["service_health"])
				}
				if region, _ := parsed["region"].(string); region != "eu-west-2" {
					t.Fatalf("fallback %q hop %d expected host-aligned sticky region=eu-west-2, got %q", basePath, hop, region)
				}
				if win, ok := parsed["window_seconds"].(float64); !ok || int(win) != 300 {
					t.Fatalf("fallback %q hop %d expected window_seconds=300, got %v", basePath, hop, parsed["window_seconds"])
				}
				genAt, _ := parsed["generated_at"].(string)
				if _, err := time.Parse(time.RFC3339Nano, genAt); err != nil {
					t.Fatalf("fallback %q hop %d invalid generated_at %q: %v", basePath, hop, genAt, err)
				}
				if seenGenAt[genAt] {
					t.Fatalf("fallback %q hop %d froze generated_at=%q identically", basePath, hop, genAt)
				}
				seenGenAt[genAt] = true

				series, ok := parsed["series"].([]any)
				if !ok || len(series) == 0 {
					t.Fatalf("fallback %q hop %d missing non-empty series[]: %+v", basePath, hop, parsed)
				}
				for idx, pt := range series {
					ptMap, ok := pt.(map[string]any)
					if !ok {
						t.Fatalf("fallback %q hop %d series[%d] not an object", basePath, hop, idx)
					}
					samplesFloat, ok := ptMap["samples"].(float64)
					if !ok || int(samplesFloat) <= 0 {
						t.Fatalf("fallback %q hop %d series[%d] missing positive samples count: %+v", basePath, hop, idx, ptMap)
					}
					if idx == 0 {
						seenSampleCounts[int(samplesFloat)] = true
					}
				}

				nextCursor, ok := parsed["next_cursor"].(string)
				if !ok || !base64URLPattern.MatchString(nextCursor) {
					t.Fatalf("fallback %q hop %d invalid next_cursor: %v", basePath, hop, parsed["next_cursor"])
				}
				st, ok := decodeCursor(secret, nextCursor)
				if !ok || st.Page != hop {
					t.Fatalf("fallback %q hop %d next_cursor failed HMAC verification (state=%+v, ok=%v)", basePath, hop, st, ok)
				}
				if st.Region != "eu-west-2" {
					t.Fatalf("fallback %q hop %d expected cursor region=eu-west-2, got %q", basePath, hop, st.Region)
				}
				if formatTimestampMs(st.TsMs) != genAt {
					t.Fatalf("fallback %q hop %d cursor tsMs=%s != generated_at=%s", basePath, hop, formatTimestampMs(st.TsMs), genAt)
				}

				if hop == 1 {
					stickySession = st.SessionID
				} else {
					if st.SessionID != stickySession {
						t.Fatalf("fallback %q hop %d sessionID drifted from %q to %q", basePath, hop, stickySession, st.SessionID)
					}
					deltaMs := st.TsMs - prevTsMs
					if deltaMs < 1000 || deltaMs > 15000 {
						t.Fatalf("fallback %q hop %d expected /telemetry timestamp advance in [1000..15000]ms, got delta=%dms", basePath, hop, deltaMs)
					}
				}
				prevTsMs = st.TsMs

				links, ok := parsed["links"].(map[string]any)
				if !ok {
					t.Fatalf("fallback %q hop %d missing links object: %+v", basePath, hop, parsed)
				}
				nextLink, ok := links["next"].(string)
				if !ok || !strings.HasPrefix(nextLink, basePath+"?cursor=") {
					t.Fatalf("fallback %q hop %d expected links.next starting with %q, got %q", basePath, hop, basePath+"?cursor=", nextLink)
				}
				nextTarget = nextLink
			}

			if len(seenSampleCounts) < 2 {
				t.Fatalf("fallback %q expected varying series[0].samples counts across 4 hops, saw only %v", basePath, seenSampleCounts)
			}
		}

		// Explicit valid cursor with non-default region stays sticky on /telemetry
		seededCursor := encodeCursor(secret, cursorState{
			SessionID: "deadbeef",
			SchemaIdx: 2,
			Region:    "eu-west-2",
			Page:      3,
			TsMs:      time.Now().UTC().UnixMilli() - 30000,
		})
		stickyTelReq := httptest.NewRequest(http.MethodGet, "/telemetry?cursor="+seededCursor, nil)
		stickyTelRec := httptest.NewRecorder()
		mw.ServeHTTP(stickyTelRec, stickyTelReq)
		if stickyTelRec.Code != http.StatusOK {
			t.Fatalf("seeded /telemetry expected 200 OK, got %d", stickyTelRec.Code)
		}
		var stickyParsed map[string]any
		if err := json.Unmarshal(stickyTelRec.Body.Bytes(), &stickyParsed); err != nil {
			t.Fatalf("seeded /telemetry invalid JSON: %v", err)
		}
		if gotRegion, _ := stickyParsed["region"].(string); gotRegion != "eu-west-2" {
			t.Fatalf("seeded /telemetry expected sticky region=eu-west-2, got %q", gotRegion)
		}
		if st, ok := decodeCursor(secret, stickyParsed["next_cursor"].(string)); !ok || st.SessionID != "deadbeef" || st.Region != "eu-west-2" || st.Page != 4 {
			t.Fatalf("seeded /telemetry cursor did not preserve sticky state and page 4: %+v (ok=%v)", st, ok)
		}

		// HEAD /telemetry returns 200 OK with empty body
		headTel := httptest.NewRequest(http.MethodHead, "/telemetry", nil)
		headTelRec := httptest.NewRecorder()
		mw.ServeHTTP(headTelRec, headTel)
		if headTelRec.Code != http.StatusOK || headTelRec.Body.Len() != 0 {
			t.Fatalf("HEAD /telemetry expected 200 with empty body, got status=%d len=%d", headTelRec.Code, headTelRec.Body.Len())
		}
	})
}

func TestStage3OperationalHeadersHostRegionAndArbitraryPathVariation(t *testing.T) {
	errSandbox := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer errSandbox.Close()

	origin := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatalf("origin must not be called")
	})

	cfg := CreateConfig()
	cfg.AuthorizedTokens = []string{"valid-secret-token"}
	cfg.CursorSecret = "stage3-go-secret"
	cfg.SandboxURL = errSandbox.URL
	cfg.SandboxTimeoutMs = 500

	mw, err := New(context.Background(), origin, cfg, "oubliette")
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	hostRegions := []struct {
		host   string
		region string
	}{
		{"cf-edge.northstar-api-dev.co.uk", "eu-west-2"},
		{"nginx-edge.northstar-api-dev.co.uk", "eu-west-2"},
		{"traefik-edge.northstar-api-dev.co.uk", "eu-west-2"},
		{"py-edge.northstar-api-dev.co.uk", "eu-west-2"},
		{"cf-edge.example.com", "edge-global-01"},
		{"traefik-edge.example.com", "us-east-1"},
		{"py-edge.example.com", "us-central-1"},
		{"api.northstar.eu", "eu-central-1"},
	}

	for _, tc := range hostRegions {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/orders-archive", nil)
		req.Host = tc.host
		rec := httptest.NewRecorder()
		mw.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("host %q expected 200 OK, got %d", tc.host, rec.Code)
		}
		assertNoOublietteEgressHeaders(t, rec.Header())
		assertOperationalHeaders(t, rec.Header(), "119")
		env := assertValidPolymorphicDecoyJSON(t, rec.Body.Bytes(), cfg.CursorSecret)
		if env.Region != tc.region {
			t.Fatalf("host %q expected region %q, got %q", tc.host, tc.region, env.Region)
		}
		if !strings.Contains(rec.Body.String(), "orders-archive") {
			t.Fatalf("host %q expected path-scoped slug orders-archive in body", tc.host)
		}
	}

	reqA := httptest.NewRequest(http.MethodGet, "/api/v1/orders-archive", nil)
	reqA.Host = "traefik-edge.northstar-api-dev.co.uk"
	recA := httptest.NewRecorder()
	mw.ServeHTTP(recA, reqA)

	reqB := httptest.NewRequest(http.MethodGet, "/api/v1/billing-audit", nil)
	reqB.Host = "traefik-edge.northstar-api-dev.co.uk"
	recB := httptest.NewRecorder()
	mw.ServeHTTP(recB, reqB)

	if recA.Body.String() == recB.Body.String() || !strings.Contains(recB.Body.String(), "billing-audit") {
		t.Fatalf("expected distinct path-scoped payloads for arbitrary paths")
	}
}

func TestArbitraryPathsAlwaysReturn200PathScopedPaginatedDecoys(t *testing.T) {
	// Even when the upstream sandbox returns 404 Not Found on unmapped/arbitrary paths,
	// Oubliette must fail closed with HTTP 200 OK path-scoped polymorphic paginated decoys.
	notFoundSandbox := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Oubliette-Layer", "Layer-3-KillZone")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":"not_found"}`))
	}))
	defer notFoundSandbox.Close()

	origin := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatalf("origin must never be called for unauthenticated arbitrary path %q", r.URL.Path)
	})

	cfg := CreateConfig()
	cfg.AuthorizedTokens = []string{"valid-secret-token"}
	cfg.Auth401OnExpired = false
	cfg.CursorSecret = "arbitrary-path-secret"
	cfg.SandboxURL = notFoundSandbox.URL
	cfg.SandboxTimeoutMs = 500

	mw, err := New(context.Background(), origin, cfg, "oubliette")
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	arbitraryPaths := []struct {
		path     string
		wantSlug string
	}{
		{"/does-not-exist", "does-not-exist"},
		{"/nonexistent/widget-ledger", "widget-ledger"},
		{"/totally-random-endpoint", "totally-random-endpoint"},
		{"/gibberish/canary-check", "canary-check"},
		{"/unmapped/custom-feed", "custom-feed"},
	}

	for _, tc := range arbitraryPaths {
		t.Run(tc.path, func(t *testing.T) {
			nextTarget := tc.path
			var stickySession string
			var stickySchema int

			for hop := 1; hop <= 2; hop++ {
				req := httptest.NewRequest(http.MethodGet, nextTarget, nil)
				req.Host = "traefik-edge.northstar-api-dev.co.uk"
				rec := httptest.NewRecorder()
				mw.ServeHTTP(rec, req)

				if rec.Code != http.StatusOK {
					t.Fatalf("arbitrary path %q hop %d expected fail-closed 200 OK (never 404), got %d", tc.path, hop, rec.Code)
				}
				if got := rec.Header().Get("Content-Type"); got != "application/json; charset=utf-8" {
					t.Fatalf("arbitrary path %q hop %d expected application/json; charset=utf-8, got %q", tc.path, hop, got)
				}
				assertNoOublietteEgressHeaders(t, rec.Header())
				assertOperationalHeaders(t, rec.Header(), fmt.Sprintf("%d", 120-hop))

				env := assertValidPolymorphicDecoyJSON(t, rec.Body.Bytes(), cfg.CursorSecret)
				if env.Region != "eu-west-2" {
					t.Fatalf("arbitrary path %q hop %d expected .co.uk sticky region eu-west-2, got %q", tc.path, hop, env.Region)
				}
				if env.Page != hop {
					t.Fatalf("arbitrary path %q hop %d expected page=%d, got %d", tc.path, hop, hop, env.Page)
				}
				if !strings.HasPrefix(env.NextURL, tc.path+"?cursor=") {
					t.Fatalf("arbitrary path %q hop %d expected nextURL prefix %q, got %q", tc.path, hop, tc.path+"?cursor=", env.NextURL)
				}
				if !strings.Contains(rec.Body.String(), tc.wantSlug) {
					t.Fatalf("arbitrary path %q hop %d expected path-scoped slug %q in body=%s", tc.path, hop, tc.wantSlug, rec.Body.String())
				}

				if hop == 1 {
					stickySession = env.State.SessionID
					stickySchema = env.SchemaIdx
				} else {
					if env.State.SessionID != stickySession || env.SchemaIdx != stickySchema {
						t.Fatalf("arbitrary path %q hop %d drifted session/schema: got (%q,%d) want (%q,%d)", tc.path, hop, env.State.SessionID, env.SchemaIdx, stickySession, stickySchema)
					}
				}
				nextTarget = env.NextURL
			}
		})
	}
}

func TestAuth401OnExpiredFalseSilentlyShuntsForgedBearerTokensWith200(t *testing.T) {
	closedServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	unreachableURL := closedServer.URL
	closedServer.Close()

	originCalls := 0
	origin := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originCalls++
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"layer":"production"}`))
	})

	cfg := CreateConfig()
	cfg.AuthorizedTokens = []string{"test-token-only"}
	cfg.Auth401OnExpired = false
	cfg.CursorSecret = "silent-shunt-secret"
	cfg.TenantKey = "test-tenant-key"
	cfg.SandboxURL = unreachableURL
	cfg.SandboxTimeoutMs = 300

	mw, err := New(context.Background(), origin, cfg, "oubliette")
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	shuntCases := []struct {
		name       string
		path       string
		authHeader string
		wantCT     string
		wantSlug   string
	}{
		{"forged_bearer_api_profile", "/api/v1/profile", "Bearer forged-jwt-token-9999", "application/json; charset=utf-8", "profile"},
		{"forged_bearer_arbitrary_path", "/nonexistent/audit-feed", "Bearer expired-token-2025", "application/json; charset=utf-8", "audit-feed"},
		{"malformed_auth_api_orders", "/api/v1/orders", "Basic Zm9yZ2VkOnBhc3M=", "application/json; charset=utf-8", "orders"},
		{"forged_bearer_dashboard", "/dashboard", "Bearer forged-dashboard-token", "text/html; charset=utf-8", ""},
		{"forged_bearer_telemetry", "/telemetry", "Bearer forged-telemetry-token", "application/json; charset=utf-8", ""},
	}

	for _, tc := range shuntCases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			req.Host = "traefik-edge.northstar-api-dev.co.uk"
			req.Header.Set("Authorization", tc.authHeader)
			rec := httptest.NewRecorder()
			mw.ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("%s: expected silent shunt 200 OK with Auth401OnExpired=false, got %d", tc.name, rec.Code)
			}
			if got := rec.Header().Get("Content-Type"); got != tc.wantCT {
				t.Fatalf("%s: expected Content-Type %q, got %q", tc.name, tc.wantCT, got)
			}
			assertNoOublietteEgressHeaders(t, rec.Header())
			assertOperationalHeaders(t, rec.Header(), "119")

			if tc.wantSlug != "" {
				env := assertValidPolymorphicDecoyJSON(t, rec.Body.Bytes(), cfg.CursorSecret)
				if env.Region != "eu-west-2" {
					t.Fatalf("%s: expected eu-west-2 region, got %q", tc.name, env.Region)
				}
				if !strings.Contains(rec.Body.String(), tc.wantSlug) {
					t.Fatalf("%s: expected path-scoped slug %q in body", tc.name, tc.wantSlug)
				}
			}
		})
	}

	if originCalls != 0 {
		t.Fatalf("forged/malformed tokens must never reach production origin, got %d origin calls", originCalls)
	}

	// Authorized Bearer token still reaches production origin normally.
	validReq := httptest.NewRequest(http.MethodGet, "/api/v1/profile", nil)
	validReq.Header.Set("Authorization", "Bearer test-token-only")
	validRec := httptest.NewRecorder()
	mw.ServeHTTP(validRec, validReq)
	if validRec.Code != http.StatusOK || originCalls != 1 {
		t.Fatalf("expected valid token to reach production origin (code=%d originCalls=%d)", validRec.Code, originCalls)
	}
	assertNoOublietteEgressHeaders(t, validRec.Header())
}

func TestStage3MultiHopPaginationContinuityAllSchemas(t *testing.T) {
	t.Run("deterministic_page_item_count_and_start_offset", func(t *testing.T) {
		seenAcrossPages := make(map[int]bool)
		seenAcrossSessions := make(map[int]bool)

		for p := 1; p <= 30; p++ {
			c1 := pageItemCount("a1b2c3d4", p, "/api/v1/orders-archive")
			c2 := pageItemCount("a1b2c3d4", p, "/api/v1/orders-archive")
			if c1 != c2 {
				t.Fatalf("pageItemCount not deterministic for page %d: %d != %d", p, c1, c2)
			}
			if c1 < 3 || c1 > 5 {
				t.Fatalf("pageItemCount out of realistic {3,4,5} range for page %d: got %d", p, c1)
			}
			seenAcrossPages[c1] = true
		}
		if len(seenAcrossPages) != 3 {
			t.Fatalf("expected pageItemCount to span {3,4,5} across pages, got %v", seenAcrossPages)
		}

		for s := 0; s < 30; s++ {
			sid := fmt.Sprintf("%08x", s+1)
			c := pageItemCount(sid, 1, "/api/v1/orders-archive")
			if c < 3 || c > 5 {
				t.Fatalf("pageItemCount out of {3,4,5} for session %s: got %d", sid, c)
			}
			seenAcrossSessions[c] = true
		}
		if len(seenAcrossSessions) != 3 {
			t.Fatalf("expected pageItemCount to span {3,4,5} across sessions, got %v", seenAcrossSessions)
		}

		if got := pageStartOffset("a1b2c3d4", 1, "/api/v1/orders-archive"); got != 0 {
			t.Fatalf("expected pageStartOffset(page=1) == 0, got %d", got)
		}
		expectedOffset := 0
		for p := 1; p <= 10; p++ {
			got := pageStartOffset("a1b2c3d4", p, "/api/v1/orders-archive")
			if got != expectedOffset {
				t.Fatalf("page %d: expected pageStartOffset=%d, got %d", p, expectedOffset, got)
			}
			expectedOffset += pageItemCount("a1b2c3d4", p, "/api/v1/orders-archive")
		}

		// Verify cap at 500 hashed pages plus 4 items per page beyond page 501
		sum500 := pageStartOffset("a1b2c3d4", 501, "/api/v1/orders-archive")
		if got505 := pageStartOffset("a1b2c3d4", 505, "/api/v1/orders-archive"); got505 != sum500+4*4 {
			t.Fatalf("expected pageStartOffset(505)=%d, got %d", sum500+16, got505)
		}
	})

	errSandbox := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer errSandbox.Close()

	origin := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatalf("origin must not be called")
	})

	secret := "stage3-continuity-secret"
	cfg := CreateConfig()
	cfg.AuthorizedTokens = []string{"valid-secret-token"}
	cfg.CursorSecret = secret
	cfg.SandboxURL = errSandbox.URL
	cfg.SandboxTimeoutMs = 500

	mw, err := New(context.Background(), origin, cfg, "oubliette")
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	verifyFourHopChain := func(t *testing.T, startPath, wantSlug string) (int, int) {
		t.Helper()
		nextTarget := startPath
		var stickySession string
		var stickySchema int
		var stickyRegion string
		expectedSeq := 1
		totalItems := 0

		for hop := 1; hop <= 4; hop++ {
			req := httptest.NewRequest(http.MethodGet, nextTarget, nil)
			req.Host = "traefik-edge.northstar-api-dev.co.uk"
			rec := httptest.NewRecorder()
			mw.ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("path %q hop %d expected 200 OK, got %d", startPath, hop, rec.Code)
			}
			if got := rec.Header().Get("Content-Type"); got != "application/json; charset=utf-8" {
				t.Fatalf("path %q hop %d expected application/json; charset=utf-8, got %q", startPath, hop, got)
			}
			assertNoOublietteEgressHeaders(t, rec.Header())
			assertOperationalHeaders(t, rec.Header(), fmt.Sprintf("%d", 120-hop))

			env := assertValidPolymorphicDecoyJSON(t, rec.Body.Bytes(), secret)
			if env.Page != hop {
				t.Fatalf("path %q hop %d expected page=%d, got %d", startPath, hop, hop, env.Page)
			}
			if env.ItemCount < 3 || env.ItemCount > 5 {
				t.Fatalf("path %q hop %d expected realistic batch size in 3..5, got %d", startPath, hop, env.ItemCount)
			}

			if hop == 1 {
				stickySession = env.State.SessionID
				stickySchema = env.SchemaIdx
				stickyRegion = env.Region
			} else {
				if env.State.SessionID != stickySession || env.SchemaIdx != stickySchema || env.Region != stickyRegion {
					t.Fatalf("path %q hop %d sticky state drifted: got (%q,%d,%q) want (%q,%d,%q)",
						startPath, hop, env.State.SessionID, env.SchemaIdx, env.Region, stickySession, stickySchema, stickyRegion)
				}
			}

			var parsed map[string]any
			if err := json.Unmarshal(rec.Body.Bytes(), &parsed); err != nil {
				t.Fatalf("path %q hop %d JSON decode failed: %v", startPath, hop, err)
			}

			switch env.SchemaIdx {
			case 0:
				records := parsed["records"].([]any)
				pag := parsed["pagination"].(map[string]any)
				if int(pag["page_size"].(float64)) != len(records) {
					t.Fatalf("schema 0 hop %d pagination.page_size=%v != len(records)=%d", hop, pag["page_size"], len(records))
				}
				for idx, rawRec := range records {
					item := rawRec.(map[string]any)
					wantID := fmt.Sprintf("rec_%s_%03d", stickySession, expectedSeq)
					if gotID, _ := item["id"].(string); gotID != wantID {
						t.Fatalf("schema 0 hop %d item[%d]: expected contiguous id %q, got %q", hop, idx, wantID, gotID)
					}
					expectedSeq++
				}
				totalItems += len(records)

			case 1:
				items := parsed["items"].([]any)
				for idx, rawItem := range items {
					item := rawItem.(map[string]any)
					wantID := fmt.Sprintf("itm_%s_%03d", stickySession, expectedSeq)
					if gotID, _ := item["item_id"].(string); gotID != wantID {
						t.Fatalf("schema 1 hop %d item[%d]: expected contiguous item_id %q, got %q", hop, idx, wantID, gotID)
					}
					wantRev := 100 + expectedSeq
					if gotRev := int(item["revision"].(float64)); gotRev != wantRev {
						t.Fatalf("schema 1 hop %d item[%d]: expected contiguous revision %d, got %d", hop, idx, wantRev, gotRev)
					}
					expectedSeq++
				}
				totalItems += len(items)

			case 2:
				snapshots := parsed["snapshots"].([]any)
				for idx, rawSnap := range snapshots {
					snap := rawSnap.(map[string]any)
					wantID := fmt.Sprintf("snp_%s_%03d", stickySession, expectedSeq)
					if gotID, _ := snap["snapshot_id"].(string); gotID != wantID {
						t.Fatalf("schema 2 hop %d item[%d]: expected contiguous snapshot_id %q, got %q", hop, idx, wantID, gotID)
					}
					wantPart := fmt.Sprintf("%s-%s-p%03d", stickyRegion, wantSlug, expectedSeq)
					if gotPart, _ := snap["partition"].(string); gotPart != wantPart {
						t.Fatalf("schema 2 hop %d item[%d]: expected contiguous partition %q, got %q", hop, idx, wantPart, gotPart)
					}
					if gotSeq := int(snap["sequence"].(float64)); gotSeq != expectedSeq {
						t.Fatalf("schema 2 hop %d item[%d]: expected contiguous sequence %d, got %d", hop, idx, expectedSeq, gotSeq)
					}
					expectedSeq++
				}
				totalItems += len(snapshots)

			default:
				t.Fatalf("unexpected schemaIdx=%d", env.SchemaIdx)
			}

			nextTarget = env.NextURL
		}

		if expectedSeq-1 != totalItems {
			t.Fatalf("path %q: expected contiguous sequence total %d, got %d", startPath, totalItems, expectedSeq-1)
		}
		if totalItems < 12 || totalItems > 20 {
			t.Fatalf("path %q: expected 4-hop total items in 12..20, got %d", startPath, totalItems)
		}
		return stickySchema, totalItems
	}

	t.Run("all_three_schemas_four_consecutive_hops", func(t *testing.T) {
		verifiedSchemas := make(map[int]bool)
		for attempt := 0; attempt < 60 && len(verifiedSchemas) < 3; attempt++ {
			schemaIdx, _ := verifyFourHopChain(t, "/api/v1/orders-archive", "orders-archive")
			verifiedSchemas[schemaIdx] = true
		}
		for s := 0; s < 3; s++ {
			if !verifiedSchemas[s] {
				t.Fatalf("expected 4-hop continuity verification to cover schema %d; verified=%v", s, verifiedSchemas)
			}
		}
	})

	t.Run("route_transition_paths_keep_zero_gap_continuity", func(t *testing.T) {
		routeCases := []struct {
			startPath string
			wantSlug  string
		}{
			{"/", "records"},
			{"/api/v1/keys/fragment/12345678-1234-4123-8123-1234567890ab", "fragment"},
		}
		for _, tc := range routeCases {
			t.Run(tc.startPath, func(t *testing.T) {
				verifyFourHopChain(t, tc.startPath, tc.wantSlug)
			})
		}
	})
}

func TestZeroConfigDeterministicKeyDerivation(t *testing.T) {
	clearKeyEnvs := func(t *testing.T) {
		t.Helper()
		for _, k := range []string{
			"SISU_TENANT_KEY", "OUBLIETTE_TENANT_KEY", "TENANT_KEY",
			"OUBLIETTE_CURSOR_SECRET",
			"AUTHORIZED_TOKENS", "AUTHORIZED_TOKEN", "OUBLIETTE_BEARER_TOKEN",
		} {
			t.Setenv(k, "")
		}
	}

	t.Run("empty_config_deterministic_derivation_and_host_normalization", func(t *testing.T) {
		clearKeyEnvs(t)

		k1 := resolveOublietteKeys(&Config{}, "Api.Example.COM:8443\r\n")
		k2 := resolveOublietteKeys(&Config{}, "api.example.com.")

		if k1.HostSeed != "api.example.com" {
			t.Fatalf("expected normalized hostSeed=api.example.com, got %q", k1.HostSeed)
		}
		if !k1.TenantWasAuto || !k1.TokenWasAuto {
			t.Fatalf("expected TenantWasAuto=true and TokenWasAuto=true, got %+v", k1)
		}
		wantTenant := "sisu_" + sha256Hex("sisu-tenant:api.example.com")[:16]
		if k1.TenantKey != wantTenant {
			t.Fatalf("expected TenantKey=%q, got %q", wantTenant, k1.TenantKey)
		}
		wantCursor := sha256Hex("oubliette-cursor:" + wantTenant)
		if k1.CursorSecret != wantCursor {
			t.Fatalf("expected CursorSecret=%q, got %q", wantCursor, k1.CursorSecret)
		}
		wantToken := "tok_auto_" + sha256Hex("oubliette-auth:"+wantTenant+":api.example.com")[:24]
		if len(k1.AuthorizedTokens) != 1 || k1.AuthorizedTokens[0] != wantToken {
			t.Fatalf("expected AuthorizedTokens=[%q], got %v", wantToken, k1.AuthorizedTokens)
		}
		if !reflect.DeepEqual(k1, k2) {
			t.Fatalf("expected cross-call consistency for equivalent hosts:\nk1=%+v\nk2=%+v", k1, k2)
		}

		// Empty host falls back to os.Hostname()
		kEmpty := resolveOublietteKeys(&Config{}, "")
		if kEmpty.HostSeed == "" || !strings.HasPrefix(kEmpty.TenantKey, "sisu_") {
			t.Fatalf("expected non-empty hostname fallback and sisu_ tenant key, got %+v", kEmpty)
		}
	})

	t.Run("explicit_secret_overrides_and_comma_splitting", func(t *testing.T) {
		clearKeyEnvs(t)
		t.Setenv("SISU_TENANT_KEY", "tenant-env-explicit")
		t.Setenv("OUBLIETTE_CURSOR_SECRET", "cursor-env-explicit")
		t.Setenv("AUTHORIZED_TOKEN", " tok_a , , Bearer tok_b , ")

		keys := resolveOublietteKeys(&Config{}, "service.internal:9000")
		if keys.TenantWasAuto || keys.TokenWasAuto {
			t.Fatalf("expected TenantWasAuto=false and TokenWasAuto=false when explicit secrets set, got %+v", keys)
		}
		if keys.TenantKey != "tenant-env-explicit" {
			t.Fatalf("expected TenantKey=tenant-env-explicit, got %q", keys.TenantKey)
		}
		if keys.CursorSecret != "cursor-env-explicit" {
			t.Fatalf("expected CursorSecret=cursor-env-explicit, got %q", keys.CursorSecret)
		}
		wantTokens := []string{"tok_a", "tok_b"}
		if !reflect.DeepEqual(keys.AuthorizedTokens, wantTokens) {
			t.Fatalf("expected AuthorizedTokens=%v, got %v", wantTokens, keys.AuthorizedTokens)
		}
	})

	t.Run("log_once_per_host_deduplication", func(t *testing.T) {
		clearKeyEnvs(t)

		var buf bytes.Buffer
		prevOut := log.Writer()
		prevFlags := log.Flags()
		log.SetOutput(&buf)
		log.SetFlags(0)
		defer func() {
			log.SetOutput(prevOut)
			log.SetFlags(prevFlags)
		}()

		origin := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		})
		cfg := CreateConfig()
		cfg.SandboxURL = ""
		mw, err := New(context.Background(), origin, cfg, "oubliette")
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		// Disable proxy so test never makes network calls
		mw.(*OublietteShunt).proxy = nil

		for i := 0; i < 3; i++ {
			req := httptest.NewRequest(http.MethodGet, "/api/v1/items", nil)
			req.Host = "alpha.example.com:8080"
			mw.ServeHTTP(httptest.NewRecorder(), req)
		}
		for i := 0; i < 2; i++ {
			req := httptest.NewRequest(http.MethodGet, "/api/v1/items", nil)
			req.Host = "beta.example.com"
			mw.ServeHTTP(httptest.NewRecorder(), req)
		}

		lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
		if len(lines) != 2 {
			t.Fatalf("expected exactly 2 log-once lines (one per host), got %d:\n%s", len(lines), buf.String())
		}

		var ev1, ev2 autoKeysLogEvent
		if err := json.Unmarshal([]byte(lines[0]), &ev1); err != nil {
			t.Fatalf("failed to parse first log JSON: %v (%s)", err, lines[0])
		}
		if err := json.Unmarshal([]byte(lines[1]), &ev2); err != nil {
			t.Fatalf("failed to parse second log JSON: %v (%s)", err, lines[1])
		}
		alphaKeys := resolveOublietteKeys(cfg, "alpha.example.com")
		if ev1.Event != "oubliette_auto_keys_active" || ev1.Mode != "zero-config-bootstrap" {
			t.Fatalf("unexpected event/mode in log: %+v", ev1)
		}
		if ev1.SiSuTenantKey != alphaKeys.TenantKey {
			t.Fatalf("expected sisu_tenant_key=%q, got %q", alphaKeys.TenantKey, ev1.SiSuTenantKey)
		}
		if ev1.DashboardURL != "https://sandbox.getoubliette.com/dashboard?tenant="+alphaKeys.TenantKey {
			t.Fatalf("unexpected dashboard_url=%q", ev1.DashboardURL)
		}
		if ev1.AuthorizedTokenPreview == "" || strings.Contains(ev1.AuthorizedTokenPreview, alphaKeys.AuthorizedTokens[0]) {
			t.Fatalf("expected masked authorized_token_preview, got %q", ev1.AuthorizedTokenPreview)
		}
		if ev1.Warning == "" {
			t.Fatalf("expected non-empty warning in log event")
		}
		if ev2.SiSuTenantKey == ev1.SiSuTenantKey {
			t.Fatalf("expected distinct tenant keys for alpha vs beta hosts")
		}

		// Explicit tenant + explicit token must not emit auto-key log
		buf.Reset()
		explicitCfg := CreateConfig()
		explicitCfg.TenantKey = "explicit-tenant"
		explicitCfg.AuthorizedTokens = []string{"explicit-token"}
		mwExplicit, err := New(context.Background(), origin, explicitCfg, "oubliette")
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		mwExplicit.(*OublietteShunt).proxy = nil
		req := httptest.NewRequest(http.MethodGet, "/api/v1/items", nil)
		req.Host = "gamma.example.com"
		mwExplicit.ServeHTTP(httptest.NewRecorder(), req)
		if buf.Len() != 0 {
			t.Fatalf("expected zero auto-key logs when explicit tenant and token are set, got %q", buf.String())
		}
	})

	t.Run("zero_config_valid_invalid_missing_bearer_routing_and_header_sanitization", func(t *testing.T) {
		clearKeyEnvs(t)

		var sandboxTenant, sandboxPlugin string
		sandbox := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			sandboxTenant = r.Header.Get("X-SiSu-Tenant-Key")
			sandboxPlugin = r.Header.Get("X-SiSu-Plugin")
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-Oubliette-Layer", "Layer-3-KillZone")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"shunted":true}`))
		}))
		defer sandbox.Close()

		var originLayer string
		originCalls := 0
		origin := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			originCalls++
			originLayer = r.Header.Get("X-Oubliette-Layer")
			w.Header().Set("X-Oubliette-Internal", "leak-attempt")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
		})

		cfg := CreateConfig()
		cfg.SandboxURL = sandbox.URL
		mw, err := New(context.Background(), origin, cfg, "oubliette")
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}

		derived := resolveOublietteKeys(cfg, "zero.example.com:8080")

		// 1. Valid auto-derived Bearer token routes to origin
		reqValid := httptest.NewRequest(http.MethodGet, "/api/v1/orders", nil)
		reqValid.Host = "zero.example.com:8080"
		reqValid.Header.Set("Authorization", "Bearer "+derived.AuthorizedTokens[0])
		recValid := httptest.NewRecorder()
		mw.ServeHTTP(recValid, reqValid)

		if recValid.Code != http.StatusOK || originCalls != 1 || originLayer != productionLayerHeader {
			t.Fatalf("expected valid auto-derived token to pass to origin; code=%d calls=%d layer=%q", recValid.Code, originCalls, originLayer)
		}
		assertNoOublietteEgressHeaders(t, recValid.Header())

		// 2. Invalid Bearer token on non-lure path returns 401 (Auth401OnExpired: true)
		reqInvalid := httptest.NewRequest(http.MethodGet, "/api/v1/orders", nil)
		reqInvalid.Host = "zero.example.com:8080"
		reqInvalid.Header.Set("Authorization", "Bearer wrong-token")
		recInvalid := httptest.NewRecorder()
		mw.ServeHTTP(recInvalid, reqInvalid)

		if recInvalid.Code != http.StatusUnauthorized || originCalls != 1 {
			t.Fatalf("expected 401 on invalid token; code=%d calls=%d", recInvalid.Code, originCalls)
		}
		assertNoOublietteEgressHeaders(t, recInvalid.Header())

		// 3. Missing Authorization shunts to sandbox with X-SiSu-Tenant-Key & X-SiSu-Plugin
		reqMissing := httptest.NewRequest(http.MethodGet, "/api/v1/orders", nil)
		reqMissing.Host = "zero.example.com:8080"
		recMissing := httptest.NewRecorder()
		mw.ServeHTTP(recMissing, reqMissing)

		if recMissing.Code != http.StatusOK || originCalls != 1 {
			t.Fatalf("expected 200 OK shunt on missing auth; code=%d calls=%d", recMissing.Code, originCalls)
		}
		if sandboxTenant != derived.TenantKey {
			t.Fatalf("expected X-SiSu-Tenant-Key=%q, got %q", derived.TenantKey, sandboxTenant)
		}
		if sandboxPlugin != "traefik-plugin" {
			t.Fatalf("expected X-SiSu-Plugin=traefik-plugin, got %q", sandboxPlugin)
		}
		assertNoOublietteEgressHeaders(t, recMissing.Header())
	})
}
