package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"labdeck/internal/auth"
	"labdeck/internal/config"
)

const (
	testTokenID     = "labdeck@pve!readonly"
	testTokenSecret = "smoke-test-secret-value-9876"
)

func loadProxmoxFixture(t *testing.T, name string) []byte {
	t.Helper()
	path := filepath.Join("..", "..", "internal", "proxmox", "testdata", name)
	data, err := os.ReadFile(path) // #nosec G304 -- fixed repo testdata fixture path
	if err != nil {
		t.Fatalf("read fixture %s: %v", path, err)
	}
	return data
}

func certFingerprintSHA256(t *testing.T, srv *httptest.Server) string {
	t.Helper()
	cert := srv.Certificate()
	if cert == nil {
		t.Fatal("test TLS server has no certificate")
	}
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:])
}

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

func TestRunSmokeTestSuccess(t *testing.T) {
	versionJSON := loadProxmoxFixture(t, "version.json")
	resourcesJSON := loadProxmoxFixture(t, "cluster_resources.json")

	expectedAuth := "PVEAPIToken=" + testTokenID + "=" + testTokenSecret
	var methods []string

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		methods = append(methods, r.Method)
		if r.Method != http.MethodGet {
			t.Errorf("unexpected HTTP method %s for %s; smoke-test must be read-only", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if gotAuth := r.Header.Get("Authorization"); gotAuth != expectedAuth {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api2/json/version":
			if _, err := w.Write(versionJSON); err != nil {
				t.Errorf("write version response: %v", err)
			}
		case "/api2/json/cluster/resources":
			if _, err := w.Write(resourcesJSON); err != nil {
				t.Errorf("write cluster resources response: %v", err)
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cfg := config.ProxmoxConfig{
		URL:         srv.URL,
		TokenID:     testTokenID,
		TokenSecret: config.Secret(testTokenSecret),
		// Intentionally false to verify runSmokeTest enforces read-only behavior.
		ReadOnly: false,
		TLS: config.TLSConfig{
			CertFingerprint: certFingerprintSHA256(t, srv),
		},
	}

	var stdout, stderr bytes.Buffer
	code := runSmokeTest(context.Background(), cfg, &stdout, &stderr, discardLogger())
	if code != 0 {
		t.Fatalf("expected exit code 0, got %d; stderr: %s", code, stderr.String())
	}
	if stderr.Len() != 0 {
		t.Fatalf("expected empty stderr, got: %s", stderr.String())
	}

	out := stdout.String()
	for _, want := range []string{
		"Proxmox VE 9.3.1",
		"release 9.3",
		"pve",
		"16.0 GiB / 64.0 GiB",
		"100",
		"ubuntu-app",
		"200",
		"pihole",
		"1d 0h",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("stdout missing %q\nfull output:\n%s", want, out)
		}
	}

	if strings.Contains(out, testTokenSecret) {
		t.Fatal("stdout leaked token secret")
	}
	if strings.Contains(stderr.String(), testTokenSecret) {
		t.Fatal("stderr leaked token secret")
	}
	if len(methods) != 2 {
		t.Fatalf("expected 2 GET requests, got %d (%v)", len(methods), methods)
	}
}

func TestRunSmokeTestMissingURL(t *testing.T) {
	cfg := config.ProxmoxConfig{
		TokenID:     testTokenID,
		TokenSecret: config.Secret(testTokenSecret),
	}

	var stdout, stderr bytes.Buffer
	code := runSmokeTest(context.Background(), cfg, &stdout, &stderr, discardLogger())
	if code != 1 {
		t.Fatalf("expected exit code 1, got %d", code)
	}
	if stdout.Len() != 0 {
		t.Errorf("expected empty stdout, got: %s", stdout.String())
	}

	errOut := stderr.String()
	if !strings.Contains(errOut, "proxmox.url") {
		t.Errorf("expected helpful proxmox.url hint in stderr, got: %s", errOut)
	}
	if strings.Contains(errOut, testTokenSecret) {
		t.Fatal("stderr leaked token secret")
	}
}

func TestRunSmokeTestForbidden(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv.Close()

	cfg := config.ProxmoxConfig{
		URL:         srv.URL,
		TokenID:     testTokenID,
		TokenSecret: config.Secret(testTokenSecret),
		TLS: config.TLSConfig{
			CertFingerprint: certFingerprintSHA256(t, srv),
		},
	}

	var stdout, stderr bytes.Buffer
	code := runSmokeTest(context.Background(), cfg, &stdout, &stderr, discardLogger())
	if code != 1 {
		t.Fatalf("expected exit code 1, got %d", code)
	}
	if stdout.Len() != 0 {
		t.Errorf("expected empty stdout, got: %s", stdout.String())
	}

	errOut := stderr.String()
	if !strings.Contains(errOut, "PVEAuditor") || !strings.Contains(errOut, "permissions") {
		t.Errorf("expected PVEAuditor/permissions hint in stderr, got: %s", errOut)
	}
	if strings.Contains(stdout.String(), testTokenSecret) || strings.Contains(errOut, testTokenSecret) {
		t.Fatal("output leaked token secret")
	}
}

func TestBuildHub(t *testing.T) {
	t.Run("unconfigured starts cleanly with Configured=false", func(t *testing.T) {
		var logBuf bytes.Buffer
		logger := slog.New(slog.NewTextHandler(&logBuf, nil))

		hub, client, err := buildHub(config.ProxmoxConfig{
			PollInterval: config.Duration(5 * time.Second),
			ReadOnly:     true,
		}, logger)
		if err != nil {
			t.Fatalf("buildHub unconfigured error: %v", err)
		}
		if client != nil {
			t.Fatalf("expected nil client in unconfigured mode, got %v", client)
		}

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		hub.Start(ctx)

		select {
		case <-hub.Done():
		case <-time.After(time.Second):
			t.Fatal("unconfigured hub Done() did not close immediately")
		}

		snap := hub.Snapshot()
		if snap.Configured || snap.Connected {
			t.Fatalf("expected Configured=false, Connected=false, got %+v", snap)
		}
		if snap.ProxmoxURL != "" {
			t.Fatalf("expected empty ProxmoxURL when unconfigured, got %q", snap.ProxmoxURL)
		}
		if !strings.Contains(logBuf.String(), "unconfigured mode") {
			t.Fatalf("expected unconfigured mode log, got %q", logBuf.String())
		}
	})

	t.Run("configured sets sanitized ProxmoxURL on hub snapshot", func(t *testing.T) {
		cfg := config.ProxmoxConfig{
			URL:          "https://admin:secret@pve.lab.local:8006/api2/json?token=abc#frag",
			TokenID:      testTokenID,
			TokenSecret:  config.Secret(testTokenSecret),
			PollInterval: config.Duration(5 * time.Second),
			ReadOnly:     true,
		}
		hub, client, err := buildHub(cfg, discardLogger())
		if err != nil {
			t.Fatalf("buildHub configured error: %v", err)
		}
		if client == nil {
			t.Fatal("expected non-nil client when configured")
		}
		snap := hub.Snapshot()
		if !snap.Configured {
			t.Fatal("expected Configured=true")
		}
		if snap.ProxmoxURL != "https://pve.lab.local:8006" {
			t.Fatalf("snap.ProxmoxURL = %q, want %q", snap.ProxmoxURL, "https://pve.lab.local:8006")
		}
		for _, forbidden := range []string{"admin", "secret", testTokenSecret, "/api2", "token=abc", "#frag"} {
			if strings.Contains(snap.ProxmoxURL, forbidden) {
				t.Fatalf("snap.ProxmoxURL leaked %q: %q", forbidden, snap.ProxmoxURL)
			}
		}
	})

	t.Run("partially configured fails without leaking secret", func(t *testing.T) {
		cfg := config.ProxmoxConfig{
			TokenID:     testTokenID,
			TokenSecret: config.Secret(testTokenSecret),
		}
		_, _, err := buildHub(cfg, discardLogger())
		if err == nil {
			t.Fatal("expected error when proxmox.url is missing")
		}
		if strings.Contains(err.Error(), testTokenSecret) {
			t.Fatal("error leaked token secret")
		}
	})
}

func TestRunHashPasswordPiped(t *testing.T) {
	t.Run("valid password outputs verifiable argon2id hash", func(t *testing.T) {
		const pw = "correct-horse-battery-staple"
		var stdout, stderr bytes.Buffer
		code := runHashPassword(strings.NewReader(pw+"\r\nextra-line\n"), &stdout, &stderr, false, nil)
		if code != 0 {
			t.Fatalf("expected exit 0, got %d; stderr: %s", code, stderr.String())
		}
		if stderr.Len() != 0 {
			t.Fatalf("expected empty stderr in piped mode, got: %s", stderr.String())
		}

		hash := strings.TrimSpace(stdout.String())
		if err := auth.ValidatePasswordHashFormat(hash); err != nil {
			t.Fatalf("ValidatePasswordHashFormat failed: %v (hash=%q)", err, hash)
		}
		ok, err := auth.VerifyPassword(pw, hash)
		if err != nil || !ok {
			t.Fatalf("VerifyPassword = (%v, %v), want (true, nil)", ok, err)
		}
	})

	t.Run("short password fails with exit 1", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := runHashPassword(strings.NewReader("too-short\n"), &stdout, &stderr, false, nil)
		if code != 1 {
			t.Fatalf("expected exit 1, got %d", code)
		}
		if stdout.Len() != 0 {
			t.Fatalf("expected empty stdout on failure, got: %s", stdout.String())
		}
		if !strings.Contains(stderr.String(), "invalid password") {
			t.Fatalf("expected invalid password error on stderr, got: %s", stderr.String())
		}
	})

	t.Run("too-long password fails with exit 1", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		longPW := strings.Repeat("a", auth.MaxPasswordLen+1) + "\n"
		code := runHashPassword(strings.NewReader(longPW), &stdout, &stderr, false, nil)
		if code != 1 {
			t.Fatalf("expected exit 1, got %d", code)
		}
		if stdout.Len() != 0 {
			t.Fatalf("expected empty stdout on failure, got: %s", stdout.String())
		}
		if !strings.Contains(stderr.String(), "invalid password") {
			t.Fatalf("expected invalid password error on stderr, got: %s", stderr.String())
		}
	})
}

func TestRunHashPasswordTTY(t *testing.T) {
	t.Run("matching prompts succeed", func(t *testing.T) {
		const pw = "labdeck-tty-password-42"
		calls := 0
		readFn := func(int) ([]byte, error) {
			calls++
			return []byte(pw), nil
		}

		var stdout, stderr bytes.Buffer
		code := runHashPassword(&bytes.Buffer{}, &stdout, &stderr, true, readFn)
		if code != 0 {
			t.Fatalf("expected exit 0, got %d; stderr: %s", code, stderr.String())
		}
		if calls != 2 {
			t.Fatalf("expected 2 password prompts, got %d", calls)
		}
		if !strings.Contains(stderr.String(), "Enter password") || !strings.Contains(stderr.String(), "Confirm password") {
			t.Fatalf("expected password prompts on stderr, got: %s", stderr.String())
		}

		hash := strings.TrimSpace(stdout.String())
		ok, err := auth.VerifyPassword(pw, hash)
		if err != nil || !ok {
			t.Fatalf("VerifyPassword = (%v, %v), want (true, nil)", ok, err)
		}
	})

	t.Run("mismatched confirmation fails with exit 1", func(t *testing.T) {
		calls := 0
		readFn := func(int) ([]byte, error) {
			calls++
			if calls == 1 {
				return []byte("first-valid-password"), nil
			}
			return []byte("second-valid-password"), nil
		}

		var stdout, stderr bytes.Buffer
		code := runHashPassword(&bytes.Buffer{}, &stdout, &stderr, true, readFn)
		if code != 1 {
			t.Fatalf("expected exit 1, got %d", code)
		}
		if stdout.Len() != 0 {
			t.Fatalf("expected empty stdout on mismatch, got: %s", stdout.String())
		}
		if !strings.Contains(stderr.String(), "do not match") {
			t.Fatalf("expected mismatch error on stderr, got: %s", stderr.String())
		}
	})

	t.Run("reader error fails with exit 1", func(t *testing.T) {
		readFn := func(int) ([]byte, error) {
			return nil, errors.New("tty read aborted")
		}

		var stdout, stderr bytes.Buffer
		code := runHashPassword(&bytes.Buffer{}, &stdout, &stderr, true, readFn)
		if code != 1 {
			t.Fatalf("expected exit 1, got %d", code)
		}
		if stdout.Len() != 0 {
			t.Fatalf("expected empty stdout on read error, got: %s", stdout.String())
		}
	})
}

func TestValidateServerAuthConfig(t *testing.T) {
	t.Run("empty hash fails closed", func(t *testing.T) {
		_, err := validateServerAuthConfig(config.AuthConfig{Username: "admin"})
		if !errors.Is(err, errEmptyPasswordHash) {
			t.Fatalf("err = %v, want errEmptyPasswordHash", err)
		}
	})

	t.Run("invalid hash format fails closed", func(t *testing.T) {
		_, err := validateServerAuthConfig(config.AuthConfig{
			Username:     "admin",
			PasswordHash: config.Secret("not-a-valid-phc-hash"),
		})
		if err == nil || errors.Is(err, errEmptyPasswordHash) {
			t.Fatalf("expected invalid format error, got %v", err)
		}
	})

	t.Run("valid argon2id hash succeeds", func(t *testing.T) {
		hash, err := auth.HashPassword("valid-test-password-123")
		if err != nil {
			t.Fatalf("HashPassword failed: %v", err)
		}
		got, err := validateServerAuthConfig(config.AuthConfig{
			Username:     "admin",
			PasswordHash: config.Secret("  " + hash + "  "),
		})
		if err != nil {
			t.Fatalf("validateServerAuthConfig failed: %v", err)
		}
		if got != hash {
			t.Fatalf("returned hash = %q, want %q", got, hash)
		}
	})
}

func TestBuildSettingsInfo(t *testing.T) {
	cfg := config.Default()
	cfg.Proxmox.URL = "https://user:secret@pve.lab.local:8006/api2/json?token=abc"
	cfg.Proxmox.TokenID = "labdeck@pve!ro"
	cfg.Proxmox.TokenSecret = config.Secret(testTokenSecret)
	cfg.Proxmox.ReadOnly = true
	cfg.Proxmox.PollInterval = config.Duration(10 * time.Second)
	cfg.Proxmox.TLS.CertFingerprint = "AA:BB"
	cfg.Auth.Username = "labadmin"
	cfg.Auth.PasswordHash = config.Secret("secret-hash-value")
	cfg.Auth.SessionIdleTimeout = config.Duration(12 * time.Hour)
	cfg.Auth.SessionMaxLifetime = config.Duration(72 * time.Hour)

	info := buildSettingsInfo(cfg, "1.2.3")
	if info.ProxmoxURL != "https://pve.lab.local:8006" {
		t.Errorf("ProxmoxURL = %q, want sanitized origin", info.ProxmoxURL)
	}
	if info.TokenID != "labdeck@pve!ro" || !info.TokenConfigured {
		t.Errorf("TokenID/TokenConfigured = (%q, %v)", info.TokenID, info.TokenConfigured)
	}
	if !info.ReadOnly || info.PollIntervalSeconds != 10 {
		t.Errorf("ReadOnly/PollIntervalSeconds = (%v, %d)", info.ReadOnly, info.PollIntervalSeconds)
	}
	if info.TLSMode != "fingerprint" || !info.TLSFingerprintSet || info.TLSCACertSet || info.TLSInsecureSkipVerify {
		t.Errorf("unexpected TLS settings: %+v", info)
	}
	if info.AuthUsername != "labadmin" || info.SessionIdleTimeout != "12h0m0s" || info.SessionMaxLifetime != "72h0m0s" {
		t.Errorf("unexpected auth settings: %+v", info)
	}
	if info.Version != "1.2.3" {
		t.Errorf("Version = %q, want 1.2.3", info.Version)
	}

	cfg.Proxmox.TLS.CertFingerprint = ""
	cfg.Proxmox.TLS.CACertPath = "/etc/labdeck/ca.pem"
	if got := buildSettingsInfo(cfg, "1.2.3").TLSMode; got != "ca_bundle" {
		t.Errorf("TLSMode = %q, want ca_bundle", got)
	}

	cfg.Proxmox.TLS.CACertPath = ""
	cfg.Proxmox.TLS.InsecureSkipVerify = true
	if got := buildSettingsInfo(cfg, "1.2.3").TLSMode; got != "insecure_skip_verify" {
		t.Errorf("TLSMode = %q, want insecure_skip_verify", got)
	}

	cfg.Proxmox.TLS.InsecureSkipVerify = false
	if got := buildSettingsInfo(cfg, "1.2.3").TLSMode; got != "system_ca" {
		t.Errorf("TLSMode = %q, want system_ca", got)
	}
}
