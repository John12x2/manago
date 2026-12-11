package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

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
