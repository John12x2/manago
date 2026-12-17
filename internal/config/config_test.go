package config

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

type capturedRecord struct {
	Level   slog.Level
	Message string
	Attrs   map[string]any
}

type captureHandler struct {
	mu      *sync.Mutex
	records *[]capturedRecord
	level   slog.Level
}

func newCaptureHandler(level slog.Level) (*captureHandler, *[]capturedRecord) {
	records := &[]capturedRecord{}
	return &captureHandler{
		mu:      &sync.Mutex{},
		records: records,
		level:   level,
	}, records
}

func (h *captureHandler) Enabled(_ context.Context, level slog.Level) bool {
	return level >= h.level
}

func (h *captureHandler) Handle(_ context.Context, r slog.Record) error {
	attrs := make(map[string]any)
	r.Attrs(func(a slog.Attr) bool {
		attrs[a.Key] = a.Value.Resolve().Any()
		return true
	})

	h.mu.Lock()
	*h.records = append(*h.records, capturedRecord{
		Level:   r.Level,
		Message: r.Message,
		Attrs:   attrs,
	})
	h.mu.Unlock()
	return nil
}

func (h *captureHandler) WithAttrs(_ []slog.Attr) slog.Handler {
	return h
}

func (h *captureHandler) WithGroup(_ string) slog.Handler {
	return h
}

func TestLoadDefaultsWhenConfigAbsent(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("LABDECK_CONFIG", "")

	cfg, err := Load("", false, nil)
	if err != nil {
		t.Fatalf("Load returned unexpected error: %v", err)
	}

	if cfg.Server.Listen != ":8080" {
		t.Errorf("Server.Listen = %q, want %q", cfg.Server.Listen, ":8080")
	}
	if time.Duration(cfg.Proxmox.PollInterval) != 5*time.Second {
		t.Errorf("Proxmox.PollInterval = %v, want %v", cfg.Proxmox.PollInterval, 5*time.Second)
	}
	if cfg.Log.Level != "info" {
		t.Errorf("Log.Level = %q, want %q", cfg.Log.Level, "info")
	}
	if cfg.Proxmox.TLS.InsecureSkipVerify {
		t.Error("Proxmox.TLS.InsecureSkipVerify = true, want false")
	}
	if cfg.Auth.Username != "admin" {
		t.Errorf("Auth.Username = %q, want %q", cfg.Auth.Username, "admin")
	}
	if cfg.Auth.PasswordHash != "" {
		t.Errorf("Auth.PasswordHash = %q, want empty", cfg.Auth.PasswordHash.Raw())
	}
	if time.Duration(cfg.Auth.SessionIdleTimeout) != 24*time.Hour {
		t.Errorf("Auth.SessionIdleTimeout = %v, want 24h", cfg.Auth.SessionIdleTimeout)
	}
	if time.Duration(cfg.Auth.SessionMaxLifetime) != 168*time.Hour {
		t.Errorf("Auth.SessionMaxLifetime = %v, want 168h", cfg.Auth.SessionMaxLifetime)
	}
	if cfg.Auth.SecureCookie {
		t.Error("Auth.SecureCookie = true, want false")
	}
	if cfg.Auth.TrustProxy {
		t.Error("Auth.TrustProxy = true, want false")
	}
}

func TestLoadErrorWhenExplicitPathMissing(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "does-not-exist.yaml")

	if _, err := Load(missing, true, nil); err == nil {
		t.Fatal("Load(missing, true, nil) succeeded, want error")
	}

	t.Setenv("LABDECK_CONFIG", missing)
	if _, err := Load("", false, nil); err == nil {
		t.Fatal("Load with missing LABDECK_CONFIG succeeded, want error")
	}
}

func TestLoadValidYAMLAndRejectUnknownField(t *testing.T) {
	dir := t.TempDir()
	validPath := filepath.Join(dir, "config.yaml")
	validYAML := `server:
  listen: "127.0.0.1:9443"
  tls_cert: "/etc/labdeck/cert.pem"
  tls_key: "/etc/labdeck/key.pem"
proxmox:
  url: "https://pve.example.internal:8006"
  token_id: "labdeck@pve!readonly"
  token_secret: "test-token-value"
  read_only: true
  poll_interval: "10s"
  tls:
    insecure_skip_verify: false
    cert_fingerprint: "AA:BB:CC"
    ca_cert_path: "/etc/labdeck/ca.pem"
auth:
  username: "labadmin"
  password_hash: "test-hash-aaaa-aaaa"
  session_idle_timeout: "12h"
  session_max_lifetime: "72h"
  secure_cookie: true
  trust_proxy: true
log:
  level: "DEBUG"
`
	if err := os.WriteFile(validPath, []byte(validYAML), 0o600); err != nil {
		t.Fatalf("WriteFile failed: %v", err)
	}

	cfg, err := Load(validPath, true, nil)
	if err != nil {
		t.Fatalf("Load valid YAML failed: %v", err)
	}

	if cfg.Server.Listen != "127.0.0.1:9443" {
		t.Errorf("Server.Listen = %q, want %q", cfg.Server.Listen, "127.0.0.1:9443")
	}
	if cfg.Server.TLSCert != "/etc/labdeck/cert.pem" || cfg.Server.TLSKey != "/etc/labdeck/key.pem" {
		t.Errorf("TLS paths = (%q, %q), want cert/key paths", cfg.Server.TLSCert, cfg.Server.TLSKey)
	}
	if cfg.Proxmox.URL != "https://pve.example.internal:8006" {
		t.Errorf("Proxmox.URL = %q", cfg.Proxmox.URL)
	}
	if cfg.Proxmox.TokenID != "labdeck@pve!readonly" {
		t.Errorf("Proxmox.TokenID = %q", cfg.Proxmox.TokenID)
	}
	if cfg.Proxmox.TokenSecret.Raw() != "test-token-value" {
		t.Errorf("TokenSecret.Raw() = %q, want %q", cfg.Proxmox.TokenSecret.Raw(), "test-token-value")
	}
	if !cfg.Proxmox.ReadOnly {
		t.Error("Proxmox.ReadOnly = false, want true")
	}
	if time.Duration(cfg.Proxmox.PollInterval) != 10*time.Second {
		t.Errorf("Proxmox.PollInterval = %v, want 10s", cfg.Proxmox.PollInterval)
	}
	if cfg.Proxmox.TLS.CertFingerprint != "AA:BB:CC" {
		t.Errorf("CertFingerprint = %q, want AA:BB:CC", cfg.Proxmox.TLS.CertFingerprint)
	}
	if cfg.Proxmox.TLS.CACertPath != "/etc/labdeck/ca.pem" {
		t.Errorf("CACertPath = %q", cfg.Proxmox.TLS.CACertPath)
	}
	if cfg.Auth.Username != "labadmin" {
		t.Errorf("Auth.Username = %q, want labadmin", cfg.Auth.Username)
	}
	if cfg.Auth.PasswordHash.Raw() != "test-hash-aaaa-aaaa" {
		t.Errorf("Auth.PasswordHash.Raw() = %q, want test-hash-aaaa-aaaa", cfg.Auth.PasswordHash.Raw())
	}
	if time.Duration(cfg.Auth.SessionIdleTimeout) != 12*time.Hour {
		t.Errorf("Auth.SessionIdleTimeout = %v, want 12h", cfg.Auth.SessionIdleTimeout)
	}
	if time.Duration(cfg.Auth.SessionMaxLifetime) != 72*time.Hour {
		t.Errorf("Auth.SessionMaxLifetime = %v, want 72h", cfg.Auth.SessionMaxLifetime)
	}
	if !cfg.Auth.SecureCookie {
		t.Error("Auth.SecureCookie = false, want true")
	}
	if !cfg.Auth.TrustProxy {
		t.Error("Auth.TrustProxy = false, want true")
	}
	if cfg.Log.Level != "debug" {
		t.Errorf("Log.Level = %q, want normalized %q", cfg.Log.Level, "debug")
	}

	emptyPath := filepath.Join(dir, "empty.yaml")
	if err := os.WriteFile(emptyPath, []byte(""), 0o600); err != nil {
		t.Fatalf("WriteFile empty failed: %v", err)
	}
	if _, err := Load(emptyPath, true, nil); err != nil {
		t.Fatalf("Load empty YAML failed: %v", err)
	}

	unknownPath := filepath.Join(dir, "unknown.yaml")
	unknownYAML := "server:\n  listen: \":8080\"\n  unknown_field: true\n"
	if err := os.WriteFile(unknownPath, []byte(unknownYAML), 0o600); err != nil {
		t.Fatalf("WriteFile unknown failed: %v", err)
	}
	if _, err := Load(unknownPath, true, nil); err == nil {
		t.Fatal("Load unknown YAML field succeeded, want error")
	}
}

func TestEnvOverridesPrecedence(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	yamlBody := `server:
  listen: ":8080"
  tls_cert: "/old/cert.pem"
  tls_key: "/old/key.pem"
proxmox:
  url: "https://old.local:8006"
  token_id: "old@pve!tok"
  token_secret: "old-secret"
  read_only: false
  poll_interval: "5s"
  tls:
    insecure_skip_verify: false
    cert_fingerprint: "OLD"
    ca_cert_path: "/old/ca.pem"
auth:
  username: "oldadmin"
  password_hash: "old-hash-value"
  session_idle_timeout: "1h"
  session_max_lifetime: "2h"
  secure_cookie: false
  trust_proxy: false
log:
  level: "info"
`
	if err := os.WriteFile(path, []byte(yamlBody), 0o600); err != nil {
		t.Fatalf("WriteFile failed: %v", err)
	}

	t.Setenv("LABDECK_LISTEN", ":9090")
	t.Setenv("LABDECK_TLS_CERT", "/new/cert.pem")
	t.Setenv("LABDECK_TLS_KEY", "/new/key.pem")
	t.Setenv("LABDECK_PROXMOX_URL", "http://new.local:8006")
	t.Setenv("LABDECK_PROXMOX_TOKEN_ID", "new@pve!tok")
	t.Setenv("LABDECK_PROXMOX_TOKEN_SECRET", "new-secret")
	t.Setenv("LABDECK_PROXMOX_READ_ONLY", "true")
	t.Setenv("LABDECK_PROXMOX_POLL_INTERVAL", "15s")
	t.Setenv("LABDECK_PROXMOX_TLS_INSECURE_SKIP_VERIFY", "true")
	t.Setenv("LABDECK_PROXMOX_TLS_CERT_FINGERPRINT", "NEW-FP")
	t.Setenv("LABDECK_PROXMOX_TLS_CA_CERT_PATH", "/new/ca.pem")
	t.Setenv("LABDECK_AUTH_USERNAME", "newadmin")
	t.Setenv("LABDECK_AUTH_PASSWORD_HASH", "new-hash-value")
	t.Setenv("LABDECK_AUTH_SESSION_IDLE_TIMEOUT", "6h")
	t.Setenv("LABDECK_AUTH_SESSION_MAX_LIFETIME", "48h")
	t.Setenv("LABDECK_AUTH_SECURE_COOKIE", "true")
	t.Setenv("LABDECK_AUTH_TRUST_PROXY", "true")
	t.Setenv("LABDECK_LOG_LEVEL", "WARN")

	cfg, err := Load(path, true, nil)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}

	if cfg.Server.Listen != ":9090" {
		t.Errorf("Listen = %q, want :9090", cfg.Server.Listen)
	}
	if cfg.Server.TLSCert != "/new/cert.pem" || cfg.Server.TLSKey != "/new/key.pem" {
		t.Errorf("TLS paths = (%q, %q)", cfg.Server.TLSCert, cfg.Server.TLSKey)
	}
	if cfg.Proxmox.URL != "http://new.local:8006" {
		t.Errorf("Proxmox.URL = %q", cfg.Proxmox.URL)
	}
	if cfg.Proxmox.TokenID != "new@pve!tok" {
		t.Errorf("Proxmox.TokenID = %q", cfg.Proxmox.TokenID)
	}
	if cfg.Proxmox.TokenSecret.Raw() != "new-secret" {
		t.Errorf("TokenSecret.Raw() = %q, want new-secret", cfg.Proxmox.TokenSecret.Raw())
	}
	if !cfg.Proxmox.ReadOnly {
		t.Error("Proxmox.ReadOnly = false, want true")
	}
	if time.Duration(cfg.Proxmox.PollInterval) != 15*time.Second {
		t.Errorf("PollInterval = %v, want 15s", cfg.Proxmox.PollInterval)
	}
	if !cfg.Proxmox.TLS.InsecureSkipVerify {
		t.Error("InsecureSkipVerify = false, want true")
	}
	if cfg.Proxmox.TLS.CertFingerprint != "NEW-FP" {
		t.Errorf("CertFingerprint = %q, want NEW-FP", cfg.Proxmox.TLS.CertFingerprint)
	}
	if cfg.Proxmox.TLS.CACertPath != "/new/ca.pem" {
		t.Errorf("CACertPath = %q, want /new/ca.pem", cfg.Proxmox.TLS.CACertPath)
	}
	if cfg.Auth.Username != "newadmin" {
		t.Errorf("Auth.Username = %q, want newadmin", cfg.Auth.Username)
	}
	if cfg.Auth.PasswordHash.Raw() != "new-hash-value" {
		t.Errorf("Auth.PasswordHash.Raw() = %q, want new-hash-value", cfg.Auth.PasswordHash.Raw())
	}
	if time.Duration(cfg.Auth.SessionIdleTimeout) != 6*time.Hour {
		t.Errorf("Auth.SessionIdleTimeout = %v, want 6h", cfg.Auth.SessionIdleTimeout)
	}
	if time.Duration(cfg.Auth.SessionMaxLifetime) != 48*time.Hour {
		t.Errorf("Auth.SessionMaxLifetime = %v, want 48h", cfg.Auth.SessionMaxLifetime)
	}
	if !cfg.Auth.SecureCookie {
		t.Error("Auth.SecureCookie = false, want true")
	}
	if !cfg.Auth.TrustProxy {
		t.Error("Auth.TrustProxy = false, want true")
	}
	if cfg.Log.Level != "warn" {
		t.Errorf("Log.Level = %q, want warn", cfg.Log.Level)
	}
}

func TestValidationErrors(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*Config)
	}{
		{
			name: "poll interval below 2s",
			mutate: func(c *Config) {
				c.Proxmox.PollInterval = Duration(1500 * time.Millisecond)
			},
		},
		{
			name: "tls_cert set without tls_key",
			mutate: func(c *Config) {
				c.Server.TLSCert = "/etc/cert.pem"
				c.Server.TLSKey = ""
			},
		},
		{
			name: "tls_key set without tls_cert",
			mutate: func(c *Config) {
				c.Server.TLSCert = ""
				c.Server.TLSKey = "/etc/key.pem"
			},
		},
		{
			name: "invalid log level",
			mutate: func(c *Config) {
				c.Log.Level = "verbose"
			},
		},
		{
			name: "invalid proxmox url scheme",
			mutate: func(c *Config) {
				c.Proxmox.URL = "ftp://pve.local:8006"
			},
		},
		{
			name: "invalid proxmox url missing host",
			mutate: func(c *Config) {
				c.Proxmox.URL = "https://"
			},
		},
		{
			name: "empty server listen",
			mutate: func(c *Config) {
				c.Server.Listen = "   "
			},
		},
		{
			name: "auth username exceeds max length",
			mutate: func(c *Config) {
				c.Auth.Username = strings.Repeat("a", 65)
			},
		},
		{
			name: "auth username contains whitespace",
			mutate: func(c *Config) {
				c.Auth.Username = "bad user"
			},
		},
		{
			name: "auth username contains control char",
			mutate: func(c *Config) {
				c.Auth.Username = "bad\x00user"
			},
		},
		{
			name: "session idle timeout below 1m",
			mutate: func(c *Config) {
				c.Auth.SessionIdleTimeout = Duration(30 * time.Second)
			},
		},
		{
			name: "session max lifetime less than idle timeout",
			mutate: func(c *Config) {
				c.Auth.SessionIdleTimeout = Duration(12 * time.Hour)
				c.Auth.SessionMaxLifetime = Duration(6 * time.Hour)
			},
		},
		{
			name: "session max lifetime exceeds 30 days",
			mutate: func(c *Config) {
				c.Auth.SessionMaxLifetime = Duration(31 * 24 * time.Hour)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Default()
			tc.mutate(cfg)
			if err := cfg.Validate(); err == nil {
				t.Fatalf("Validate() succeeded for %s, want error", tc.name)
			}
		})
	}

	t.Run("blank auth username defaults to admin", func(t *testing.T) {
		cfg := Default()
		cfg.Auth.Username = "   "
		if err := cfg.Validate(); err != nil {
			t.Fatalf("Validate() failed: %v", err)
		}
		if cfg.Auth.Username != "admin" {
			t.Errorf("Auth.Username = %q, want admin", cfg.Auth.Username)
		}
	})
}

func TestInvalidAuthEnvOverrides(t *testing.T) {
	cases := []struct {
		envKey string
		envVal string
	}{
		{envKey: "LABDECK_AUTH_SESSION_IDLE_TIMEOUT", envVal: "not-a-duration"},
		{envKey: "LABDECK_AUTH_SESSION_MAX_LIFETIME", envVal: "not-a-duration"},
		{envKey: "LABDECK_AUTH_SECURE_COOKIE", envVal: "not-a-bool"},
		{envKey: "LABDECK_AUTH_TRUST_PROXY", envVal: "not-a-bool"},
	}

	for _, tc := range cases {
		t.Run(tc.envKey, func(t *testing.T) {
			t.Chdir(t.TempDir())
			t.Setenv("LABDECK_CONFIG", "")
			t.Setenv(tc.envKey, tc.envVal)
			if _, err := Load("", false, nil); err == nil {
				t.Fatalf("Load succeeded with %s=%q, want error", tc.envKey, tc.envVal)
			}
		})
	}
}

func TestSecretRedaction(t *testing.T) {
	const rawSecret = "super-sensitive-token-value"
	s := Secret(rawSecret)
	empty := Secret("")

	if s.Raw() != rawSecret {
		t.Fatalf("Raw() = %q, want %q", s.Raw(), rawSecret)
	}
	if empty.Raw() != "" {
		t.Fatalf("empty.Raw() = %q, want empty", empty.Raw())
	}

	if got := fmt.Sprint(s); got != "[REDACTED]" {
		t.Errorf("fmt.Sprint(s) = %q, want [REDACTED]", got)
	}
	if got := fmt.Sprint(empty); got != "" {
		t.Errorf("fmt.Sprint(empty) = %q, want empty", got)
	}

	if got := fmt.Sprintf("%#v", s); got != "[REDACTED]" {
		t.Errorf("fmt.Sprintf(%%#v, s) = %q, want [REDACTED]", got)
	}
	if got := fmt.Sprintf("%#v", empty); got != "" {
		t.Errorf("fmt.Sprintf(%%#v, empty) = %q, want empty", got)
	}

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
	logger.Info("checking secret", "secret", s, "empty", empty)
	if strings.Contains(logBuf.String(), rawSecret) {
		t.Fatalf("slog output leaked secret: %s", logBuf.String())
	}
	if !strings.Contains(logBuf.String(), `"secret":"[REDACTED]"`) {
		t.Errorf("slog output missing redacted marker: %s", logBuf.String())
	}

	jsonBytes, err := json.Marshal(struct {
		Token Secret `json:"token"`
		Empty Secret `json:"empty"`
	}{Token: s, Empty: empty})
	if err != nil {
		t.Fatalf("json.Marshal failed: %v", err)
	}
	if strings.Contains(string(jsonBytes), rawSecret) {
		t.Fatalf("json.Marshal leaked secret: %s", string(jsonBytes))
	}
	if string(jsonBytes) != `{"token":"[REDACTED]","empty":""}` {
		t.Errorf("json.Marshal = %s, want %s", string(jsonBytes), `{"token":"[REDACTED]","empty":""}`)
	}

	yamlBytes, err := yaml.Marshal(struct {
		Token Secret `yaml:"token"`
		Empty Secret `yaml:"empty"`
	}{Token: s, Empty: empty})
	if err != nil {
		t.Fatalf("yaml.Marshal failed: %v", err)
	}
	if strings.Contains(string(yamlBytes), rawSecret) {
		t.Fatalf("yaml.Marshal leaked secret: %s", string(yamlBytes))
	}
	if !strings.Contains(string(yamlBytes), `token: '[REDACTED]'`) && !strings.Contains(string(yamlBytes), `token: "[REDACTED]"`) && !strings.Contains(string(yamlBytes), `token: [REDACTED]`) {
		t.Errorf("yaml.Marshal missing redacted marker: %s", string(yamlBytes))
	}

	cfg := Default()
	const rawHash = "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0c2FsdA$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g"
	cfg.Auth.PasswordHash = Secret(rawHash)

	var cfgLogBuf bytes.Buffer
	cfgLogger := slog.New(slog.NewJSONHandler(&cfgLogBuf, nil))
	cfgLogger.Info("auth config", "auth", cfg.Auth)
	if strings.Contains(cfgLogBuf.String(), rawHash) {
		t.Fatalf("slog output leaked Auth.PasswordHash: %s", cfgLogBuf.String())
	}
	if !strings.Contains(cfgLogBuf.String(), "[REDACTED]") {
		t.Errorf("slog output missing redacted marker for Auth.PasswordHash: %s", cfgLogBuf.String())
	}

	authJSON, err := json.Marshal(cfg.Auth)
	if err != nil {
		t.Fatalf("json.Marshal(cfg.Auth) failed: %v", err)
	}
	if strings.Contains(string(authJSON), rawHash) {
		t.Fatalf("json.Marshal leaked Auth.PasswordHash: %s", string(authJSON))
	}
	if !strings.Contains(string(authJSON), `"[REDACTED]"`) {
		t.Errorf("json.Marshal missing redacted marker for Auth.PasswordHash: %s", string(authJSON))
	}

	authYAML, err := yaml.Marshal(cfg.Auth)
	if err != nil {
		t.Fatalf("yaml.Marshal(cfg.Auth) failed: %v", err)
	}
	if strings.Contains(string(authYAML), rawHash) {
		t.Fatalf("yaml.Marshal leaked Auth.PasswordHash: %s", string(authYAML))
	}
	if !strings.Contains(string(authYAML), "[REDACTED]") {
		t.Errorf("yaml.Marshal missing redacted marker for Auth.PasswordHash: %s", string(authYAML))
	}
}

func TestIsOverlyPermissive(t *testing.T) {
	tests := []struct {
		mode os.FileMode
		want bool
	}{
		{mode: 0o600, want: false},
		{mode: 0o400, want: false},
		{mode: 0o644, want: true},
		{mode: 0o640, want: true},
		{mode: 0o604, want: true},
	}

	for _, tc := range tests {
		if got := IsOverlyPermissive(tc.mode); got != tc.want {
			t.Errorf("IsOverlyPermissive(%#o) = %v, want %v", tc.mode, got, tc.want)
		}
	}
}

func TestInsecureSkipVerifyLogsWarning(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("LABDECK_CONFIG", "")
	t.Setenv("LABDECK_PROXMOX_TLS_INSECURE_SKIP_VERIFY", "true")

	handler, records := newCaptureHandler(slog.LevelDebug)
	logger := slog.New(handler)

	cfg, err := Load("", false, logger)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if !cfg.Proxmox.TLS.InsecureSkipVerify {
		t.Fatal("InsecureSkipVerify = false, want true")
	}

	found := false
	for _, rec := range *records {
		if rec.Level == slog.LevelWarn && strings.Contains(rec.Message, "insecure_skip_verify=true") {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected warning log for insecure_skip_verify=true, got records: %+v", *records)
	}
}
