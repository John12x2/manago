// Package config loads, validates, and redacts LabDeck runtime configuration.
package config

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unicode"

	"gopkg.in/yaml.v3"
)

const (
	defaultConfigPath         = "config.yaml"
	defaultListen             = ":8080"
	defaultPollInterval       = 5 * time.Second
	minPollInterval           = 2 * time.Second
	defaultLogLevel           = "info"
	defaultAuthUsername       = "admin"
	defaultSessionIdleTimeout = 24 * time.Hour
	defaultSessionMaxLifetime = 168 * time.Hour
	minSessionIdleTimeout     = time.Minute
	maxSessionMaxLifetime     = 30 * 24 * time.Hour
	maxAuthUsernameLen        = 64
	redactedValue             = "[REDACTED]"
)

// Secret holds a sensitive string value that redacts itself in logs, fmt output, JSON, and YAML.
type Secret string

// String implements fmt.Stringer without exposing the secret value.
func (s Secret) String() string {
	if s == "" {
		return ""
	}
	return redactedValue
}

// GoString implements fmt.GoStringer without exposing the secret value.
func (s Secret) GoString() string {
	if s == "" {
		return ""
	}
	return redactedValue
}

// LogValue implements slog.LogValuer without exposing the secret value.
func (s Secret) LogValue() slog.Value {
	if s == "" {
		return slog.StringValue("")
	}
	return slog.StringValue(redactedValue)
}

// MarshalJSON implements json.Marshaler without exposing the secret value.
func (s Secret) MarshalJSON() ([]byte, error) {
	if s == "" {
		return []byte(`""`), nil
	}
	return []byte(`"` + redactedValue + `"`), nil
}

// MarshalYAML implements yaml.Marshaler without exposing the secret value.
func (s Secret) MarshalYAML() (any, error) {
	if s == "" {
		return "", nil
	}
	return redactedValue, nil
}

// Raw returns the underlying secret value for authorized callers.
func (s Secret) Raw() string {
	return string(s)
}

// Duration wraps time.Duration to support human-readable YAML duration strings such as "5s".
type Duration time.Duration

// UnmarshalYAML parses a YAML duration string using time.ParseDuration.
func (d *Duration) UnmarshalYAML(value *yaml.Node) error {
	var raw string
	if err := value.Decode(&raw); err != nil {
		return err
	}
	parsed, err := time.ParseDuration(raw)
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", raw, err)
	}
	*d = Duration(parsed)
	return nil
}

// MarshalYAML formats the duration as a Go duration string.
func (d Duration) MarshalYAML() (any, error) {
	return time.Duration(d).String(), nil
}

// String returns the standard string representation of the duration.
func (d Duration) String() string {
	return time.Duration(d).String()
}

// Config is the top-level LabDeck configuration.
type Config struct {
	Server  ServerConfig  `yaml:"server"`
	Proxmox ProxmoxConfig `yaml:"proxmox"`
	Auth    AuthConfig    `yaml:"auth"`
	Log     LogConfig     `yaml:"log"`
}

// AuthConfig configures local single-admin authentication and session behavior.
type AuthConfig struct {
	Username           string   `yaml:"username"`
	PasswordHash       Secret   `yaml:"password_hash"`
	SessionIdleTimeout Duration `yaml:"session_idle_timeout"`
	SessionMaxLifetime Duration `yaml:"session_max_lifetime"`
	SecureCookie       bool     `yaml:"secure_cookie"`
	TrustProxy         bool     `yaml:"trust_proxy"`
}

// ServerConfig configures the LabDeck HTTP/HTTPS server.
type ServerConfig struct {
	Listen  string `yaml:"listen"`
	TLSCert string `yaml:"tls_cert"`
	TLSKey  string `yaml:"tls_key"`
}

// ProxmoxConfig configures the upstream Proxmox VE API connection and polling behavior.
type ProxmoxConfig struct {
	URL          string    `yaml:"url"`
	TokenID      string    `yaml:"token_id"`
	TokenSecret  Secret    `yaml:"token_secret"`
	ReadOnly     bool      `yaml:"read_only"`
	PollInterval Duration  `yaml:"poll_interval"`
	TLS          TLSConfig `yaml:"tls"`
}

// TLSConfig configures TLS verification for the upstream Proxmox VE server.
type TLSConfig struct {
	InsecureSkipVerify bool   `yaml:"insecure_skip_verify"`
	CertFingerprint    string `yaml:"cert_fingerprint"`
	CACertPath         string `yaml:"ca_cert_path"`
}

// LogConfig configures structured logging behavior.
type LogConfig struct {
	Level string `yaml:"level"`
}

// Default returns a Config populated with safe default values.
func Default() *Config {
	return &Config{
		Server: ServerConfig{
			Listen: defaultListen,
		},
		Proxmox: ProxmoxConfig{
			PollInterval: Duration(defaultPollInterval),
			TLS: TLSConfig{
				InsecureSkipVerify: false,
			},
		},
		Auth: AuthConfig{
			Username:           defaultAuthUsername,
			SessionIdleTimeout: Duration(defaultSessionIdleTimeout),
			SessionMaxLifetime: Duration(defaultSessionMaxLifetime),
			SecureCookie:       false,
			TrustProxy:         false,
		},
		Log: LogConfig{
			Level: defaultLogLevel,
		},
	}
}

// Load reads configuration from YAML (if present), applies environment overrides, validates
// the resulting configuration, and logs any security warnings.
func Load(path string, explicitPath bool, logger *slog.Logger) (*Config, error) {
	if path == "" {
		if envPath := os.Getenv("LABDECK_CONFIG"); envPath != "" {
			path = envPath
			explicitPath = true
		} else {
			path = defaultConfigPath
			explicitPath = false
		}
	}

	cleanPath := filepath.Clean(path)
	cfg := Default()

	err := loadConfigFile(cleanPath, cfg, logger)
	switch {
	case err == nil:
	case errors.Is(err, os.ErrNotExist):
		if explicitPath {
			return nil, fmt.Errorf("config file not found: %s: %w", cleanPath, err)
		}
	default:
		return nil, err
	}

	if err := applyEnvOverrides(cfg); err != nil {
		return nil, err
	}

	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	if cfg.Proxmox.TLS.InsecureSkipVerify && logger != nil {
		logger.Warn("TLS certificate verification for Proxmox is DISABLED (insecure_skip_verify=true); use cert_fingerprint or ca_cert_path instead")
	}

	return cfg, nil
}

func loadConfigFile(cleanPath string, cfg *Config, logger *slog.Logger) error {
	dir := filepath.Dir(cleanPath)
	base := filepath.Base(cleanPath)

	root, err := os.OpenRoot(dir)
	if err != nil {
		return fmt.Errorf("open config directory %s: %w", dir, err)
	}
	defer func() {
		_ = root.Close()
	}()

	f, err := root.Open(base)
	if err != nil {
		return fmt.Errorf("open config file %s: %w", cleanPath, err)
	}
	defer func() {
		_ = f.Close()
	}()

	CheckFilePermissions(cleanPath, logger)

	dec := yaml.NewDecoder(f)
	dec.KnownFields(true)
	if err := dec.Decode(cfg); err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("decode config file %s: %w", cleanPath, err)
	}

	return nil
}

func applyEnvOverrides(cfg *Config) error {
	if v := os.Getenv("LABDECK_LISTEN"); v != "" {
		cfg.Server.Listen = v
	}
	if v := os.Getenv("LABDECK_TLS_CERT"); v != "" {
		cfg.Server.TLSCert = v
	}
	if v := os.Getenv("LABDECK_TLS_KEY"); v != "" {
		cfg.Server.TLSKey = v
	}
	if v := os.Getenv("LABDECK_PROXMOX_URL"); v != "" {
		cfg.Proxmox.URL = v
	}
	if v := os.Getenv("LABDECK_PROXMOX_TOKEN_ID"); v != "" {
		cfg.Proxmox.TokenID = v
	}
	if v := os.Getenv("LABDECK_PROXMOX_TOKEN_SECRET"); v != "" {
		cfg.Proxmox.TokenSecret = Secret(v)
	}
	if v := os.Getenv("LABDECK_PROXMOX_READ_ONLY"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("invalid LABDECK_PROXMOX_READ_ONLY: %w", err)
		}
		cfg.Proxmox.ReadOnly = b
	}
	if v := os.Getenv("LABDECK_PROXMOX_POLL_INTERVAL"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return fmt.Errorf("invalid LABDECK_PROXMOX_POLL_INTERVAL: %w", err)
		}
		cfg.Proxmox.PollInterval = Duration(d)
	}
	if v := os.Getenv("LABDECK_PROXMOX_TLS_INSECURE_SKIP_VERIFY"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("invalid LABDECK_PROXMOX_TLS_INSECURE_SKIP_VERIFY: %w", err)
		}
		cfg.Proxmox.TLS.InsecureSkipVerify = b
	}
	if v := os.Getenv("LABDECK_PROXMOX_TLS_CERT_FINGERPRINT"); v != "" {
		cfg.Proxmox.TLS.CertFingerprint = v
	}
	if v := os.Getenv("LABDECK_PROXMOX_TLS_CA_CERT_PATH"); v != "" {
		cfg.Proxmox.TLS.CACertPath = v
	}
	if v := os.Getenv("LABDECK_AUTH_USERNAME"); v != "" {
		cfg.Auth.Username = v
	}
	if v := os.Getenv("LABDECK_AUTH_PASSWORD_HASH"); v != "" {
		cfg.Auth.PasswordHash = Secret(v)
	}
	if v := os.Getenv("LABDECK_AUTH_SESSION_IDLE_TIMEOUT"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return fmt.Errorf("invalid LABDECK_AUTH_SESSION_IDLE_TIMEOUT: %w", err)
		}
		cfg.Auth.SessionIdleTimeout = Duration(d)
	}
	if v := os.Getenv("LABDECK_AUTH_SESSION_MAX_LIFETIME"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return fmt.Errorf("invalid LABDECK_AUTH_SESSION_MAX_LIFETIME: %w", err)
		}
		cfg.Auth.SessionMaxLifetime = Duration(d)
	}
	if v := os.Getenv("LABDECK_AUTH_SECURE_COOKIE"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("invalid LABDECK_AUTH_SECURE_COOKIE: %w", err)
		}
		cfg.Auth.SecureCookie = b
	}
	if v := os.Getenv("LABDECK_AUTH_TRUST_PROXY"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("invalid LABDECK_AUTH_TRUST_PROXY: %w", err)
		}
		cfg.Auth.TrustProxy = b
	}
	if v := os.Getenv("LABDECK_LOG_LEVEL"); v != "" {
		cfg.Log.Level = v
	}
	return nil
}

// Validate checks configuration invariants and normalizes fields such as log level.
func (c *Config) Validate() error {
	if strings.TrimSpace(c.Server.Listen) == "" {
		return errors.New("server.listen must not be empty")
	}
	if (c.Server.TLSCert == "") != (c.Server.TLSKey == "") {
		return errors.New("server.tls_cert and server.tls_key must both be set or both be empty")
	}
	if time.Duration(c.Proxmox.PollInterval) < minPollInterval {
		return fmt.Errorf("proxmox.poll_interval must be at least %s (got %s)", minPollInterval, time.Duration(c.Proxmox.PollInterval))
	}
	if c.Proxmox.URL != "" {
		u, err := url.Parse(c.Proxmox.URL)
		if err != nil {
			return fmt.Errorf("invalid proxmox.url: %w", err)
		}
		if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("invalid proxmox.url %q: must use http or https scheme with a non-empty host", c.Proxmox.URL)
		}
	}

	c.Auth.Username = strings.TrimSpace(c.Auth.Username)
	if c.Auth.Username == "" {
		c.Auth.Username = defaultAuthUsername
	}
	if len(c.Auth.Username) > maxAuthUsernameLen {
		return fmt.Errorf("auth.username must not exceed %d characters", maxAuthUsernameLen)
	}
	for _, r := range c.Auth.Username {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return errors.New("auth.username must not contain whitespace or control characters")
		}
	}
	if time.Duration(c.Auth.SessionIdleTimeout) < minSessionIdleTimeout {
		return fmt.Errorf("auth.session_idle_timeout must be at least %s (got %s)", minSessionIdleTimeout, time.Duration(c.Auth.SessionIdleTimeout))
	}
	if time.Duration(c.Auth.SessionMaxLifetime) < time.Duration(c.Auth.SessionIdleTimeout) {
		return fmt.Errorf("auth.session_max_lifetime (%s) must be at least auth.session_idle_timeout (%s)", time.Duration(c.Auth.SessionMaxLifetime), time.Duration(c.Auth.SessionIdleTimeout))
	}
	if time.Duration(c.Auth.SessionMaxLifetime) > maxSessionMaxLifetime {
		return fmt.Errorf("auth.session_max_lifetime must not exceed %s (got %s)", maxSessionMaxLifetime, time.Duration(c.Auth.SessionMaxLifetime))
	}

	c.Log.Level = strings.ToLower(strings.TrimSpace(c.Log.Level))
	switch c.Log.Level {
	case "debug", "info", "warn", "error":
	default:
		return fmt.Errorf("invalid log.level %q: must be one of debug, info, warn, error", c.Log.Level)
	}

	return nil
}

// IsOverlyPermissive reports whether a POSIX file mode grants any permissions to group or others.
func IsOverlyPermissive(mode os.FileMode) bool {
	return mode.Perm()&0o077 != 0
}

// CheckFilePermissions warns if a config file is readable by group or other users on POSIX systems.
func CheckFilePermissions(cleanPath string, logger *slog.Logger) {
	if runtime.GOOS == "windows" {
		if logger != nil {
			logger.Debug("skipping POSIX config permission check on Windows", "path", cleanPath)
		}
		return
	}
	root, err := os.OpenRoot(filepath.Dir(cleanPath))
	if err != nil {
		return
	}
	defer func() {
		_ = root.Close()
	}()
	info, err := root.Stat(filepath.Base(cleanPath))
	if err != nil {
		return
	}
	if IsOverlyPermissive(info.Mode()) && logger != nil {
		logger.Warn("config file is readable by other users; restrict permissions to 0600", "path", cleanPath, "mode", fmt.Sprintf("%04o", info.Mode().Perm()))
	}
}
