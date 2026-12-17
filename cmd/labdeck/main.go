// Command labdeck runs the LabDeck Proxmox VE manager server.
package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/subtle"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"golang.org/x/term"

	"labdeck/internal/api"
	"labdeck/internal/auth"
	"labdeck/internal/config"
	"labdeck/internal/events"
	"labdeck/internal/proxmox"
	"labdeck/web"
)

var (
	version              = "0.1.0-dev"
	errEmptyPasswordHash = errors.New("authentication password_hash is not configured; run 'labdeck hash-password' and set auth.password_hash in config.yaml (or LABDECK_AUTH_PASSWORD_HASH)")
)

func main() {
	os.Exit(run())
}

func run() int {
	if len(os.Args) > 1 && os.Args[1] == "hash-password" {
		return runHashPasswordCLI(os.Args[2:], os.Stdin, os.Stdout, os.Stderr)
	}

	configPath := flag.String("config", "", "path to YAML configuration file")
	showVersion := flag.Bool("version", false, "print version and exit")
	smokeTest := flag.Bool("smoke-test", false, "connect to Proxmox (read-only), print version and guest list, and exit")
	flag.Parse()

	if *showVersion {
		fmt.Println(version)
		return 0
	}

	bootstrapLogger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}))

	cfg, err := config.Load(*configPath, *configPath != "", bootstrapLogger)
	if err != nil {
		bootstrapLogger.Error("failed to load configuration", "error", err)
		return 1
	}

	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{
		Level: parseLogLevel(cfg.Log.Level),
	}))

	if *smokeTest {
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()
		smokeCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		return runSmokeTest(smokeCtx, cfg.Proxmox, os.Stdout, os.Stderr, logger)
	}

	rawHash, err := validateServerAuthConfig(cfg.Auth)
	if err != nil {
		if errors.Is(err, errEmptyPasswordHash) {
			logger.Error(err.Error())
		} else {
			logger.Error("invalid auth.password_hash configuration", "error", err)
		}
		return 1
	}

	staticFS, err := web.DistFS()
	if err != nil {
		logger.Error("failed to load embedded static assets", "error", err)
		return 1
	}

	hub, client, err := buildHub(cfg.Proxmox, logger)
	if err != nil {
		logger.Error("failed to initialize Proxmox client", "error", err)
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	hubCtx, cancelHub := context.WithCancel(ctx)
	defer cancelHub()
	hub.Start(hubCtx)

	sessionStore := auth.NewStore(time.Duration(cfg.Auth.SessionIdleTimeout), time.Duration(cfg.Auth.SessionMaxLifetime))
	rateLimiter := auth.NewRateLimiter()
	go sessionStore.StartCleanup(hubCtx, 5*time.Minute)

	var controller api.ProxmoxController
	if client != nil {
		controller = client
	}
	secureCookie := (cfg.Server.TLSCert != "" && cfg.Server.TLSKey != "") || cfg.Auth.SecureCookie
	router := api.NewRouter(api.RouterConfig{
		StaticFS:   staticFS,
		Version:    version,
		Provider:   hub,
		Controller: controller,
		ReadOnly:   cfg.Proxmox.ReadOnly,
		Logger:     logger,
		Auth: &api.AuthOptions{
			Username:     cfg.Auth.Username,
			PasswordHash: rawHash,
			Store:        sessionStore,
			RateLimiter:  rateLimiter,
			SecureCookie: secureCookie,
			TrustProxy:   cfg.Auth.TrustProxy,
		},
		Settings: buildSettingsInfo(cfg, version),
	})
	srv := &http.Server{
		Addr:              cfg.Server.Listen,
		Handler:           router,
		BaseContext:       func(net.Listener) context.Context { return ctx },
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		var serveErr error
		if cfg.Server.TLSCert != "" && cfg.Server.TLSKey != "" {
			logger.Info("starting LabDeck HTTPS server", "listen", cfg.Server.Listen, "version", version)
			serveErr = srv.ListenAndServeTLS(cfg.Server.TLSCert, cfg.Server.TLSKey)
		} else {
			logger.Info("starting LabDeck HTTP server", "listen", cfg.Server.Listen, "version", version)
			serveErr = srv.ListenAndServe()
		}
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errCh <- serveErr
		}
		close(errCh)
	}()

	select {
	case serveErr, ok := <-errCh:
		cancelHub()
		waitHubDone(hub, logger)
		if ok && serveErr != nil {
			logger.Error("server exited with error", "error", serveErr)
			return 1
		}
		return 0
	case <-ctx.Done():
		logger.Info("shutdown signal received")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			logger.Error("graceful shutdown failed", "error", err)
			cancelHub()
			waitHubDone(hub, logger)
			return 1
		}
		cancelHub()
		waitHubDone(hub, logger)
		logger.Info("server stopped cleanly")
		return 0
	}
}

func runHashPasswordCLI(args []string, stdinFile *os.File, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("hash-password", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		writeStderrf(stderr, nil, "Usage: labdeck hash-password\n\nPrompts for a password (or reads from stdin when piped) and outputs an Argon2id PHC hash.\n")
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		writeStderrf(stderr, nil, "unexpected arguments for hash-password\n")
		fs.Usage()
		return 2
	}

	isTTY := false
	if stdinFile != nil {
		rawFD := stdinFile.Fd()
		if rawFD <= math.MaxInt {
			isTTY = term.IsTerminal(int(rawFD))
		}
	}
	return runHashPassword(stdinFile, stdout, stderr, isTTY, term.ReadPassword)
}

func runHashPassword(
	stdin io.Reader,
	stdout, stderr io.Writer,
	isTTY bool,
	readPassword func(fd int) ([]byte, error),
) int {
	var password string

	if isTTY {
		if readPassword == nil {
			writeStderrf(stderr, nil, "terminal password reader is unavailable\n")
			return 1
		}
		var fd int
		if f, ok := stdin.(*os.File); ok && f != nil {
			rawFD := f.Fd()
			if rawFD <= math.MaxInt {
				fd = int(rawFD)
			}
		}

		writeStderrf(stderr, nil, "Enter password (min %d chars): ", auth.MinPasswordLen)
		pw1, err := readPassword(fd)
		writeStderrf(stderr, nil, "\n")
		if err != nil {
			clear(pw1)
			writeStderrf(stderr, nil, "failed to read password: %v\n", err)
			return 1
		}

		writeStderrf(stderr, nil, "Confirm password: ")
		pw2, err := readPassword(fd)
		writeStderrf(stderr, nil, "\n")
		if err != nil {
			clear(pw1)
			clear(pw2)
			writeStderrf(stderr, nil, "failed to read password confirmation: %v\n", err)
			return 1
		}

		match := subtle.ConstantTimeCompare(pw1, pw2) == 1
		if !match {
			clear(pw1)
			clear(pw2)
			writeStderrf(stderr, nil, "passwords do not match\n")
			return 1
		}
		password = string(pw1)
		clear(pw1)
		clear(pw2)
	} else {
		if stdin == nil {
			writeStderrf(stderr, nil, "stdin reader is unavailable\n")
			return 1
		}
		raw, err := io.ReadAll(io.LimitReader(stdin, auth.MaxPasswordLen+16))
		if err != nil {
			writeStderrf(stderr, nil, "failed to read password from stdin: %v\n", err)
			return 1
		}
		firstLine, _, _ := bytes.Cut(raw, []byte("\n"))
		firstLine = bytes.TrimRight(firstLine, "\r")
		password = string(firstLine)
	}

	hash, err := auth.HashPassword(password)
	if err != nil {
		writeStderrf(stderr, nil, "invalid password: %v\n", err)
		return 1
	}
	if _, err := fmt.Fprintln(stdout, hash); err != nil {
		writeStderrf(stderr, nil, "failed to write password hash: %v\n", err)
		return 1
	}
	return 0
}

func validateServerAuthConfig(cfg config.AuthConfig) (string, error) {
	rawHash := strings.TrimSpace(cfg.PasswordHash.Raw())
	if rawHash == "" {
		return "", errEmptyPasswordHash
	}
	if err := auth.ValidatePasswordHashFormat(rawHash); err != nil {
		return "", fmt.Errorf("invalid auth.password_hash configuration: %w", err)
	}
	return rawHash, nil
}

func buildSettingsInfo(cfg *config.Config, ver string) api.SettingsInfo {
	if cfg == nil {
		return api.SettingsInfo{Version: ver}
	}
	fingerprintSet := strings.TrimSpace(cfg.Proxmox.TLS.CertFingerprint) != ""
	caCertSet := strings.TrimSpace(cfg.Proxmox.TLS.CACertPath) != ""
	tlsMode := "system_ca"
	switch {
	case fingerprintSet:
		tlsMode = "fingerprint"
	case caCertSet:
		tlsMode = "ca_bundle"
	case cfg.Proxmox.TLS.InsecureSkipVerify:
		tlsMode = "insecure_skip_verify"
	}

	return api.SettingsInfo{
		ProxmoxURL:            proxmox.SanitizeOriginURL(cfg.Proxmox.URL),
		TokenID:               strings.TrimSpace(cfg.Proxmox.TokenID),
		TokenConfigured:       strings.TrimSpace(cfg.Proxmox.TokenSecret.Raw()) != "",
		ReadOnly:              cfg.Proxmox.ReadOnly,
		PollIntervalSeconds:   int(time.Duration(cfg.Proxmox.PollInterval) / time.Second),
		TLSMode:               tlsMode,
		TLSInsecureSkipVerify: cfg.Proxmox.TLS.InsecureSkipVerify,
		TLSFingerprintSet:     fingerprintSet,
		TLSCACertSet:          caCertSet,
		Version:               ver,
		AuthUsername:          cfg.Auth.Username,
		SessionIdleTimeout:    cfg.Auth.SessionIdleTimeout.String(),
		SessionMaxLifetime:    cfg.Auth.SessionMaxLifetime.String(),
	}
}

func isProxmoxConfigured(cfg config.ProxmoxConfig) bool {
	return strings.TrimSpace(cfg.URL) != "" ||
		strings.TrimSpace(cfg.TokenID) != "" ||
		strings.TrimSpace(cfg.TokenSecret.Raw()) != ""
}

func buildHub(cfg config.ProxmoxConfig, logger *slog.Logger) (*events.Hub, *proxmox.Client, error) {
	if isProxmoxConfigured(cfg) {
		client, err := proxmox.NewClient(cfg, proxmox.WithLogger(logger))
		if err != nil {
			return nil, nil, err
		}
		return events.NewHub(client, time.Duration(cfg.PollInterval), cfg.ReadOnly, logger, events.WithProxmoxURL(client.BaseURL())), client, nil
	}
	if logger != nil {
		logger.Info("Proxmox connection not configured; starting in unconfigured mode")
	}
	return events.NewHub(nil, time.Duration(cfg.PollInterval), cfg.ReadOnly, logger), nil, nil
}

func waitHubDone(hub *events.Hub, logger *slog.Logger) {
	if hub == nil {
		return
	}
	waitCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	select {
	case <-hub.Done():
	case <-waitCtx.Done():
		if logger != nil {
			logger.Warn("timed out waiting for polling hub to stop")
		}
	}
}

func parseLogLevel(level string) slog.Level {
	switch level {
	case "debug":
		return slog.LevelDebug
	case "warn":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

func runSmokeTest(ctx context.Context, cfg config.ProxmoxConfig, stdout, stderr io.Writer, logger *slog.Logger) int {
	// Always force read-only mode so smoke-test can never perform upstream mutations.
	cfg.ReadOnly = true

	client, err := proxmox.NewClient(cfg, proxmox.WithLogger(logger))
	if err != nil {
		writeSmokeTestInitError(stderr, cfg, err, logger)
		return 1
	}

	ver, err := client.Version(ctx)
	if err != nil {
		writeSmokeTestAPIError(stderr, "version check", err, logger)
		return 1
	}

	resources, err := client.ClusterResources(ctx)
	if err != nil {
		writeSmokeTestAPIError(stderr, "cluster resources query", err, logger)
		return 1
	}

	var nodes, guests []proxmox.Resource
	for _, r := range resources {
		switch {
		case r.Type == "node":
			nodes = append(nodes, r)
		case r.IsGuest():
			guests = append(guests, r)
		}
	}

	slices.SortFunc(nodes, func(a, b proxmox.Resource) int {
		return cmp.Compare(a.Node, b.Node)
	})
	slices.SortFunc(guests, func(a, b proxmox.Resource) int {
		return cmp.Or(cmp.Compare(a.Node, b.Node), cmp.Compare(a.VMID, b.VMID))
	})

	if err := writeSmokeTestReport(stdout, ver, nodes, guests); err != nil {
		writeStderrf(stderr, logger, "smoke-test output error: %v\n", err)
		return 1
	}

	return 0
}

func writeSmokeTestInitError(stderr io.Writer, cfg config.ProxmoxConfig, err error, logger *slog.Logger) {
	switch {
	case strings.TrimSpace(cfg.URL) == "":
		writeStderrf(stderr, logger, "proxmox configuration error: %v (set proxmox.url in config.yaml or LABDECK_PROXMOX_URL)\n", err)
	case strings.TrimSpace(cfg.TokenID) == "":
		writeStderrf(stderr, logger, "proxmox configuration error: %v (set proxmox.token_id in config.yaml or LABDECK_PROXMOX_TOKEN_ID)\n", err)
	case strings.TrimSpace(cfg.TokenSecret.Raw()) == "":
		writeStderrf(stderr, logger, "proxmox configuration error: %v (set proxmox.token_secret in config.yaml or LABDECK_PROXMOX_TOKEN_SECRET)\n", err)
	case errors.Is(err, proxmox.ErrTLS):
		writeStderrf(stderr, logger, "proxmox TLS configuration error: %v (check proxmox.tls.cert_fingerprint or proxmox.tls.ca_cert_path)\n", err)
	default:
		writeStderrf(stderr, logger, "proxmox client initialization failed: %v\n", err)
	}
}

func writeSmokeTestAPIError(stderr io.Writer, op string, err error, logger *slog.Logger) {
	switch {
	case errors.Is(err, proxmox.ErrTLS):
		writeStderrf(stderr, logger, "proxmox %s failed (%v): check proxmox.tls.cert_fingerprint or proxmox.tls.ca_cert_path\n", op, err)
	case errors.Is(err, proxmox.ErrUnauthorized):
		writeStderrf(stderr, logger, "proxmox %s failed (%v): check proxmox.token_id and proxmox.token_secret\n", op, err)
	case errors.Is(err, proxmox.ErrForbidden):
		writeStderrf(stderr, logger, "proxmox %s failed (%v): check that PVEAuditor permissions are assigned on both the user and the API token\n", op, err)
	case errors.Is(err, proxmox.ErrUnreachable):
		writeStderrf(stderr, logger, "proxmox %s failed (%v): check proxmox.url and network connectivity\n", op, err)
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		writeStderrf(stderr, logger, "proxmox %s aborted: %v\n", op, err)
	default:
		writeStderrf(stderr, logger, "proxmox %s failed: %v\n", op, err)
	}
}

func writeStderrf(stderr io.Writer, logger *slog.Logger, format string, args ...any) {
	if _, err := fmt.Fprintf(stderr, format, args...); err != nil && logger != nil {
		logger.Debug("failed to write stderr output", "error", err)
	}
}

func writeSmokeTestReport(stdout io.Writer, ver proxmox.VersionInfo, nodes, guests []proxmox.Resource) error {
	if _, err := fmt.Fprintf(stdout, "Proxmox VE %s (release %s)\n", ver.Version, ver.Release); err != nil {
		return err
	}

	if len(nodes) > 0 {
		if _, err := fmt.Fprintln(stdout, "\nNodes:"); err != nil {
			return err
		}
		nw := tabwriter.NewWriter(stdout, 0, 8, 2, ' ', 0)
		if _, err := fmt.Fprintln(nw, "NODE\tSTATUS\tCPU%\tRAM"); err != nil {
			return err
		}
		for _, n := range nodes {
			ram := fmt.Sprintf("%s / %s", formatBytes(n.Mem), formatBytes(n.MaxMem))
			if _, err := fmt.Fprintf(nw, "%s\t%s\t%.1f%%\t%s\n", n.Node, n.Status, n.CPU*100, ram); err != nil {
				return err
			}
		}
		if err := nw.Flush(); err != nil {
			return err
		}
	}

	if len(guests) == 0 {
		_, err := fmt.Fprintln(stdout, "\nGuests: none")
		return err
	}

	if _, err := fmt.Fprintln(stdout, "\nGuests:"); err != nil {
		return err
	}
	gw := tabwriter.NewWriter(stdout, 0, 8, 2, ' ', 0)
	if _, err := fmt.Fprintln(gw, "VMID\tTYPE\tNODE\tNAME\tSTATUS\tCPU%\tRAM\tUPTIME"); err != nil {
		return err
	}
	for _, g := range guests {
		ram := fmt.Sprintf("%s / %s", formatBytes(g.Mem), formatBytes(g.MaxMem))
		if _, err := fmt.Fprintf(
			gw,
			"%d\t%s\t%s\t%s\t%s\t%.1f%%\t%s\t%s\n",
			g.VMID,
			g.Type,
			g.Node,
			g.Name,
			g.Status,
			g.CPU*100,
			ram,
			formatGuestUptime(g),
		); err != nil {
			return err
		}
	}
	return gw.Flush()
}

func formatGuestUptime(g proxmox.Resource) string {
	if g.Uptime <= 0 || g.Status == "stopped" {
		return "-"
	}
	days := g.Uptime / 86400
	hours := (g.Uptime % 86400) / 3600
	mins := (g.Uptime % 3600) / 60
	secs := g.Uptime % 60
	switch {
	case days > 0:
		return fmt.Sprintf("%dd %dh", days, hours)
	case hours > 0:
		return fmt.Sprintf("%dh %dm", hours, mins)
	case mins > 0:
		return fmt.Sprintf("%dm %ds", mins, secs)
	default:
		return fmt.Sprintf("%ds", secs)
	}
}

func formatBytes(b int64) string {
	if b <= 0 {
		return "0 B"
	}
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	suffixes := []string{"KiB", "MiB", "GiB", "TiB", "PiB"}
	div := int64(unit)
	exp := 0
	for n := b / unit; n >= unit && exp < len(suffixes)-1; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %s", float64(b)/float64(div), suffixes[exp])
}
