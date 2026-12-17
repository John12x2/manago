// Package api implements LabDeck's HTTP router, middleware, and handlers.
package api

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"math"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"

	"labdeck/internal/auth"
	"labdeck/internal/events"
	"labdeck/internal/proxmox"
)

const (
	contentSecurityPolicy = "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; img-src 'self' data:; connect-src 'self'"
	maxJSONBodyBytes      = 64 << 10 // 64 KiB
	maxBulkTargets        = 100
	bulkConcurrency       = 5
	maxTasksReturned      = 50
	defaultTaskLogLimit   = 500
	maxTaskLogLimit       = 5000
)

var defaultSSEKeepaliveInterval = 20 * time.Second

// EventsProvider supplies current Proxmox cluster snapshots and live snapshot updates.
type EventsProvider interface {
	Snapshot() events.Snapshot
	Subscribe() (<-chan events.Snapshot, func())
}

// ProxmoxController executes power control, guest inspection, snapshot, backup, and task calls against Proxmox VE.
type ProxmoxController interface {
	BaseURL() string
	Version(ctx context.Context) (proxmox.VersionInfo, error)
	ClusterResources(ctx context.Context) ([]proxmox.Resource, error)
	PowerAction(ctx context.Context, node string, guestType proxmox.GuestType, vmid int, action proxmox.PowerAction) (string, error)
	ClusterTasks(ctx context.Context) ([]proxmox.ClusterTask, error)
	TaskStatus(ctx context.Context, node, upid string) (proxmox.TaskStatus, error)
	TaskLog(ctx context.Context, node, upid string, start, limit int) ([]proxmox.TaskLogEntry, error)
	GuestStatus(ctx context.Context, node string, guestType proxmox.GuestType, vmid int) (proxmox.GuestStatus, error)
	GuestConfig(ctx context.Context, node string, guestType proxmox.GuestType, vmid int) (proxmox.GuestConfig, error)
	GuestRRDData(ctx context.Context, node string, guestType proxmox.GuestType, vmid int, timeframe proxmox.RRDTimeframe) ([]proxmox.RRDPoint, error)
	QEMUAgentInterfaces(ctx context.Context, node string, vmid int) ([]proxmox.NetworkInterface, error)
	LXCInterfaces(ctx context.Context, node string, vmid int) ([]proxmox.NetworkInterface, error)
	Snapshots(ctx context.Context, node string, guestType proxmox.GuestType, vmid int) ([]proxmox.SnapshotInfo, error)
	CreateSnapshot(ctx context.Context, node string, guestType proxmox.GuestType, vmid int, params proxmox.CreateSnapshotParams) (string, error)
	RollbackSnapshot(ctx context.Context, node string, guestType proxmox.GuestType, vmid int, snapname string) (string, error)
	DeleteSnapshot(ctx context.Context, node string, guestType proxmox.GuestType, vmid int, snapname string) (string, error)
	NodeBackupStorages(ctx context.Context, node string) ([]proxmox.StorageInfo, error)
	StorageBackups(ctx context.Context, node, storage string, vmid int) ([]proxmox.BackupContent, error)
	CreateBackup(ctx context.Context, node string, params proxmox.BackupParams) (string, error)
}

// TaskTracker is optionally implemented by an EventsProvider to track transient power transitions.
type TaskTracker interface {
	TrackTask(node string, guestType proxmox.GuestType, vmid int, action proxmox.PowerAction, upid string)
}

// AuthOptions configures single-admin authentication, session management, and proxy trust behavior.
type AuthOptions struct {
	Username     string
	PasswordHash string
	Store        *auth.Store
	RateLimiter  *auth.RateLimiter
	SecureCookie bool
	TrustProxy   bool
}

// SettingsInfo holds display-safe runtime settings exposed by GET /api/settings.
type SettingsInfo struct {
	ProxmoxURL            string `json:"proxmox_url"`
	TokenID               string `json:"token_id"`
	TokenConfigured       bool   `json:"token_configured"`
	ReadOnly              bool   `json:"read_only"`
	PollIntervalSeconds   int    `json:"poll_interval_seconds"`
	TLSMode               string `json:"tls_mode"`
	TLSInsecureSkipVerify bool   `json:"tls_insecure_skip_verify"`
	TLSFingerprintSet     bool   `json:"tls_fingerprint_set"`
	TLSCACertSet          bool   `json:"tls_ca_cert_set"`
	Version               string `json:"version"`
	AuthUsername          string `json:"auth_username"`
	SessionIdleTimeout    string `json:"session_idle_timeout"`
	SessionMaxLifetime    string `json:"session_max_lifetime"`
}

// RouterConfig configures the LabDeck HTTP router.
type RouterConfig struct {
	StaticFS          fs.FS
	Version           string
	Provider          EventsProvider
	Controller        ProxmoxController
	ReadOnly          bool
	Logger            *slog.Logger
	Auth              *AuthOptions
	Settings          SettingsInfo
	KeepaliveInterval time.Duration
}

type loginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

type authSessionResponse struct {
	Username  string `json:"username"`
	CSRFToken string `json:"csrf_token"`
	ReadOnly  bool   `json:"read_only"`
	ExpiresAt string `json:"expires_at"`
}

type logoutResponse struct {
	Status string `json:"status"`
}

type testConnectionResponse struct {
	OK             bool   `json:"ok"`
	LatencyMS      int64  `json:"latency_ms"`
	ProxmoxVersion string `json:"proxmox_version,omitempty"`
	ProxmoxRelease string `json:"proxmox_release,omitempty"`
	NodeCount      int    `json:"node_count"`
	GuestCount     int    `json:"guest_count"`
	ErrorCode      string `json:"error_code,omitempty"`
	Message        string `json:"message,omitempty"`
	Hint           string `json:"hint,omitempty"`
}

type healthResponse struct {
	Status  string `json:"status"`
	Version string `json:"version"`
}

type errorResponse struct {
	Error string `json:"error"`
}

type powerActionRequest struct {
	Action string `json:"action"`
}

type powerActionResponse struct {
	UPID   string `json:"upid"`
	Node   string `json:"node"`
	Type   string `json:"type"`
	VMID   int    `json:"vmid"`
	Action string `json:"action"`
}

type bulkPowerTarget struct {
	Node string `json:"node"`
	Type string `json:"type"`
	VMID int    `json:"vmid"`
}

type bulkPowerRequest struct {
	Action  string            `json:"action"`
	Targets []bulkPowerTarget `json:"targets"`
}

type bulkPowerResult struct {
	Node  string `json:"node"`
	Type  string `json:"type"`
	VMID  int    `json:"vmid"`
	OK    bool   `json:"ok"`
	UPID  string `json:"upid,omitempty"`
	Error string `json:"error,omitempty"`
}

type bulkPowerResponse struct {
	Action  string            `json:"action"`
	Results []bulkPowerResult `json:"results"`
}

// TaskItem represents a normalized Proxmox task entry returned by task endpoints.
type TaskItem struct {
	UPID       string `json:"upid"`
	Node       string `json:"node"`
	Type       string `json:"type"`
	ID         string `json:"id"`
	User       string `json:"user"`
	Status     string `json:"status"`
	ExitStatus string `json:"exit_status"`
	StartTime  int64  `json:"start_time"`
	EndTime    int64  `json:"end_time"`
}

type tasksResponse struct {
	Tasks []TaskItem `json:"tasks"`
}

type taskLogResponse struct {
	Lines []proxmox.TaskLogEntry `json:"lines"`
}

type guestDetailStatusResponse struct {
	VMID     int      `json:"vmid"`
	Name     string   `json:"name"`
	Status   string   `json:"status"`
	CPU      float64  `json:"cpu"`
	CPUs     int      `json:"cpus"`
	Mem      int64    `json:"mem"`
	MaxMem   int64    `json:"max_mem"`
	Disk     int64    `json:"disk"`
	MaxDisk  int64    `json:"max_disk"`
	Uptime   int64    `json:"uptime"`
	PID      int      `json:"pid"`
	Lock     string   `json:"lock"`
	Tags     []string `json:"tags"`
	Template bool     `json:"template"`
	Agent    bool     `json:"agent"`
	NetIn    int64    `json:"net_in"`
	NetOut   int64    `json:"net_out"`
}

type guestNICResponse struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Bridge   string `json:"bridge"`
	Model    string `json:"model"`
	MAC      string `json:"mac"`
	IP       string `json:"ip"`
	IP6      string `json:"ip6"`
	VLAN     int    `json:"vlan"`
	Firewall bool   `json:"firewall"`
	Raw      string `json:"raw"`
}

type guestConfigResponse struct {
	Name         string             `json:"name"`
	Cores        int                `json:"cores"`
	Sockets      int                `json:"sockets"`
	CPUType      string             `json:"cpu_type"`
	MemoryMB     int64              `json:"memory_mb"`
	SwapMB       int64              `json:"swap_mb"`
	BalloonMB    int64              `json:"balloon_mb"`
	OSType       string             `json:"os_type"`
	Arch         string             `json:"arch"`
	BIOS         string             `json:"bios"`
	Machine      string             `json:"machine"`
	BootOrder    string             `json:"boot_order"`
	OnBoot       bool               `json:"on_boot"`
	AgentEnabled bool               `json:"agent_enabled"`
	Unprivileged bool               `json:"unprivileged"`
	Features     []string           `json:"features"`
	Description  string             `json:"description"`
	Tags         []string           `json:"tags"`
	Template     bool               `json:"template"`
	Disks        []proxmox.DiskSpec `json:"disks"`
	NICs         []guestNICResponse `json:"nics"`
}

type guestDetailResponse struct {
	Node       string                     `json:"node"`
	Type       string                     `json:"type"`
	VMID       int                        `json:"vmid"`
	Status     guestDetailStatusResponse  `json:"status"`
	Config     guestConfigResponse        `json:"config"`
	Interfaces []proxmox.NetworkInterface `json:"interfaces"`
	IPStatus   string                     `json:"ip_status"`
	IPHint     string                     `json:"ip_hint"`
	ProxmoxURL string                     `json:"proxmox_url,omitempty"`
}

type guestRRDResponse struct {
	Timeframe string             `json:"timeframe"`
	Points    []proxmox.RRDPoint `json:"points"`
}

type snapshotItemResponse struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Parent      string `json:"parent"`
	SnapTime    int64  `json:"snaptime"`
	VMState     bool   `json:"vmstate"`
	Current     bool   `json:"current"`
}

type snapshotsListResponse struct {
	Snapshots []snapshotItemResponse `json:"snapshots"`
}

type createSnapshotRequest struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	VMState     bool   `json:"vmstate"`
}

type snapshotTaskResponse struct {
	UPID     string `json:"upid"`
	Node     string `json:"node"`
	Type     string `json:"type"`
	VMID     int    `json:"vmid"`
	Action   string `json:"action"`
	Snapshot string `json:"snapshot"`
}

type backupStorageResponse struct {
	Storage string `json:"storage"`
	Type    string `json:"type"`
	Avail   int64  `json:"avail"`
	Used    int64  `json:"used"`
	Total   int64  `json:"total"`
	Active  bool   `json:"active"`
	Enabled bool   `json:"enabled"`
}

type backupArchiveResponse struct {
	VolID     string `json:"volid"`
	Storage   string `json:"storage"`
	Format    string `json:"format"`
	Size      int64  `json:"size"`
	CTime     int64  `json:"ctime"`
	VMID      int    `json:"vmid"`
	Notes     string `json:"notes"`
	Protected bool   `json:"protected"`
}

type guestBackupsResponse struct {
	Storages []backupStorageResponse `json:"storages"`
	Backups  []backupArchiveResponse `json:"backups"`
	Warnings []string                `json:"warnings"`
}

type createBackupRequest struct {
	Storage  string `json:"storage"`
	Mode     string `json:"mode"`
	Compress string `json:"compress"`
}

type backupTaskResponse struct {
	UPID     string `json:"upid"`
	Node     string `json:"node"`
	Type     string `json:"type"`
	VMID     int    `json:"vmid"`
	Storage  string `json:"storage"`
	Mode     string `json:"mode"`
	Compress string `json:"compress"`
}

type statusResponseWriter struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
}

func (w *statusResponseWriter) WriteHeader(code int) {
	if !w.wroteHeader {
		w.status = code
		w.wroteHeader = true
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusResponseWriter) Write(b []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(b)
}

func (w *statusResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

// NewRouter builds the LabDeck HTTP router with security headers, request logging,
// panic recovery, authentication, CSRF protection, /healthz, /api/* endpoints,
// /api/* 404 JSON responses, and the SPA static handler.
func NewRouter(cfg RouterConfig) http.Handler {
	return newRouterWithKeepalive(cfg)
}

func newRouterWithKeepalive(cfg RouterConfig) http.Handler {
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	provider := cfg.Provider
	if provider == nil {
		provider = events.NewHub(nil, 5*time.Second, cfg.ReadOnly, logger)
	}
	keepaliveInterval := cfg.KeepaliveInterval
	if keepaliveInterval <= 0 {
		keepaliveInterval = defaultSSEKeepaliveInterval
	}
	tracker, _ := provider.(TaskTracker)

	var trustProxy bool
	var rateLimiter *auth.RateLimiter
	if cfg.Auth != nil {
		trustProxy = cfg.Auth.TrustProxy
		rateLimiter = cfg.Auth.RateLimiter
		if rateLimiter == nil {
			rateLimiter = auth.NewRateLimiter()
		}
	}

	settings := cfg.Settings
	if settings.Version == "" {
		settings.Version = cfg.Version
	}
	if settings.AuthUsername == "" && cfg.Auth != nil {
		settings.AuthUsername = cfg.Auth.Username
	}
	if cfg.ReadOnly {
		settings.ReadOnly = true
	}

	r := chi.NewRouter()
	r.Use(securityHeadersMiddleware)
	r.Use(requestLoggerMiddleware(logger))
	r.Use(panicRecoveryMiddleware(logger))

	r.Get("/healthz", healthzHandler(cfg.Version))
	r.Post("/api/auth/login", loginHandler(cfg.Auth, cfg.ReadOnly, rateLimiter, logger))

	r.Route("/api", func(api chi.Router) {
		api.Use(requireAuthMiddleware(cfg.Auth))
		api.Use(auth.CSRFMiddleware(trustProxy, csrfErrorHandler))

		api.Get("/auth/me", authMeHandler(cfg.ReadOnly))
		api.Post("/auth/logout", logoutHandler(cfg.Auth, trustProxy, logger))
		api.Get("/settings", settingsHandler(settings))
		api.Post("/settings/test-connection", testConnectionHandler(cfg.Controller, trustProxy, logger))

		api.Get("/resources", resourcesHandler(provider))
		api.Get("/events", eventsHandler(provider, keepaliveInterval))
		api.Post("/nodes/{node}/{type}/{vmid}/power", powerActionHandler(cfg.Controller, tracker, cfg.ReadOnly, trustProxy, logger))
		api.Get("/nodes/{node}/{type}/{vmid}/detail", guestDetailHandler(cfg.Controller))
		api.Get("/nodes/{node}/{type}/{vmid}/rrddata", guestRRDHandler(cfg.Controller))
		api.Get("/nodes/{node}/{type}/{vmid}/snapshots", listSnapshotsHandler(cfg.Controller))
		api.Post("/nodes/{node}/{type}/{vmid}/snapshots", createSnapshotHandler(cfg.Controller, cfg.ReadOnly, trustProxy, logger))
		api.Post("/nodes/{node}/{type}/{vmid}/snapshots/{snapname}/rollback", rollbackSnapshotHandler(cfg.Controller, cfg.ReadOnly, trustProxy, logger))
		api.Delete("/nodes/{node}/{type}/{vmid}/snapshots/{snapname}", deleteSnapshotHandler(cfg.Controller, cfg.ReadOnly, trustProxy, logger))
		api.Get("/nodes/{node}/{type}/{vmid}/backups", listBackupsHandler(cfg.Controller))
		api.Post("/nodes/{node}/{type}/{vmid}/backups", createBackupHandler(cfg.Controller, cfg.ReadOnly, trustProxy, logger))
		api.Post("/bulk/power", bulkPowerHandler(cfg.Controller, tracker, cfg.ReadOnly, trustProxy, logger))
		api.Get("/tasks", tasksHandler(cfg.Controller))
		api.Get("/nodes/{node}/tasks/{upid}/status", taskStatusHandler(cfg.Controller))
		api.Get("/nodes/{node}/tasks/{upid}/log", taskLogHandler(cfg.Controller))

		api.HandleFunc("/", apiNotFoundHandler)
		api.NotFound(apiNotFoundHandler)
	})

	r.NotFound(spaHandler(cfg.StaticFS))

	return r
}

func isAuthConfigured(authCfg *AuthOptions) bool {
	return authCfg != nil &&
		authCfg.Store != nil &&
		authCfg.Username != "" &&
		authCfg.PasswordHash != ""
}

func requireAuthMiddleware(authCfg *AuthOptions) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !isAuthConfigured(authCfg) {
				w.Header().Set("Cache-Control", "no-store")
				writeError(w, http.StatusUnauthorized, "authentication required")
				return
			}

			cookie, err := r.Cookie(auth.CookieName)
			if err != nil || cookie == nil || cookie.Value == "" {
				w.Header().Set("Cache-Control", "no-store")
				writeError(w, http.StatusUnauthorized, "authentication required")
				return
			}

			sess, ok := authCfg.Store.Get(cookie.Value)
			if !ok || sess == nil {
				w.Header().Set("Cache-Control", "no-store")
				writeError(w, http.StatusUnauthorized, "authentication required")
				return
			}

			ctx := auth.WithSession(r.Context(), sess)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

func csrfErrorHandler(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	writeError(w, http.StatusForbidden, "CSRF validation failed")
}

func auditActor(r *http.Request, trustProxy bool) (string, string) {
	user := "unknown"
	if sess, ok := auth.SessionFromContext(r.Context()); ok && sess.Username != "" {
		user = sess.Username
	}
	return user, auth.ClientIP(r, trustProxy)
}

func loginHandler(
	authCfg *AuthOptions,
	readOnly bool,
	rateLimiter *auth.RateLimiter,
	logger *slog.Logger,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")

		if !isAuthConfigured(authCfg) {
			writeError(w, http.StatusServiceUnavailable, "authentication not configured")
			return
		}

		ip := auth.ClientIP(r, authCfg.TrustProxy)
		if !auth.CheckOrigin(r, authCfg.TrustProxy) {
			writeError(w, http.StatusForbidden, "cross-origin request blocked")
			return
		}

		if rateLimiter != nil {
			if allowed, retryAfter := rateLimiter.Allow(ip); !allowed {
				secs := max(1, int(math.Ceil(retryAfter.Seconds())))
				w.Header().Set("Retry-After", strconv.Itoa(secs))
				logger.Info("audit",
					"action", "auth_login",
					"remote_ip", ip,
					"result", "rate_limited",
				)
				writeError(w, http.StatusTooManyRequests, "too many login attempts, try again later")
				return
			}
		}

		var req loginRequest
		if status, errMsg := decodeStrictJSON(w, r, &req); status != 0 {
			writeError(w, status, errMsg)
			return
		}

		username := strings.TrimSpace(req.Username)
		if username == "" || req.Password == "" {
			if rateLimiter != nil {
				rateLimiter.RecordFailure(ip)
			}
			logger.Info("audit",
				"action", "auth_login",
				"remote_ip", ip,
				"result", "invalid_credentials",
			)
			writeError(w, http.StatusUnauthorized, "invalid username or password")
			return
		}

		if !auth.VerifyCredentials(username, req.Password, authCfg.Username, authCfg.PasswordHash) {
			if rateLimiter != nil {
				rateLimiter.RecordFailure(ip)
			}
			logger.Info("audit",
				"action", "auth_login",
				"remote_ip", ip,
				"result", "invalid_credentials",
			)
			writeError(w, http.StatusUnauthorized, "invalid username or password")
			return
		}

		if rateLimiter != nil {
			rateLimiter.RecordSuccess(ip)
		}

		sess, err := authCfg.Store.Create(authCfg.Username)
		if err != nil {
			logger.Error("session creation failed")
			writeError(w, http.StatusInternalServerError, "internal server error")
			return
		}

		auth.SetSessionCookie(w, sess, authCfg.SecureCookie)
		logger.Info("audit",
			"action", "auth_login",
			"user", sess.Username,
			"remote_ip", ip,
			"result", "success",
		)

		writeJSON(w, http.StatusOK, authSessionResponse{
			Username:  sess.Username,
			CSRFToken: sess.CSRFToken,
			ReadOnly:  readOnly,
			ExpiresAt: sess.AbsoluteExpiry.UTC().Format(time.RFC3339),
		})
	}
}

func authMeHandler(readOnly bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		sess, ok := auth.SessionFromContext(r.Context())
		if !ok || sess == nil {
			writeError(w, http.StatusUnauthorized, "authentication required")
			return
		}
		writeJSON(w, http.StatusOK, authSessionResponse{
			Username:  sess.Username,
			CSRFToken: sess.CSRFToken,
			ReadOnly:  readOnly,
			ExpiresAt: sess.AbsoluteExpiry.UTC().Format(time.RFC3339),
		})
	}
}

func logoutHandler(authCfg *AuthOptions, trustProxy bool, logger *slog.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		sess, ok := auth.SessionFromContext(r.Context())
		if !ok || sess == nil {
			writeError(w, http.StatusUnauthorized, "authentication required")
			return
		}

		ip := auth.ClientIP(r, trustProxy)
		if authCfg != nil && authCfg.Store != nil {
			authCfg.Store.Delete(sess.ID)
		}
		secure := authCfg != nil && authCfg.SecureCookie
		auth.ClearSessionCookie(w, secure)

		logger.Info("audit",
			"action", "auth_logout",
			"user", sess.Username,
			"remote_ip", ip,
			"result", "success",
		)
		writeJSON(w, http.StatusOK, logoutResponse{Status: "ok"})
	}
}

func settingsHandler(settings SettingsInfo) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusOK, settings)
	}
}

func testConnectionHandler(
	controller ProxmoxController,
	trustProxy bool,
	logger *slog.Logger,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		user, remoteIP := auditActor(r, trustProxy)
		start := time.Now()

		if controller == nil {
			logger.Info("audit",
				"action", "settings_test_connection",
				"user", user,
				"remote_ip", remoteIP,
				"result", "unconfigured",
			)
			writeJSON(w, http.StatusOK, testConnectionResponse{
				OK:        false,
				LatencyMS: time.Since(start).Milliseconds(),
				ErrorCode: "unconfigured",
				Message:   "Proxmox connection not configured",
				Hint:      "Set proxmox.url, proxmox.token_id, and proxmox.token_secret in config.yaml and restart LabDeck.",
			})
			return
		}

		ver, err := controller.Version(r.Context())
		var resources []proxmox.Resource
		if err == nil {
			resources, err = controller.ClusterResources(r.Context())
		}
		latencyMS := time.Since(start).Milliseconds()

		if err != nil {
			errorCode, message, hint := classifyConnectionError(err)
			logger.Info("audit",
				"action", "settings_test_connection",
				"user", user,
				"remote_ip", remoteIP,
				"result", errorCode,
			)
			writeJSON(w, http.StatusOK, testConnectionResponse{
				OK:        false,
				LatencyMS: latencyMS,
				ErrorCode: errorCode,
				Message:   message,
				Hint:      hint,
			})
			return
		}

		nodeCount := 0
		guestCount := 0
		for _, res := range resources {
			switch {
			case res.Type == "node":
				nodeCount++
			case res.IsGuest():
				guestCount++
			}
		}

		logger.Info("audit",
			"action", "settings_test_connection",
			"user", user,
			"remote_ip", remoteIP,
			"result", "ok",
		)
		writeJSON(w, http.StatusOK, testConnectionResponse{
			OK:             true,
			LatencyMS:      latencyMS,
			ProxmoxVersion: ver.Version,
			ProxmoxRelease: ver.Release,
			NodeCount:      nodeCount,
			GuestCount:     guestCount,
		})
	}
}

func classifyConnectionError(err error) (errorCode, message, hint string) {
	_, message = mapProxmoxError(err)
	switch {
	case errors.Is(err, proxmox.ErrTLS):
		return "tls_error", message, "Verify the Proxmox TLS certificate or configure proxmox.tls.cert_fingerprint or proxmox.tls.ca_cert_path in config.yaml."
	case errors.Is(err, proxmox.ErrUnauthorized):
		return "bad_token", message, "Check proxmox.token_id and proxmox.token_secret in config.yaml and verify the API token is active in Proxmox VE."
	case errors.Is(err, proxmox.ErrForbidden):
		return "insufficient_permission", message, "Grant the API token at least the PVEAuditor role and required privilege permissions in Proxmox VE."
	case errors.Is(err, proxmox.ErrUnreachable):
		return "unreachable", message, "Check that proxmox.url is correct, port 8006 is reachable from LabDeck, and no firewall is blocking the connection."
	default:
		return "upstream_error", message, "Check the Proxmox VE host status and LabDeck server logs for details."
	}
}

func securityHeadersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", contentSecurityPolicy)
		next.ServeHTTP(w, r)
	})
}

func requestLoggerMiddleware(logger *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			sw := &statusResponseWriter{
				ResponseWriter: w,
				status:         http.StatusOK,
			}

			next.ServeHTTP(sw, r)

			logger.Info("http request",
				"method", r.Method,
				"path", r.URL.Path,
				"status", sw.status,
				"duration_ms", time.Since(start).Milliseconds(),
			)
		})
	}
}

func panicRecoveryMiddleware(logger *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer func() {
				if rec := recover(); rec != nil {
					logger.Error("panic recovered",
						"method", r.Method,
						"path", r.URL.Path,
						"panic_type", fmt.Sprintf("%T", rec),
					)
					writeJSON(w, http.StatusInternalServerError, errorResponse{Error: "internal server error"})
				}
			}()
			next.ServeHTTP(w, r)
		})
	}
}

func healthzHandler(version string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, healthResponse{
			Status:  "ok",
			Version: version,
		})
	}
}

func resourcesHandler(provider EventsProvider) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusOK, provider.Snapshot())
	}
}

func eventsHandler(provider EventsProvider, keepaliveInterval time.Duration) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Type", "text/event-stream; charset=utf-8")
		h.Set("Cache-Control", "no-cache")
		h.Set("Connection", "keep-alive")
		h.Set("X-Accel-Buffering", "no")

		rc := http.NewResponseController(w)
		if err := rc.SetWriteDeadline(time.Time{}); err != nil && !errors.Is(err, http.ErrNotSupported) {
			return
		}

		ch, unsubscribe := provider.Subscribe()
		defer unsubscribe()

		if err := writeSSESnapshot(w, rc, provider.Snapshot()); err != nil {
			return
		}

		ticker := time.NewTicker(keepaliveInterval)
		defer ticker.Stop()

		for {
			select {
			case <-r.Context().Done():
				return
			case snap, ok := <-ch:
				if !ok {
					return
				}
				if err := writeSSESnapshot(w, rc, snap); err != nil {
					return
				}
			case <-ticker.C:
				if err := writeSSEPing(w, rc); err != nil {
					return
				}
			}
		}
	}
}

func writeSSESnapshot(w http.ResponseWriter, rc *http.ResponseController, snap events.Snapshot) error {
	data, err := json.Marshal(snap)
	if err != nil {
		return err
	}

	var buf bytes.Buffer
	buf.Grow(len("event: snapshot\ndata: \n\n") + len(data))
	buf.WriteString("event: snapshot\ndata: ")
	buf.Write(data)
	buf.WriteString("\n\n")

	if _, err := w.Write(buf.Bytes()); err != nil {
		return err
	}
	if err := rc.Flush(); err != nil && !errors.Is(err, http.ErrNotSupported) {
		return err
	}
	return nil
}

func writeSSEPing(w http.ResponseWriter, rc *http.ResponseController) error {
	if _, err := w.Write([]byte(": ping\n\n")); err != nil {
		return err
	}
	if err := rc.Flush(); err != nil && !errors.Is(err, http.ErrNotSupported) {
		return err
	}
	return nil
}

func powerActionHandler(
	controller ProxmoxController,
	tracker TaskTracker,
	readOnly bool,
	trustProxy bool,
	logger *slog.Logger,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user, remoteIP := auditActor(r, trustProxy)
		var req powerActionRequest
		if status, errMsg := decodeStrictJSON(w, r, &req); status != 0 {
			writeJSON(w, status, errorResponse{Error: errMsg})
			return
		}

		node := chi.URLParam(r, "node")
		guestType := proxmox.GuestType(chi.URLParam(r, "type"))
		rawVMID := chi.URLParam(r, "vmid")
		action := proxmox.PowerAction(req.Action)

		if err := proxmox.ValidateNode(node); err != nil {
			writeJSON(w, http.StatusBadRequest, errorResponse{Error: err.Error()})
			return
		}
		if err := proxmox.ValidateGuestType(guestType); err != nil {
			writeJSON(w, http.StatusBadRequest, errorResponse{Error: err.Error()})
			return
		}
		vmid, err := proxmox.ParseVMID(rawVMID)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, errorResponse{Error: err.Error()})
			return
		}
		if err := proxmox.ValidatePowerAction(action); err != nil {
			writeJSON(w, http.StatusBadRequest, errorResponse{Error: err.Error()})
			return
		}

		if readOnly {
			logger.Info("audit",
				"action", action,
				"user", user,
				"remote_ip", remoteIP,
				"node", node,
				"type", guestType,
				"vmid", vmid,
				"result", "blocked_read_only",
			)
			writeJSON(w, http.StatusForbidden, errorResponse{Error: "LabDeck is running in read-only mode"})
			return
		}
		if controller == nil {
			writeJSON(w, http.StatusServiceUnavailable, errorResponse{Error: "Proxmox connection not configured"})
			return
		}

		upid, err := controller.PowerAction(r.Context(), node, guestType, vmid, action)
		if err != nil {
			status, safeMsg := mapProxmoxError(err)
			logger.Info("audit",
				"action", action,
				"user", user,
				"remote_ip", remoteIP,
				"node", node,
				"type", guestType,
				"vmid", vmid,
				"upid", upid,
				"result", "error",
			)
			writeJSON(w, status, errorResponse{Error: safeMsg})
			return
		}

		logger.Info("audit",
			"action", action,
			"user", user,
			"remote_ip", remoteIP,
			"node", node,
			"type", guestType,
			"vmid", vmid,
			"upid", upid,
			"result", "accepted",
		)
		if tracker != nil {
			tracker.TrackTask(node, guestType, vmid, action, upid)
		}

		writeJSON(w, http.StatusAccepted, powerActionResponse{
			UPID:   upid,
			Node:   node,
			Type:   string(guestType),
			VMID:   vmid,
			Action: string(action),
		})
	}
}

func bulkPowerHandler(
	controller ProxmoxController,
	tracker TaskTracker,
	readOnly bool,
	trustProxy bool,
	logger *slog.Logger,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user, remoteIP := auditActor(r, trustProxy)
		var req bulkPowerRequest
		if status, errMsg := decodeStrictJSON(w, r, &req); status != 0 {
			writeJSON(w, status, errorResponse{Error: errMsg})
			return
		}

		action := proxmox.PowerAction(req.Action)
		if err := proxmox.ValidatePowerAction(action); err != nil {
			writeJSON(w, http.StatusBadRequest, errorResponse{Error: err.Error()})
			return
		}
		if len(req.Targets) == 0 || len(req.Targets) > maxBulkTargets {
			writeJSON(w, http.StatusBadRequest, errorResponse{
				Error: fmt.Sprintf("targets must contain between 1 and %d entries", maxBulkTargets),
			})
			return
		}

		for i, tgt := range req.Targets {
			if err := proxmox.ValidateNode(tgt.Node); err != nil {
				writeJSON(w, http.StatusBadRequest, errorResponse{Error: fmt.Sprintf("target[%d]: %s", i, err.Error())})
				return
			}
			if err := proxmox.ValidateGuestType(proxmox.GuestType(tgt.Type)); err != nil {
				writeJSON(w, http.StatusBadRequest, errorResponse{Error: fmt.Sprintf("target[%d]: %s", i, err.Error())})
				return
			}
			if err := proxmox.ValidateVMID(tgt.VMID); err != nil {
				writeJSON(w, http.StatusBadRequest, errorResponse{Error: fmt.Sprintf("target[%d]: %s", i, err.Error())})
				return
			}
		}

		if readOnly {
			logger.Info("audit",
				"action", action,
				"user", user,
				"remote_ip", remoteIP,
				"targets", len(req.Targets),
				"result", "blocked_read_only",
			)
			writeJSON(w, http.StatusForbidden, errorResponse{Error: "LabDeck is running in read-only mode"})
			return
		}
		if controller == nil {
			writeJSON(w, http.StatusServiceUnavailable, errorResponse{Error: "Proxmox connection not configured"})
			return
		}

		results := make([]bulkPowerResult, len(req.Targets))
		sem := make(chan struct{}, bulkConcurrency)
		var wg sync.WaitGroup

		for i, tgt := range req.Targets {
			wg.Add(1)
			go func(idx int, target bulkPowerTarget) {
				defer wg.Done()

				select {
				case sem <- struct{}{}:
				case <-r.Context().Done():
					_, safeMsg := mapProxmoxError(r.Context().Err())
					results[idx] = bulkPowerResult{
						Node:  target.Node,
						Type:  target.Type,
						VMID:  target.VMID,
						OK:    false,
						Error: safeMsg,
					}
					return
				}
				defer func() { <-sem }()

				guestType := proxmox.GuestType(target.Type)
				upid, err := controller.PowerAction(r.Context(), target.Node, guestType, target.VMID, action)
				if err != nil {
					_, safeMsg := mapProxmoxError(err)
					logger.Info("audit",
						"action", action,
						"user", user,
						"remote_ip", remoteIP,
						"node", target.Node,
						"type", guestType,
						"vmid", target.VMID,
						"upid", upid,
						"result", "error",
					)
					results[idx] = bulkPowerResult{
						Node:  target.Node,
						Type:  target.Type,
						VMID:  target.VMID,
						OK:    false,
						Error: safeMsg,
					}
					return
				}

				logger.Info("audit",
					"action", action,
					"user", user,
					"remote_ip", remoteIP,
					"node", target.Node,
					"type", guestType,
					"vmid", target.VMID,
					"upid", upid,
					"result", "accepted",
				)
				if tracker != nil {
					tracker.TrackTask(target.Node, guestType, target.VMID, action, upid)
				}
				results[idx] = bulkPowerResult{
					Node: target.Node,
					Type: target.Type,
					VMID: target.VMID,
					OK:   true,
					UPID: upid,
				}
			}(i, tgt)
		}
		wg.Wait()

		writeJSON(w, http.StatusOK, bulkPowerResponse{
			Action:  string(action),
			Results: results,
		})
	}
}

func tasksHandler(controller ProxmoxController) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")

		q := r.URL.Query()
		nodeFilter := q.Get("node")
		if nodeFilter != "" {
			if err := proxmox.ValidateNode(nodeFilter); err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
		}

		var vmidFilter string
		if rawVMID := q.Get("vmid"); rawVMID != "" {
			vmid, err := proxmox.ParseVMID(rawVMID)
			if err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			vmidFilter = strconv.Itoa(vmid)
		}

		if controller == nil {
			writeJSON(w, http.StatusOK, tasksResponse{Tasks: []TaskItem{}})
			return
		}

		tasks, err := controller.ClusterTasks(r.Context())
		if err != nil {
			status, safeMsg := mapProxmoxError(err)
			writeError(w, status, safeMsg)
			return
		}

		items := make([]TaskItem, 0, len(tasks))
		for _, t := range tasks {
			if nodeFilter != "" && t.Node != nodeFilter {
				continue
			}
			if vmidFilter != "" && t.ID != vmidFilter {
				continue
			}
			status := "stopped"
			exitStatus := t.Status
			if t.EndTime == 0 && strings.TrimSpace(t.Status) == "" {
				status = "running"
				exitStatus = ""
			}
			items = append(items, TaskItem{
				UPID:       t.UPID,
				Node:       t.Node,
				Type:       t.Type,
				ID:         t.ID,
				User:       t.User,
				Status:     status,
				ExitStatus: exitStatus,
				StartTime:  t.StartTime,
				EndTime:    t.EndTime,
			})
		}

		slices.SortFunc(items, func(a, b TaskItem) int {
			if c := cmp.Compare(b.StartTime, a.StartTime); c != 0 {
				return c
			}
			return cmp.Compare(a.UPID, b.UPID)
		})

		if len(items) > maxTasksReturned {
			items = items[:maxTasksReturned]
		}

		writeJSON(w, http.StatusOK, tasksResponse{Tasks: items})
	}
}

func guestDetailHandler(controller ProxmoxController) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		node, guestType, vmid, errMsg := validateGuestPathParams(r)
		if errMsg != "" {
			writeError(w, http.StatusBadRequest, errMsg)
			return
		}
		if controller == nil {
			writeError(w, http.StatusServiceUnavailable, "Proxmox connection not configured")
			return
		}

		var (
			st     proxmox.GuestStatus
			cfg    proxmox.GuestConfig
			stErr  error
			cfgErr error
			wg     sync.WaitGroup
		)
		wg.Add(2)
		go func() {
			defer wg.Done()
			st, stErr = controller.GuestStatus(r.Context(), node, guestType, vmid)
		}()
		go func() {
			defer wg.Done()
			cfg, cfgErr = controller.GuestConfig(r.Context(), node, guestType, vmid)
		}()
		wg.Wait()

		if stErr != nil {
			status, safeMsg := mapProxmoxError(stErr)
			writeError(w, status, safeMsg)
			return
		}
		if cfgErr != nil {
			status, safeMsg := mapProxmoxError(cfgErr)
			writeError(w, status, safeMsg)
			return
		}

		statusStr := normalizeGuestDetailStatus(st.Status)
		interfaces, ipStatus, ipHint := resolveGuestInterfaces(r.Context(), controller, node, guestType, vmid, statusStr, cfg.NICs)

		vmidVal := st.VMID
		if vmidVal == 0 {
			vmidVal = vmid
		}

		var proxmoxURL string
		if base := proxmox.SanitizeOriginURL(controller.BaseURL()); base != "" {
			proxmoxURL = base + "/#v1:0:=" + url.QueryEscape(string(guestType)+"/"+strconv.Itoa(vmid))
		}

		writeJSON(w, http.StatusOK, guestDetailResponse{
			Node: node,
			Type: string(guestType),
			VMID: vmid,
			Status: guestDetailStatusResponse{
				VMID:     vmidVal,
				Name:     st.Name,
				Status:   statusStr,
				CPU:      st.CPU,
				CPUs:     st.CPUs,
				Mem:      st.Mem,
				MaxMem:   st.MaxMem,
				Disk:     st.Disk,
				MaxDisk:  st.MaxDisk,
				Uptime:   st.Uptime,
				PID:      st.PID,
				Lock:     st.Lock,
				Tags:     splitSemicolonTags(st.Tags),
				Template: st.Template != 0,
				Agent:    st.Agent != 0,
				NetIn:    st.NetIn,
				NetOut:   st.NetOut,
			},
			Config:     mapGuestConfigResponse(cfg),
			Interfaces: interfaces,
			IPStatus:   ipStatus,
			IPHint:     ipHint,
			ProxmoxURL: proxmoxURL,
		})
	}
}

func guestRRDHandler(controller ProxmoxController) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		node, guestType, vmid, errMsg := validateGuestPathParams(r)
		if errMsg != "" {
			writeError(w, http.StatusBadRequest, errMsg)
			return
		}

		timeframe := proxmox.RRDTimeframe(strings.TrimSpace(r.URL.Query().Get("timeframe")))
		if timeframe == "" {
			timeframe = proxmox.TimeframeHour
		}
		if err := proxmox.ValidateRRDTimeframe(timeframe); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if controller == nil {
			writeError(w, http.StatusServiceUnavailable, "Proxmox connection not configured")
			return
		}

		points, err := controller.GuestRRDData(r.Context(), node, guestType, vmid, timeframe)
		if err != nil {
			status, safeMsg := mapProxmoxError(err)
			writeError(w, status, safeMsg)
			return
		}
		if points == nil {
			points = []proxmox.RRDPoint{}
		}

		writeJSON(w, http.StatusOK, guestRRDResponse{
			Timeframe: string(timeframe),
			Points:    points,
		})
	}
}

func listSnapshotsHandler(controller ProxmoxController) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		node, guestType, vmid, errMsg := validateGuestPathParams(r)
		if errMsg != "" {
			writeError(w, http.StatusBadRequest, errMsg)
			return
		}
		if controller == nil {
			writeError(w, http.StatusServiceUnavailable, "Proxmox connection not configured")
			return
		}

		snaps, err := controller.Snapshots(r.Context(), node, guestType, vmid)
		if err != nil {
			status, safeMsg := mapProxmoxError(err)
			writeError(w, status, safeMsg)
			return
		}

		items := make([]snapshotItemResponse, 0, len(snaps))
		for _, s := range snaps {
			items = append(items, snapshotItemResponse{
				Name:        s.Name,
				Description: s.Description,
				Parent:      s.Parent,
				SnapTime:    s.SnapTime,
				VMState:     s.VMState != 0,
				Current:     strings.EqualFold(s.Name, "current"),
			})
		}

		slices.SortFunc(items, func(a, b snapshotItemResponse) int {
			if a.Current != b.Current {
				if a.Current {
					return 1
				}
				return -1
			}
			if c := cmp.Compare(a.SnapTime, b.SnapTime); c != 0 {
				return c
			}
			return cmp.Compare(a.Name, b.Name)
		})

		writeJSON(w, http.StatusOK, snapshotsListResponse{Snapshots: items})
	}
}

func createSnapshotHandler(
	controller ProxmoxController,
	readOnly bool,
	trustProxy bool,
	logger *slog.Logger,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user, remoteIP := auditActor(r, trustProxy)
		node, guestType, vmid, errMsg := validateGuestPathParams(r)
		if errMsg != "" {
			writeError(w, http.StatusBadRequest, errMsg)
			return
		}

		var req createSnapshotRequest
		if status, errMsg := decodeStrictJSON(w, r, &req); status != 0 {
			writeError(w, status, errMsg)
			return
		}

		if err := proxmox.ValidateSnapshotName(req.Name); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := proxmox.ValidateSnapshotDescription(req.Description); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}

		if readOnly {
			logger.Info("audit",
				"action", "snapshot_create",
				"user", user,
				"remote_ip", remoteIP,
				"node", node,
				"type", guestType,
				"vmid", vmid,
				"snapshot", req.Name,
				"result", "blocked_read_only",
			)
			writeError(w, http.StatusForbidden, "LabDeck is running in read-only mode")
			return
		}
		if controller == nil {
			writeError(w, http.StatusServiceUnavailable, "Proxmox connection not configured")
			return
		}

		vmState := guestType == proxmox.GuestQEMU && req.VMState
		upid, err := controller.CreateSnapshot(r.Context(), node, guestType, vmid, proxmox.CreateSnapshotParams{
			Name:        req.Name,
			Description: req.Description,
			VMState:     vmState,
		})
		if err != nil {
			status, safeMsg := mapProxmoxError(err)
			logger.Info("audit",
				"action", "snapshot_create",
				"user", user,
				"remote_ip", remoteIP,
				"node", node,
				"type", guestType,
				"vmid", vmid,
				"snapshot", req.Name,
				"upid", upid,
				"result", "error",
			)
			writeError(w, status, safeMsg)
			return
		}

		logger.Info("audit",
			"action", "snapshot_create",
			"user", user,
			"remote_ip", remoteIP,
			"node", node,
			"type", guestType,
			"vmid", vmid,
			"snapshot", req.Name,
			"upid", upid,
			"result", "accepted",
		)

		writeJSON(w, http.StatusAccepted, snapshotTaskResponse{
			UPID:     upid,
			Node:     node,
			Type:     string(guestType),
			VMID:     vmid,
			Action:   "snapshot_create",
			Snapshot: req.Name,
		})
	}
}

func rollbackSnapshotHandler(
	controller ProxmoxController,
	readOnly bool,
	trustProxy bool,
	logger *slog.Logger,
) http.HandlerFunc {
	return snapshotActionHandler(controller, "snapshot_rollback", readOnly, trustProxy, logger, func(
		ctx context.Context,
		ctrl ProxmoxController,
		node string,
		guestType proxmox.GuestType,
		vmid int,
		snapname string,
	) (string, error) {
		return ctrl.RollbackSnapshot(ctx, node, guestType, vmid, snapname)
	})
}

func deleteSnapshotHandler(
	controller ProxmoxController,
	readOnly bool,
	trustProxy bool,
	logger *slog.Logger,
) http.HandlerFunc {
	return snapshotActionHandler(controller, "snapshot_delete", readOnly, trustProxy, logger, func(
		ctx context.Context,
		ctrl ProxmoxController,
		node string,
		guestType proxmox.GuestType,
		vmid int,
		snapname string,
	) (string, error) {
		return ctrl.DeleteSnapshot(ctx, node, guestType, vmid, snapname)
	})
}

func snapshotActionHandler(
	controller ProxmoxController,
	action string,
	readOnly bool,
	trustProxy bool,
	logger *slog.Logger,
	execFn func(ctx context.Context, ctrl ProxmoxController, node string, guestType proxmox.GuestType, vmid int, snapname string) (string, error),
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user, remoteIP := auditActor(r, trustProxy)
		node, guestType, vmid, errMsg := validateGuestPathParams(r)
		if errMsg != "" {
			writeError(w, http.StatusBadRequest, errMsg)
			return
		}
		snapname, errMsg := validateSnapshotPathParam(r)
		if errMsg != "" {
			writeError(w, http.StatusBadRequest, errMsg)
			return
		}

		if readOnly {
			logger.Info("audit",
				"action", action,
				"user", user,
				"remote_ip", remoteIP,
				"node", node,
				"type", guestType,
				"vmid", vmid,
				"snapshot", snapname,
				"result", "blocked_read_only",
			)
			writeError(w, http.StatusForbidden, "LabDeck is running in read-only mode")
			return
		}
		if controller == nil {
			writeError(w, http.StatusServiceUnavailable, "Proxmox connection not configured")
			return
		}

		upid, err := execFn(r.Context(), controller, node, guestType, vmid, snapname)
		if err != nil {
			status, safeMsg := mapProxmoxError(err)
			logger.Info("audit",
				"action", action,
				"user", user,
				"remote_ip", remoteIP,
				"node", node,
				"type", guestType,
				"vmid", vmid,
				"snapshot", snapname,
				"upid", upid,
				"result", "error",
			)
			writeError(w, status, safeMsg)
			return
		}

		logger.Info("audit",
			"action", action,
			"user", user,
			"remote_ip", remoteIP,
			"node", node,
			"type", guestType,
			"vmid", vmid,
			"snapshot", snapname,
			"upid", upid,
			"result", "accepted",
		)

		writeJSON(w, http.StatusAccepted, snapshotTaskResponse{
			UPID:     upid,
			Node:     node,
			Type:     string(guestType),
			VMID:     vmid,
			Action:   action,
			Snapshot: snapname,
		})
	}
}

func validateSnapshotPathParam(r *http.Request) (string, string) {
	rawSnap := chi.URLParam(r, "snapname")
	snapname, err := url.PathUnescape(rawSnap)
	if err != nil {
		return "", "invalid snapshot name encoding"
	}
	if err := proxmox.ValidateSnapshotName(snapname); err != nil {
		return "", err.Error()
	}
	return snapname, ""
}

func listBackupsHandler(controller ProxmoxController) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		node, _, vmid, errMsg := validateGuestPathParams(r)
		if errMsg != "" {
			writeError(w, http.StatusBadRequest, errMsg)
			return
		}
		if controller == nil {
			writeError(w, http.StatusServiceUnavailable, "Proxmox connection not configured")
			return
		}

		storages, err := controller.NodeBackupStorages(r.Context(), node)
		if err != nil {
			status, safeMsg := mapProxmoxError(err)
			writeError(w, status, safeMsg)
			return
		}

		storageItems := make([]backupStorageResponse, 0, len(storages))
		for _, st := range storages {
			storageItems = append(storageItems, backupStorageResponse{
				Storage: st.Storage,
				Type:    st.Type,
				Avail:   st.Avail,
				Used:    st.Used,
				Total:   st.Total,
				Active:  st.Active != 0,
				Enabled: st.Enabled != 0,
			})
		}
		slices.SortFunc(storageItems, func(a, b backupStorageResponse) int {
			return cmp.Compare(a.Storage, b.Storage)
		})

		backups := []backupArchiveResponse{}
		warnings := []string{}

		for _, st := range storageItems {
			if !st.Active || !st.Enabled {
				continue
			}
			if err := proxmox.ValidateStorageName(st.Storage); err != nil {
				continue
			}

			contents, err := controller.StorageBackups(r.Context(), node, st.Storage, vmid)
			if err != nil {
				_, safeMsg := mapProxmoxError(err)
				warnings = append(warnings, fmt.Sprintf("storage %s: %s", st.Storage, safeMsg))
				continue
			}
			for _, b := range contents {
				backups = append(backups, backupArchiveResponse{
					VolID:     b.VolID,
					Storage:   st.Storage,
					Format:    b.Format,
					Size:      b.Size,
					CTime:     b.CTime,
					VMID:      b.VMID,
					Notes:     b.Notes,
					Protected: b.Protected != 0,
				})
			}
		}

		slices.SortFunc(backups, func(a, b backupArchiveResponse) int {
			if c := cmp.Compare(b.CTime, a.CTime); c != 0 {
				return c
			}
			return cmp.Compare(a.VolID, b.VolID)
		})

		writeJSON(w, http.StatusOK, guestBackupsResponse{
			Storages: storageItems,
			Backups:  backups,
			Warnings: warnings,
		})
	}
}

func createBackupHandler(
	controller ProxmoxController,
	readOnly bool,
	trustProxy bool,
	logger *slog.Logger,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user, remoteIP := auditActor(r, trustProxy)
		node, guestType, vmid, errMsg := validateGuestPathParams(r)
		if errMsg != "" {
			writeError(w, http.StatusBadRequest, errMsg)
			return
		}

		var req createBackupRequest
		if status, errMsg := decodeStrictJSON(w, r, &req); status != 0 {
			writeError(w, status, errMsg)
			return
		}

		if err := proxmox.ValidateStorageName(req.Storage); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		mode := proxmox.BackupMode(req.Mode)
		if err := proxmox.ValidateBackupMode(mode); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		compress := proxmox.BackupCompress(req.Compress)
		if err := proxmox.ValidateBackupCompress(compress); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if compress == "" {
			compress = proxmox.BackupCompressZstd
		}

		if readOnly {
			logger.Info("audit",
				"action", "backup_create",
				"user", user,
				"remote_ip", remoteIP,
				"node", node,
				"type", guestType,
				"vmid", vmid,
				"storage", req.Storage,
				"mode", mode,
				"result", "blocked_read_only",
			)
			writeError(w, http.StatusForbidden, "LabDeck is running in read-only mode")
			return
		}
		if controller == nil {
			writeError(w, http.StatusServiceUnavailable, "Proxmox connection not configured")
			return
		}

		upid, err := controller.CreateBackup(r.Context(), node, proxmox.BackupParams{
			VMID:     vmid,
			Storage:  req.Storage,
			Mode:     mode,
			Compress: compress,
		})
		if err != nil {
			status, safeMsg := mapProxmoxError(err)
			logger.Info("audit",
				"action", "backup_create",
				"user", user,
				"remote_ip", remoteIP,
				"node", node,
				"type", guestType,
				"vmid", vmid,
				"storage", req.Storage,
				"mode", mode,
				"upid", upid,
				"result", "error",
			)
			writeError(w, status, safeMsg)
			return
		}

		logger.Info("audit",
			"action", "backup_create",
			"user", user,
			"remote_ip", remoteIP,
			"node", node,
			"type", guestType,
			"vmid", vmid,
			"storage", req.Storage,
			"mode", mode,
			"upid", upid,
			"result", "accepted",
		)

		writeJSON(w, http.StatusAccepted, backupTaskResponse{
			UPID:     upid,
			Node:     node,
			Type:     string(guestType),
			VMID:     vmid,
			Storage:  req.Storage,
			Mode:     string(mode),
			Compress: string(compress),
		})
	}
}

func validateGuestPathParams(r *http.Request) (string, proxmox.GuestType, int, string) {
	node := chi.URLParam(r, "node")
	if err := proxmox.ValidateNode(node); err != nil {
		return "", "", 0, err.Error()
	}

	guestType := proxmox.GuestType(chi.URLParam(r, "type"))
	if err := proxmox.ValidateGuestType(guestType); err != nil {
		return "", "", 0, err.Error()
	}

	vmid, err := proxmox.ParseVMID(chi.URLParam(r, "vmid"))
	if err != nil {
		return "", "", 0, err.Error()
	}

	return node, guestType, vmid, ""
}

func normalizeGuestDetailStatus(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "running":
		return "running"
	case "stopped":
		return "stopped"
	case "paused":
		return "paused"
	default:
		return "unknown"
	}
}

func splitSemicolonTags(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return []string{}
	}
	parts := strings.Split(raw, ";")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func parseFeaturesList(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return []string{}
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

func mapGuestConfigResponse(cfg proxmox.GuestConfig) guestConfigResponse {
	tags := cfg.Tags
	if tags == nil {
		tags = []string{}
	}
	disks := cfg.Disks
	if disks == nil {
		disks = []proxmox.DiskSpec{}
	}
	nics := make([]guestNICResponse, 0, len(cfg.NICs))
	for _, nic := range cfg.NICs {
		vlan := 0
		if trimmedVLAN := strings.TrimSpace(nic.VLAN); trimmedVLAN != "" {
			if parsed, err := strconv.Atoi(trimmedVLAN); err == nil && parsed >= 0 {
				vlan = parsed
			}
		}
		nics = append(nics, guestNICResponse{
			ID:       nic.ID,
			Name:     nic.Name,
			Bridge:   nic.Bridge,
			Model:    nic.Model,
			MAC:      nic.MAC,
			IP:       nic.IP,
			IP6:      nic.IP6,
			VLAN:     vlan,
			Firewall: nic.Firewall,
			Raw:      nic.Raw,
		})
	}

	return guestConfigResponse{
		Name:         cfg.Name,
		Cores:        cfg.Cores,
		Sockets:      cfg.Sockets,
		CPUType:      cfg.CPUType,
		MemoryMB:     cfg.MemoryMB,
		SwapMB:       cfg.SwapMB,
		BalloonMB:    cfg.BalloonMB,
		OSType:       cfg.OSType,
		Arch:         cfg.Arch,
		BIOS:         cfg.BIOS,
		Machine:      cfg.Machine,
		BootOrder:    cfg.BootOrder,
		OnBoot:       cfg.OnBoot,
		AgentEnabled: cfg.AgentEnabled,
		Unprivileged: cfg.Unprivileged,
		Features:     parseFeaturesList(cfg.Features),
		Description:  cfg.Description,
		Tags:         tags,
		Template:     cfg.Template,
		Disks:        disks,
		NICs:         nics,
	}
}

func resolveGuestInterfaces(
	ctx context.Context,
	controller ProxmoxController,
	node string,
	guestType proxmox.GuestType,
	vmid int,
	status string,
	cfgNICs []proxmox.NICSpec,
) ([]proxmox.NetworkInterface, string, string) {
	interfaces := []proxmox.NetworkInterface{}
	var ipStatus, ipHint string

	switch guestType {
	case proxmox.GuestQEMU:
		if status != "running" {
			return interfaces, "stopped", "Start the VM to query IP addresses from the QEMU Guest Agent."
		}
		ifaces, err := controller.QEMUAgentInterfaces(ctx, node, vmid)
		switch {
		case err == nil:
			interfaces = normalizeNetworkInterfaces(ifaces)
			if len(interfaces) > 0 {
				ipStatus = "ok"
			} else {
				ipStatus = "unavailable"
				ipHint = "No non-loopback IP addresses reported by the QEMU Guest Agent."
			}
		case errors.Is(err, proxmox.ErrForbidden):
			ipStatus = "permission_denied"
			ipHint = "API token needs VM.Monitor permission to read QEMU Guest Agent interfaces."
		default:
			ipStatus = "agent_unavailable"
			ipHint = "QEMU Guest Agent is not running. Enable QEMU Guest Agent in Proxmox VM Options and install qemu-guest-agent inside the guest OS."
		}
		return interfaces, ipStatus, ipHint

	case proxmox.GuestLXC:
		if status == "running" {
			ifaces, err := controller.LXCInterfaces(ctx, node, vmid)
			switch {
			case err == nil && len(ifaces) > 0:
				return normalizeNetworkInterfaces(ifaces), "ok", ""
			case errors.Is(err, proxmox.ErrForbidden):
				return interfaces, "permission_denied", "API token lacks permission to read LXC network interfaces."
			}
		}

		staticIfaces, hasDynamic := extractStaticLXCInterfaces(cfgNICs)
		switch {
		case len(staticIfaces) > 0:
			interfaces = staticIfaces
			ipStatus = "ok"
			if status != "running" {
				ipHint = "Showing static IP configuration (container stopped)."
			}
		case status != "running" && hasDynamic:
			ipStatus = "dhcp_stopped"
			ipHint = "Container uses DHCP. Start the container to view its leased IP address."
		case status != "running":
			ipStatus = "stopped"
			ipHint = "Start the container to view runtime network interface addresses."
		default:
			ipStatus = "unavailable"
			ipHint = "No non-loopback IP addresses reported for this container."
		}
		return interfaces, ipStatus, ipHint
	}

	return interfaces, "unavailable", ""
}

func normalizeNetworkInterfaces(ifaces []proxmox.NetworkInterface) []proxmox.NetworkInterface {
	if len(ifaces) == 0 {
		return []proxmox.NetworkInterface{}
	}
	out := make([]proxmox.NetworkInterface, 0, len(ifaces))
	for _, iface := range ifaces {
		ips := iface.IPs
		if ips == nil {
			ips = []proxmox.IPAddress{}
		}
		out = append(out, proxmox.NetworkInterface{
			Name: iface.Name,
			MAC:  iface.MAC,
			IPs:  ips,
		})
	}
	return out
}

func extractStaticLXCInterfaces(nics []proxmox.NICSpec) ([]proxmox.NetworkInterface, bool) {
	out := []proxmox.NetworkInterface{}
	hasDynamic := false

	for _, nic := range nics {
		name := strings.TrimSpace(nic.Name)
		if name == "" {
			name = nic.ID
		}
		if strings.EqualFold(name, "lo") {
			continue
		}

		ips := []proxmox.IPAddress{}
		seen := make(map[string]struct{})
		for _, raw := range []string{nic.IP, nic.IP6} {
			trimmed := strings.TrimSpace(raw)
			if trimmed == "" {
				continue
			}
			if strings.EqualFold(trimmed, "dhcp") || strings.EqualFold(trimmed, "auto") {
				hasDynamic = true
				continue
			}
			if ipEntry, ok := parseStaticIPSpec(trimmed); ok {
				dedupKey := ipEntry.Address + "/" + strconv.Itoa(ipEntry.Prefix)
				if _, exists := seen[dedupKey]; !exists {
					seen[dedupKey] = struct{}{}
					ips = append(ips, ipEntry)
				}
			}
		}
		if len(ips) > 0 {
			out = append(out, proxmox.NetworkInterface{
				Name: name,
				MAC:  strings.TrimSpace(nic.MAC),
				IPs:  ips,
			})
		}
	}

	return out, hasDynamic
}

func parseStaticIPSpec(raw string) (proxmox.IPAddress, bool) {
	var (
		addr   netip.Addr
		prefix int
	)
	if pfx, err := netip.ParsePrefix(raw); err == nil {
		addr = pfx.Addr()
		prefix = pfx.Bits()
	} else if parsedAddr, err := netip.ParseAddr(raw); err == nil {
		addr = parsedAddr
		prefix = parsedAddr.BitLen()
	} else {
		return proxmox.IPAddress{}, false
	}

	if addr.IsLoopback() {
		return proxmox.IPAddress{}, false
	}

	family := "ipv4"
	if addr.Is6() {
		family = "ipv6"
	}
	addrStr := addr.String()
	linkLocal := addr.IsLinkLocalUnicast() || strings.HasPrefix(strings.ToLower(addrStr), "fe80:")

	return proxmox.IPAddress{
		Address:   addrStr,
		Family:    family,
		Prefix:    prefix,
		LinkLocal: linkLocal,
	}, true
}

func taskStatusHandler(controller ProxmoxController) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		node, upid, errMsg := validateTaskPathParams(r)
		if errMsg != "" {
			writeJSON(w, http.StatusBadRequest, errorResponse{Error: errMsg})
			return
		}
		if controller == nil {
			writeJSON(w, http.StatusServiceUnavailable, errorResponse{Error: "Proxmox connection not configured"})
			return
		}

		st, err := controller.TaskStatus(r.Context(), node, upid)
		if err != nil {
			status, safeMsg := mapProxmoxError(err)
			writeJSON(w, status, errorResponse{Error: safeMsg})
			return
		}

		writeJSON(w, http.StatusOK, TaskItem{
			UPID:       st.UPID,
			Node:       st.Node,
			Type:       st.Type,
			ID:         st.ID,
			User:       st.User,
			Status:     st.Status,
			ExitStatus: st.ExitStatus,
			StartTime:  st.StartTime,
		})
	}
}

func taskLogHandler(controller ProxmoxController) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		node, upid, errMsg := validateTaskPathParams(r)
		if errMsg != "" {
			writeJSON(w, http.StatusBadRequest, errorResponse{Error: errMsg})
			return
		}

		start, limit, errMsg := parseTaskLogQuery(r)
		if errMsg != "" {
			writeJSON(w, http.StatusBadRequest, errorResponse{Error: errMsg})
			return
		}
		if controller == nil {
			writeJSON(w, http.StatusServiceUnavailable, errorResponse{Error: "Proxmox connection not configured"})
			return
		}

		lines, err := controller.TaskLog(r.Context(), node, upid, start, limit)
		if err != nil {
			status, safeMsg := mapProxmoxError(err)
			writeJSON(w, status, errorResponse{Error: safeMsg})
			return
		}
		if lines == nil {
			lines = []proxmox.TaskLogEntry{}
		}

		writeJSON(w, http.StatusOK, taskLogResponse{Lines: lines})
	}
}

func validateTaskPathParams(r *http.Request) (string, string, string) {
	node := chi.URLParam(r, "node")
	if err := proxmox.ValidateNode(node); err != nil {
		return "", "", err.Error()
	}

	rawUPID := chi.URLParam(r, "upid")
	upid, err := url.PathUnescape(rawUPID)
	if err != nil {
		return "", "", "invalid UPID encoding"
	}
	if err := proxmox.ValidateUPID(upid); err != nil {
		return "", "", err.Error()
	}

	return node, upid, ""
}

func parseTaskLogQuery(r *http.Request) (int, int, string) {
	q := r.URL.Query()

	start := 0
	if rawStart := q.Get("start"); rawStart != "" {
		parsed, err := strconv.Atoi(rawStart)
		if err != nil || parsed < 0 {
			return 0, 0, "start must be a non-negative integer"
		}
		start = parsed
	}

	limit := defaultTaskLogLimit
	if rawLimit := q.Get("limit"); rawLimit != "" {
		parsed, err := strconv.Atoi(rawLimit)
		if err != nil || parsed < 0 || parsed > maxTaskLogLimit {
			return 0, 0, fmt.Sprintf("limit must be between 0 and %d", maxTaskLogLimit)
		}
		if parsed > 0 {
			limit = parsed
		}
	}

	return start, limit, ""
}

func decodeStrictJSON(w http.ResponseWriter, r *http.Request, dst any) (int, string) {
	if r.Body == nil {
		return http.StatusBadRequest, "invalid JSON request body"
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBodyBytes)

	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()

	if err := dec.Decode(dst); err != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			return http.StatusRequestEntityTooLarge, "request body too large"
		}
		return http.StatusBadRequest, "invalid JSON request body"
	}

	if err := dec.Decode(&struct{}{}); err != io.EOF {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			return http.StatusRequestEntityTooLarge, "request body too large"
		}
		return http.StatusBadRequest, "invalid JSON request body"
	}

	return 0, ""
}

func mapProxmoxError(err error) (int, string) {
	switch {
	case errors.Is(err, proxmox.ErrReadOnly):
		return http.StatusForbidden, "LabDeck is running in read-only mode"
	case errors.Is(err, proxmox.ErrInvalidInput):
		return http.StatusBadRequest, "invalid request parameters"
	case errors.Is(err, proxmox.ErrUnauthorized):
		return http.StatusBadGateway, "Proxmox API token authentication failed"
	case errors.Is(err, proxmox.ErrForbidden):
		return http.StatusForbidden, "Proxmox API token lacks required permissions"
	case errors.Is(err, proxmox.ErrNotFound):
		return http.StatusNotFound, "Proxmox resource not found"
	case errors.Is(err, proxmox.ErrTLS):
		return http.StatusBadGateway, "TLS verification failed for Proxmox host"
	case errors.Is(err, proxmox.ErrUnreachable):
		return http.StatusServiceUnavailable, "Unable to reach Proxmox host"
	case errors.Is(err, proxmox.ErrUpstream):
		return http.StatusBadGateway, "Proxmox API returned an unexpected error"
	case errors.Is(err, context.DeadlineExceeded):
		return http.StatusGatewayTimeout, "Proxmox request timed out"
	case errors.Is(err, context.Canceled):
		return http.StatusServiceUnavailable, "Request canceled"
	default:
		return http.StatusBadGateway, "Proxmox API request failed"
	}
}

func apiNotFoundHandler(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusNotFound, errorResponse{Error: "not found"})
}

func spaHandler(staticFS fs.FS) http.HandlerFunc {
	var fileServer http.Handler
	if staticFS != nil {
		fileServer = http.FileServer(http.FS(staticFS))
	}

	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
			return
		}

		if staticFS == nil {
			http.NotFound(w, r)
			return
		}

		if hasUnsafeSegment(r.URL.Path) {
			http.NotFound(w, r)
			return
		}

		cleaned := path.Clean("/" + r.URL.Path)
		relPath := strings.TrimPrefix(cleaned, "/")
		if hasUnsafeSegment(relPath) {
			http.NotFound(w, r)
			return
		}

		if relPath != "" && relPath != "." && relPath != "index.html" {
			if !fs.ValidPath(relPath) {
				http.NotFound(w, r)
				return
			}
			info, err := fs.Stat(staticFS, relPath)
			if err == nil && !info.IsDir() {
				r2 := r.Clone(r.Context())
				r2.URL.Path = "/" + relPath
				fileServer.ServeHTTP(w, r2)
				return
			}
		}

		serveIndexHTML(w, r, staticFS)
	}
}

func hasUnsafeSegment(p string) bool {
	if strings.Contains(p, "\\") {
		return true
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" {
			continue
		}
		if seg == ".." || strings.HasPrefix(seg, ".") {
			return true
		}
	}
	return false
}

func serveIndexHTML(w http.ResponseWriter, r *http.Request, staticFS fs.FS) {
	data, err := fs.ReadFile(staticFS, "index.html")
	if err != nil {
		http.NotFound(w, r)
		return
	}

	var modTime time.Time
	if info, err := fs.Stat(staticFS, "index.html"); err == nil {
		modTime = info.ModTime()
	}
	http.ServeContent(w, r, "index.html", modTime, bytes.NewReader(data))
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, errorResponse{Error: msg})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	data, err := json.Marshal(v)
	if err != nil {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":"internal server error"}`))
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(data)
}
