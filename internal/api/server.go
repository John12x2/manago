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
	"net/http"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"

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

// ProxmoxController executes power control and task inspection calls against Proxmox VE.
type ProxmoxController interface {
	PowerAction(ctx context.Context, node string, guestType proxmox.GuestType, vmid int, action proxmox.PowerAction) (string, error)
	ClusterTasks(ctx context.Context) ([]proxmox.ClusterTask, error)
	TaskStatus(ctx context.Context, node, upid string) (proxmox.TaskStatus, error)
	TaskLog(ctx context.Context, node, upid string, start, limit int) ([]proxmox.TaskLogEntry, error)
}

// TaskTracker is optionally implemented by an EventsProvider to track transient power transitions.
type TaskTracker interface {
	TrackTask(node string, guestType proxmox.GuestType, vmid int, action proxmox.PowerAction, upid string)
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
// panic recovery, /healthz, /api/resources, /api/events, power/bulk/task endpoints,
// /api/* 404 JSON responses, and the SPA static handler.
func NewRouter(
	staticFS fs.FS,
	version string,
	provider EventsProvider,
	controller ProxmoxController,
	readOnly bool,
	logger *slog.Logger,
) http.Handler {
	return newRouterWithKeepalive(staticFS, version, provider, controller, readOnly, logger, defaultSSEKeepaliveInterval)
}

func newRouterWithKeepalive(
	staticFS fs.FS,
	version string,
	provider EventsProvider,
	controller ProxmoxController,
	readOnly bool,
	logger *slog.Logger,
	keepaliveInterval time.Duration,
) http.Handler {
	if logger == nil {
		logger = slog.Default()
	}
	if provider == nil {
		provider = events.NewHub(nil, 5*time.Second, readOnly, logger)
	}
	if keepaliveInterval <= 0 {
		keepaliveInterval = defaultSSEKeepaliveInterval
	}
	tracker, _ := provider.(TaskTracker)

	r := chi.NewRouter()
	r.Use(securityHeadersMiddleware)
	r.Use(requestLoggerMiddleware(logger))
	r.Use(panicRecoveryMiddleware(logger))

	r.Get("/healthz", healthzHandler(version))
	r.Get("/api/resources", resourcesHandler(provider))
	r.Get("/api/events", eventsHandler(provider, keepaliveInterval))
	r.Post("/api/nodes/{node}/{type}/{vmid}/power", powerActionHandler(controller, tracker, readOnly, logger))
	r.Post("/api/bulk/power", bulkPowerHandler(controller, tracker, readOnly, logger))
	r.Get("/api/tasks", tasksHandler(controller))
	r.Get("/api/nodes/{node}/tasks/{upid}/status", taskStatusHandler(controller))
	r.Get("/api/nodes/{node}/tasks/{upid}/log", taskLogHandler(controller))
	r.HandleFunc("/api", apiNotFoundHandler)
	r.HandleFunc("/api/*", apiNotFoundHandler)
	r.NotFound(spaHandler(staticFS))

	return r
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
	logger *slog.Logger,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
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
	logger *slog.Logger,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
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
		if controller == nil {
			writeJSON(w, http.StatusOK, tasksResponse{Tasks: []TaskItem{}})
			return
		}

		tasks, err := controller.ClusterTasks(r.Context())
		if err != nil {
			status, safeMsg := mapProxmoxError(err)
			writeJSON(w, status, errorResponse{Error: safeMsg})
			return
		}

		items := make([]TaskItem, 0, len(tasks))
		for _, t := range tasks {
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
