// Package api implements LabDeck's HTTP router, middleware, and handlers.
package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"path"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"labdeck/internal/events"
)

const contentSecurityPolicy = "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; img-src 'self' data:; connect-src 'self'"

var defaultSSEKeepaliveInterval = 20 * time.Second

// EventsProvider supplies current Proxmox cluster snapshots and live snapshot updates.
type EventsProvider interface {
	Snapshot() events.Snapshot
	Subscribe() (<-chan events.Snapshot, func())
}

type healthResponse struct {
	Status  string `json:"status"`
	Version string `json:"version"`
}

type errorResponse struct {
	Error string `json:"error"`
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
// panic recovery, /healthz, /api/resources, /api/events, /api/* 404 JSON responses,
// and the SPA static handler.
func NewRouter(staticFS fs.FS, version string, provider EventsProvider, logger *slog.Logger) http.Handler {
	return newRouterWithKeepalive(staticFS, version, provider, logger, defaultSSEKeepaliveInterval)
}

func newRouterWithKeepalive(
	staticFS fs.FS,
	version string,
	provider EventsProvider,
	logger *slog.Logger,
	keepaliveInterval time.Duration,
) http.Handler {
	if logger == nil {
		logger = slog.Default()
	}
	if provider == nil {
		provider = events.NewHub(nil, 5*time.Second, true, logger)
	}
	if keepaliveInterval <= 0 {
		keepaliveInterval = defaultSSEKeepaliveInterval
	}

	r := chi.NewRouter()
	r.Use(securityHeadersMiddleware)
	r.Use(requestLoggerMiddleware(logger))
	r.Use(panicRecoveryMiddleware(logger))

	r.Get("/healthz", healthzHandler(version))
	r.Get("/api/resources", resourcesHandler(provider))
	r.Get("/api/events", eventsHandler(provider, keepaliveInterval))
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
