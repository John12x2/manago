// Package api implements LabDeck's HTTP router, middleware, and handlers.
package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"path"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
)

const contentSecurityPolicy = "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; img-src 'self' data:; connect-src 'self'"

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
// panic recovery, /healthz, /api/* 404 JSON responses, and the SPA static handler.
func NewRouter(staticFS fs.FS, version string, logger *slog.Logger) http.Handler {
	if logger == nil {
		logger = slog.Default()
	}

	r := chi.NewRouter()
	r.Use(securityHeadersMiddleware)
	r.Use(requestLoggerMiddleware(logger))
	r.Use(panicRecoveryMiddleware(logger))

	r.Get("/healthz", healthzHandler(version))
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
