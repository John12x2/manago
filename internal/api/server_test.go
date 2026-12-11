package api

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

func testStaticFS() fstest.MapFS {
	return fstest.MapFS{
		"index.html":    &fstest.MapFile{Data: []byte("<!doctype html><html><body>LabDeck</body></html>")},
		"assets/app.js": &fstest.MapFile{Data: []byte("console.log('labdeck');")},
		".gitkeep":      &fstest.MapFile{Data: []byte("")},
	}
}

func assertSecurityHeaders(t *testing.T, h http.Header) {
	t.Helper()

	want := map[string]string{
		"X-Content-Type-Options":  "nosniff",
		"X-Frame-Options":         "DENY",
		"Referrer-Policy":         "no-referrer",
		"Content-Security-Policy": "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; img-src 'self' data:; connect-src 'self'",
	}
	for k, v := range want {
		if got := h.Get(k); got != v {
			t.Errorf("header %s = %q, want %q", k, got, v)
		}
	}
}

func TestRouterHealthz(t *testing.T) {
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, nil))
	handler := NewRouter(testStaticFS(), "0.1.0-test", logger)

	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	req.Header.Set("Authorization", "Bearer super-secret-token")
	req.Header.Set("Cookie", "session=secret-cookie")
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("GET /healthz status = %d, want %d", rec.Code, http.StatusOK)
	}
	assertSecurityHeaders(t, rec.Header())

	if ct := rec.Header().Get("Content-Type"); ct != "application/json; charset=utf-8" {
		t.Fatalf("Content-Type = %q, want %q", ct, "application/json; charset=utf-8")
	}

	var body struct {
		Status  string `json:"status"`
		Version string `json:"version"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode /healthz JSON: %v", err)
	}
	if body.Status != "ok" || body.Version != "0.1.0-test" {
		t.Fatalf("unexpected /healthz payload: %+v", body)
	}

	logs := logBuf.String()
	if strings.Contains(logs, "super-secret-token") || strings.Contains(logs, "secret-cookie") {
		t.Fatalf("request log leaked sensitive headers: %s", logs)
	}
	if !strings.Contains(logs, "method=GET") || !strings.Contains(logs, "path=/healthz") || !strings.Contains(logs, "status=200") || !strings.Contains(logs, "duration_ms=") {
		t.Fatalf("request log missing expected fields: %s", logs)
	}
}

func TestRouterStaticAndSPA(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	handler := NewRouter(testStaticFS(), "0.1.0-test", logger)

	tests := []struct {
		name         string
		method       string
		target       string
		wantStatus   int
		wantContains string
	}{
		{
			name:         "root serves index.html",
			method:       http.MethodGet,
			target:       "/",
			wantStatus:   http.StatusOK,
			wantContains: "LabDeck",
		},
		{
			name:         "index.html does not redirect",
			method:       http.MethodGet,
			target:       "/index.html",
			wantStatus:   http.StatusOK,
			wantContains: "LabDeck",
		},
		{
			name:         "static asset served",
			method:       http.MethodGet,
			target:       "/assets/app.js",
			wantStatus:   http.StatusOK,
			wantContains: "console.log('labdeck');",
		},
		{
			name:         "SPA fallback serves index.html",
			method:       http.MethodGet,
			target:       "/guests/100",
			wantStatus:   http.StatusOK,
			wantContains: "LabDeck",
		},
		{
			name:         "HEAD allowed on SPA route",
			method:       http.MethodHead,
			target:       "/guests/100",
			wantStatus:   http.StatusOK,
			wantContains: "",
		},
		{
			name:       "dotfile .gitkeep blocked",
			method:     http.MethodGet,
			target:     "/.gitkeep",
			wantStatus: http.StatusNotFound,
		},
		{
			name:       "dotfile .env blocked",
			method:     http.MethodGet,
			target:     "/.env",
			wantStatus: http.StatusNotFound,
		},
		{
			name:       "nested dotdir blocked",
			method:     http.MethodGet,
			target:     "/.git/config",
			wantStatus: http.StatusNotFound,
		},
		{
			name:       "path traversal blocked",
			method:     http.MethodGet,
			target:     "/assets/../index.html",
			wantStatus: http.StatusNotFound,
		},
		{
			name:       "POST rejected on SPA route",
			method:     http.MethodPost,
			target:     "/guests/100",
			wantStatus: http.StatusMethodNotAllowed,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.target, nil)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			if rec.Code != tc.wantStatus {
				t.Fatalf("%s %s status = %d, want %d (body=%q)", tc.method, tc.target, rec.Code, tc.wantStatus, rec.Body.String())
			}
			assertSecurityHeaders(t, rec.Header())

			if tc.wantContains != "" && !strings.Contains(rec.Body.String(), tc.wantContains) {
				t.Fatalf("body = %q, want substring %q", rec.Body.String(), tc.wantContains)
			}
		})
	}
}

func TestRouterAPINotFound(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	handler := NewRouter(testStaticFS(), "0.1.0-test", logger)

	for _, target := range []string{"/api", "/api/unknown"} {
		req := httptest.NewRequest(http.MethodGet, target, nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusNotFound {
			t.Fatalf("GET %s status = %d, want %d", target, rec.Code, http.StatusNotFound)
		}
		assertSecurityHeaders(t, rec.Header())

		if ct := rec.Header().Get("Content-Type"); ct != "application/json; charset=utf-8" {
			t.Fatalf("GET %s Content-Type = %q, want %q", target, ct, "application/json; charset=utf-8")
		}
		if strings.Contains(rec.Body.String(), "LabDeck") {
			t.Fatalf("GET %s returned SPA HTML instead of JSON 404", target)
		}
		var payload errorResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
			t.Fatalf("GET %s invalid JSON: %v", target, err)
		}
		if payload.Error != "not found" {
			t.Fatalf("GET %s error = %q, want %q", target, payload.Error, "not found")
		}
	}
}

func TestRouterMissingIndexReturns404(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	handler := NewRouter(fstest.MapFS{}, "0.1.0-test", logger)

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET / without index.html status = %d, want %d", rec.Code, http.StatusNotFound)
	}
}

func TestPanicRecoveryMiddleware(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	h := securityHeadersMiddleware(
		requestLoggerMiddleware(logger)(
			panicRecoveryMiddleware(logger)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				panic("secret-internal-value")
			})),
		),
	)

	req := httptest.NewRequest(http.MethodGet, "/boom", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusInternalServerError)
	}
	assertSecurityHeaders(t, rec.Header())

	body := rec.Body.String()
	if strings.Contains(body, "secret-internal-value") || strings.Contains(body, "goroutine") {
		t.Fatalf("panic response leaked internals: %s", body)
	}
	var payload errorResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode panic JSON: %v", err)
	}
	if payload.Error != "internal server error" {
		t.Fatalf("error = %q, want %q", payload.Error, "internal server error")
	}
}
