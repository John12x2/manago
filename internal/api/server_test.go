package api

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"labdeck/internal/events"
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
	handler := NewRouter(testStaticFS(), "0.1.0-test", nil, logger)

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
	handler := NewRouter(testStaticFS(), "0.1.0-test", nil, logger)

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
	handler := NewRouter(testStaticFS(), "0.1.0-test", nil, logger)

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
	handler := NewRouter(fstest.MapFS{}, "0.1.0-test", nil, logger)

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

type mockEventsProvider struct {
	mu          sync.RWMutex
	snapshot    events.Snapshot
	subscribers map[uint64]chan events.Snapshot
	nextID      uint64
}

func newMockEventsProvider(initial events.Snapshot) *mockEventsProvider {
	return &mockEventsProvider{
		snapshot:    initial,
		subscribers: make(map[uint64]chan events.Snapshot),
	}
}

func (m *mockEventsProvider) Snapshot() events.Snapshot {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return copySnapshot(m.snapshot)
}

func (m *mockEventsProvider) Subscribe() (<-chan events.Snapshot, func()) {
	ch := make(chan events.Snapshot, 1)

	m.mu.Lock()
	id := m.nextID
	m.nextID++
	m.subscribers[id] = ch
	m.mu.Unlock()

	var once sync.Once
	unsubscribe := func() {
		once.Do(func() {
			m.mu.Lock()
			if existing, ok := m.subscribers[id]; ok {
				delete(m.subscribers, id)
				close(existing)
			}
			m.mu.Unlock()
		})
	}
	return ch, unsubscribe
}

func (m *mockEventsProvider) Push(next events.Snapshot) {
	m.mu.Lock()
	m.snapshot = copySnapshot(next)
	for _, ch := range m.subscribers {
		select {
		case <-ch:
		default:
		}
		ch <- copySnapshot(next)
	}
	m.mu.Unlock()
}

func (m *mockEventsProvider) SubscriberCount() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.subscribers)
}

func copySnapshot(s events.Snapshot) events.Snapshot {
	nodes := make([]events.NodeSummary, len(s.Nodes))
	copy(nodes, s.Nodes)

	guests := make([]events.GuestSummary, len(s.Guests))
	for i, g := range s.Guests {
		tags := make([]string, len(g.Tags))
		copy(tags, g.Tags)
		g.Tags = tags
		guests[i] = g
	}

	var lastUpdated *time.Time
	if s.LastUpdated != nil {
		t := *s.LastUpdated
		lastUpdated = &t
	}

	return events.Snapshot{
		Nodes:               nodes,
		Guests:              guests,
		Connected:           s.Connected,
		Configured:          s.Configured,
		ReadOnly:            s.ReadOnly,
		PollIntervalSeconds: s.PollIntervalSeconds,
		LastUpdated:         lastUpdated,
		Error:               s.Error,
	}
}

func TestRouterAPIResources(t *testing.T) {
	t.Run("nil provider falls back to unconfigured snapshot", func(t *testing.T) {
		logger := slog.New(slog.NewTextHandler(io.Discard, nil))
		handler := NewRouter(testStaticFS(), "0.1.0-test", nil, logger)

		req := httptest.NewRequest(http.MethodGet, "/api/resources", nil)
		req.Header.Set("Authorization", "PVEAPIToken=user@pve!tok=super-secret-value")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("GET /api/resources status = %d, want %d", rec.Code, http.StatusOK)
		}
		assertSecurityHeaders(t, rec.Header())

		if got := rec.Header().Get("Cache-Control"); got != "no-store" {
			t.Fatalf("Cache-Control = %q, want %q", got, "no-store")
		}
		if got := rec.Header().Get("Content-Type"); got != "application/json; charset=utf-8" {
			t.Fatalf("Content-Type = %q, want %q", got, "application/json; charset=utf-8")
		}
		if strings.Contains(rec.Body.String(), "super-secret-value") {
			t.Fatal("response body leaked token secret")
		}

		var snap events.Snapshot
		if err := json.Unmarshal(rec.Body.Bytes(), &snap); err != nil {
			t.Fatalf("decode /api/resources JSON: %v", err)
		}
		if snap.Configured {
			t.Fatal("expected Configured=false for nil provider")
		}
		if snap.Connected {
			t.Fatal("expected Connected=false for nil provider")
		}
		if !snap.ReadOnly {
			t.Fatal("expected ReadOnly=true for fallback provider")
		}
		if snap.Nodes == nil || len(snap.Nodes) != 0 {
			t.Fatalf("expected non-nil empty nodes slice, got %#v", snap.Nodes)
		}
		if snap.Guests == nil || len(snap.Guests) != 0 {
			t.Fatalf("expected non-nil empty guests slice, got %#v", snap.Guests)
		}
		if snap.Error == "" {
			t.Fatal("expected descriptive error message in unconfigured snapshot")
		}
	})

	t.Run("configured provider returns snapshot JSON without secrets", func(t *testing.T) {
		now := time.Date(2026, 12, 11, 4, 0, 0, 0, time.UTC)
		provider := newMockEventsProvider(events.Snapshot{
			Nodes: []events.NodeSummary{
				{Node: "pve", Status: "online", CPU: 0.25, MaxCPU: 8},
			},
			Guests: []events.GuestSummary{
				{ID: "qemu/100", VMID: 100, Node: "pve", Type: "qemu", Name: "web-01", Status: "running", Tags: []string{"prod"}},
			},
			Connected:           true,
			Configured:          true,
			ReadOnly:            true,
			PollIntervalSeconds: 5,
			LastUpdated:         &now,
		})

		logger := slog.New(slog.NewTextHandler(io.Discard, nil))
		handler := NewRouter(testStaticFS(), "0.1.0-test", provider, logger)

		req := httptest.NewRequest(http.MethodGet, "/api/resources", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("GET /api/resources status = %d, want %d", rec.Code, http.StatusOK)
		}
		assertSecurityHeaders(t, rec.Header())

		if got := rec.Header().Get("Cache-Control"); got != "no-store" {
			t.Fatalf("Cache-Control = %q, want %q", got, "no-store")
		}
		if strings.Contains(rec.Body.String(), "token_secret") || strings.Contains(rec.Body.String(), "PVEAPIToken") {
			t.Fatalf("unexpected credential field in snapshot JSON: %s", rec.Body.String())
		}

		var snap events.Snapshot
		if err := json.Unmarshal(rec.Body.Bytes(), &snap); err != nil {
			t.Fatalf("decode /api/resources JSON: %v", err)
		}
		if !snap.Connected || !snap.Configured || len(snap.Nodes) != 1 || len(snap.Guests) != 1 {
			t.Fatalf("unexpected snapshot: %+v", snap)
		}
		if snap.Guests[0].VMID != 100 || snap.Guests[0].Name != "web-01" {
			t.Fatalf("unexpected guest summary: %+v", snap.Guests[0])
		}
	})
}

type sseFrame struct {
	kind string
	snap events.Snapshot
}

type sseClient struct {
	resp   *http.Response
	cancel context.CancelFunc
	frames chan sseFrame
	done   chan struct{}
}

func connectSSEClient(t *testing.T, url string) *sseClient {
	t.Helper()

	ctx, cancel := context.WithCancel(context.Background())
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		cancel()
		t.Fatalf("new SSE request: %v", err)
	}

	httpClient := &http.Client{}
	resp, err := httpClient.Do(req)
	if err != nil {
		cancel()
		t.Fatalf("connect SSE: %v", err)
	}

	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		cancel()
		t.Fatalf("SSE status = %d, want %d", resp.StatusCode, http.StatusOK)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, "text/event-stream") {
		_ = resp.Body.Close()
		cancel()
		t.Fatalf("SSE Content-Type = %q, want text/event-stream", ct)
	}
	if cc := resp.Header.Get("Cache-Control"); cc != "no-cache" {
		_ = resp.Body.Close()
		cancel()
		t.Fatalf("SSE Cache-Control = %q, want %q", cc, "no-cache")
	}

	client := &sseClient{
		resp:   resp,
		cancel: cancel,
		frames: make(chan sseFrame, 16),
		done:   make(chan struct{}),
	}

	go func() {
		defer close(client.done)
		defer close(client.frames)

		scanner := bufio.NewScanner(resp.Body)
		var eventName string
		var dataLine string
		isPing := false

		for scanner.Scan() {
			line := scanner.Text()
			switch {
			case line == "":
				if isPing {
					select {
					case client.frames <- sseFrame{kind: "ping"}:
					case <-ctx.Done():
						return
					}
				} else if eventName == "snapshot" && dataLine != "" {
					var snap events.Snapshot
					if err := json.Unmarshal([]byte(dataLine), &snap); err == nil {
						select {
						case client.frames <- sseFrame{kind: "snapshot", snap: snap}:
						case <-ctx.Done():
							return
						}
					}
				}
				eventName = ""
				dataLine = ""
				isPing = false
			case line == ": ping":
				isPing = true
			case strings.HasPrefix(line, "event: "):
				eventName = strings.TrimPrefix(line, "event: ")
			case strings.HasPrefix(line, "data: "):
				dataLine = strings.TrimPrefix(line, "data: ")
			}
		}
	}()

	return client
}

func (c *sseClient) close() {
	c.cancel()
	_ = c.resp.Body.Close()
	<-c.done
}

func waitForSSESnapshot(t *testing.T, c *sseClient, match func(events.Snapshot) bool) events.Snapshot {
	t.Helper()
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()

	for {
		select {
		case frame, ok := <-c.frames:
			if !ok {
				t.Fatal("SSE stream closed while waiting for snapshot")
			}
			if frame.kind == "snapshot" && match(frame.snap) {
				return frame.snap
			}
		case <-timer.C:
			t.Fatal("timed out waiting for matching SSE snapshot")
		}
	}
}

func waitForSSEPing(t *testing.T, c *sseClient) {
	t.Helper()
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()

	for {
		select {
		case frame, ok := <-c.frames:
			if !ok {
				t.Fatal("SSE stream closed while waiting for keepalive ping")
			}
			if frame.kind == "ping" {
				return
			}
		case <-timer.C:
			t.Fatal("timed out waiting for SSE keepalive ping")
		}
	}
}

func TestRouterAPIEventsSSE(t *testing.T) {
	initial := events.Snapshot{
		Nodes: []events.NodeSummary{
			{Node: "pve", Status: "online"},
		},
		Guests: []events.GuestSummary{
			{ID: "qemu/100", VMID: 100, Node: "pve", Type: "qemu", Name: "initial-vm", Status: "running", Tags: []string{}},
		},
		Connected:           true,
		Configured:          true,
		ReadOnly:            true,
		PollIntervalSeconds: 5,
	}

	provider := newMockEventsProvider(initial)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	router := newRouterWithKeepalive(testStaticFS(), "0.1.0-test", provider, logger, 25*time.Millisecond)

	srv := httptest.NewServer(router)
	defer srv.Close()

	c1 := connectSSEClient(t, srv.URL+"/api/events")
	defer c1.close()
	c2 := connectSSEClient(t, srv.URL+"/api/events")
	defer c2.close()

	hasVMID := func(vmid int) func(events.Snapshot) bool {
		return func(s events.Snapshot) bool {
			return len(s.Guests) == 1 && s.Guests[0].VMID == vmid
		}
	}

	waitForSSESnapshot(t, c1, hasVMID(100))
	waitForSSESnapshot(t, c2, hasVMID(100))

	if got := provider.SubscriberCount(); got != 2 {
		t.Fatalf("active subscribers = %d, want 2", got)
	}

	updated := events.Snapshot{
		Nodes: []events.NodeSummary{
			{Node: "pve", Status: "online"},
		},
		Guests: []events.GuestSummary{
			{ID: "qemu/101", VMID: 101, Node: "pve", Type: "qemu", Name: "updated-vm", Status: "running", Tags: []string{}},
		},
		Connected:           true,
		Configured:          true,
		ReadOnly:            true,
		PollIntervalSeconds: 5,
	}
	provider.Push(updated)

	waitForSSESnapshot(t, c1, hasVMID(101))
	waitForSSESnapshot(t, c2, hasVMID(101))

	waitForSSEPing(t, c1)
	waitForSSEPing(t, c2)

	c1.close()
	c2.close()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if provider.SubscriberCount() == 0 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("active subscribers after disconnect = %d, want 0", provider.SubscriberCount())
}
