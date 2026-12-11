package api

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"labdeck/internal/events"
	"labdeck/internal/proxmox"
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
	handler := NewRouter(testStaticFS(), "0.1.0-test", nil, nil, true, logger)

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
	handler := NewRouter(testStaticFS(), "0.1.0-test", nil, nil, true, logger)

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
	handler := NewRouter(testStaticFS(), "0.1.0-test", nil, nil, true, logger)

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
	handler := NewRouter(fstest.MapFS{}, "0.1.0-test", nil, nil, true, logger)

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
		handler := NewRouter(testStaticFS(), "0.1.0-test", nil, nil, true, logger)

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
		handler := NewRouter(testStaticFS(), "0.1.0-test", provider, nil, true, logger)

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
	router := newRouterWithKeepalive(testStaticFS(), "0.1.0-test", provider, nil, true, logger, 25*time.Millisecond)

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

type trackedTaskCall struct {
	node      string
	guestType proxmox.GuestType
	vmid      int
	action    proxmox.PowerAction
	upid      string
}

type trackingEventsProvider struct {
	*mockEventsProvider
	mu      sync.Mutex
	tracked []trackedTaskCall
}

func newTrackingEventsProvider() *trackingEventsProvider {
	return &trackingEventsProvider{
		mockEventsProvider: newMockEventsProvider(events.Snapshot{
			Nodes:      []events.NodeSummary{},
			Guests:     []events.GuestSummary{},
			Configured: true,
			Connected:  true,
		}),
	}
}

func (p *trackingEventsProvider) TrackTask(node string, guestType proxmox.GuestType, vmid int, action proxmox.PowerAction, upid string) {
	p.mu.Lock()
	p.tracked = append(p.tracked, trackedTaskCall{
		node:      node,
		guestType: guestType,
		vmid:      vmid,
		action:    action,
		upid:      upid,
	})
	p.mu.Unlock()
}

func (p *trackingEventsProvider) TrackedCalls() []trackedTaskCall {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]trackedTaskCall, len(p.tracked))
	copy(out, p.tracked)
	return out
}

type powerCall struct {
	node      string
	guestType proxmox.GuestType
	vmid      int
	action    proxmox.PowerAction
}

type mockProxmoxController struct {
	mu           sync.Mutex
	powerCalls   []powerCall
	powerFn      func(ctx context.Context, node string, guestType proxmox.GuestType, vmid int, action proxmox.PowerAction) (string, error)
	clusterTasks []proxmox.ClusterTask
	tasksErr     error
	taskStatusFn func(ctx context.Context, node, upid string) (proxmox.TaskStatus, error)
	taskLogFn    func(ctx context.Context, node, upid string, start, limit int) ([]proxmox.TaskLogEntry, error)
}

func (m *mockProxmoxController) PowerAction(ctx context.Context, node string, guestType proxmox.GuestType, vmid int, action proxmox.PowerAction) (string, error) {
	m.mu.Lock()
	m.powerCalls = append(m.powerCalls, powerCall{
		node:      node,
		guestType: guestType,
		vmid:      vmid,
		action:    action,
	})
	fn := m.powerFn
	m.mu.Unlock()

	if fn != nil {
		return fn(ctx, node, guestType, vmid, action)
	}
	return fmt.Sprintf("UPID:%s:00001234:00005678:65789ABC:qm%s:%d:user@pve!tok:", node, action, vmid), nil
}

func (m *mockProxmoxController) ClusterTasks(_ context.Context) ([]proxmox.ClusterTask, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.tasksErr != nil {
		return nil, m.tasksErr
	}
	out := make([]proxmox.ClusterTask, len(m.clusterTasks))
	copy(out, m.clusterTasks)
	return out, nil
}

func (m *mockProxmoxController) TaskStatus(ctx context.Context, node, upid string) (proxmox.TaskStatus, error) {
	m.mu.Lock()
	fn := m.taskStatusFn
	m.mu.Unlock()
	if fn != nil {
		return fn(ctx, node, upid)
	}
	return proxmox.TaskStatus{
		UPID:       upid,
		Node:       node,
		Type:       "qmstart",
		ID:         "100",
		User:       "user@pve!tok",
		Status:     "stopped",
		ExitStatus: "OK",
		StartTime:  1700000000,
	}, nil
}

func (m *mockProxmoxController) TaskLog(ctx context.Context, node, upid string, start, limit int) ([]proxmox.TaskLogEntry, error) {
	m.mu.Lock()
	fn := m.taskLogFn
	m.mu.Unlock()
	if fn != nil {
		return fn(ctx, node, upid, start, limit)
	}
	return []proxmox.TaskLogEntry{{LineNumber: 1, Text: "TASK OK"}}, nil
}

func (m *mockProxmoxController) PowerCallCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.powerCalls)
}

func TestPowerActionEndpoint(t *testing.T) {
	const testUPID = "UPID:pve:00001234:00005678:65789ABC:qmstart:100:user@pve!tok:"

	t.Run("valid power action returns 202, tracks task, and writes audit log", func(t *testing.T) {
		var logBuf bytes.Buffer
		logger := slog.New(slog.NewTextHandler(&logBuf, nil))
		tracker := newTrackingEventsProvider()
		ctrl := &mockProxmoxController{
			powerFn: func(_ context.Context, node string, guestType proxmox.GuestType, vmid int, action proxmox.PowerAction) (string, error) {
				if node != "pve" || guestType != proxmox.GuestQEMU || vmid != 100 || action != proxmox.ActionStart {
					t.Fatalf("unexpected PowerAction args: %s %s %d %s", node, guestType, vmid, action)
				}
				return testUPID, nil
			},
		}

		handler := NewRouter(testStaticFS(), "0.1.0-test", tracker, ctrl, false, logger)
		req := httptest.NewRequest(http.MethodPost, "/api/nodes/pve/qemu/100/power", strings.NewReader(`{"action":"start"}`))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusAccepted {
			t.Fatalf("status = %d, want %d (body=%s)", rec.Code, http.StatusAccepted, rec.Body.String())
		}
		assertSecurityHeaders(t, rec.Header())

		var resp powerActionResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode response: %v", err)
		}
		if resp.UPID != testUPID || resp.Node != "pve" || resp.Type != "qemu" || resp.VMID != 100 || resp.Action != "start" {
			t.Fatalf("unexpected response payload: %+v", resp)
		}

		tracked := tracker.TrackedCalls()
		if len(tracked) != 1 || tracked[0] != (trackedTaskCall{
			node:      "pve",
			guestType: proxmox.GuestQEMU,
			vmid:      100,
			action:    proxmox.ActionStart,
			upid:      testUPID,
		}) {
			t.Fatalf("unexpected tracked calls: %+v", tracked)
		}

		logs := logBuf.String()
		if !strings.Contains(logs, "msg=audit") || !strings.Contains(logs, "action=start") || !strings.Contains(logs, "result=accepted") {
			t.Fatalf("expected audit log entry, got: %s", logs)
		}
	})

	t.Run("read-only mode blocks with 403 and zero controller calls", func(t *testing.T) {
		var logBuf bytes.Buffer
		logger := slog.New(slog.NewTextHandler(&logBuf, nil))
		tracker := newTrackingEventsProvider()
		ctrl := &mockProxmoxController{}

		handler := NewRouter(testStaticFS(), "0.1.0-test", tracker, ctrl, true, logger)
		req := httptest.NewRequest(http.MethodPost, "/api/nodes/pve/qemu/100/power", strings.NewReader(`{"action":"stop"}`))
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusForbidden {
			t.Fatalf("status = %d, want %d (body=%s)", rec.Code, http.StatusForbidden, rec.Body.String())
		}
		if ctrl.PowerCallCount() != 0 {
			t.Fatalf("controller called %d times in read-only mode, want 0", ctrl.PowerCallCount())
		}
		if len(tracker.TrackedCalls()) != 0 {
			t.Fatalf("expected no tracked tasks in read-only mode")
		}
		if !strings.Contains(logBuf.String(), "msg=audit") || !strings.Contains(logBuf.String(), "result=blocked_read_only") {
			t.Fatalf("expected blocked_read_only audit log, got: %s", logBuf.String())
		}
	})

	t.Run("validation and malformed JSON cases return 400 with zero controller calls", func(t *testing.T) {
		logger := slog.New(slog.NewTextHandler(io.Discard, nil))
		ctrl := &mockProxmoxController{}
		handler := NewRouter(testStaticFS(), "0.1.0-test", nil, ctrl, false, logger)

		cases := []struct {
			name string
			path string
			body string
		}{
			{name: "invalid node", path: "/api/nodes/-bad/qemu/100/power", body: `{"action":"start"}`},
			{name: "invalid guest type", path: "/api/nodes/pve/openvz/100/power", body: `{"action":"start"}`},
			{name: "invalid vmid leading zero", path: "/api/nodes/pve/qemu/0100/power", body: `{"action":"start"}`},
			{name: "invalid vmid below min", path: "/api/nodes/pve/qemu/99/power", body: `{"action":"start"}`},
			{name: "invalid action", path: "/api/nodes/pve/qemu/100/power", body: `{"action":"destroy"}`},
			{name: "unknown JSON field", path: "/api/nodes/pve/qemu/100/power", body: `{"action":"start","extra":true}`},
			{name: "trailing JSON token", path: "/api/nodes/pve/qemu/100/power", body: `{"action":"start"}{}`},
			{name: "invalid JSON syntax", path: "/api/nodes/pve/qemu/100/power", body: `{bad`},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				req := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.body))
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, req)

				if rec.Code != http.StatusBadRequest {
					t.Fatalf("%s: status = %d, want %d (body=%s)", tc.name, rec.Code, http.StatusBadRequest, rec.Body.String())
				}
			})
		}

		if ctrl.PowerCallCount() != 0 {
			t.Fatalf("controller called %d times on invalid requests, want 0", ctrl.PowerCallCount())
		}
	})

	t.Run("oversized JSON returns 413", func(t *testing.T) {
		logger := slog.New(slog.NewTextHandler(io.Discard, nil))
		ctrl := &mockProxmoxController{}
		handler := NewRouter(testStaticFS(), "0.1.0-test", nil, ctrl, false, logger)

		oversized := `{"action":"` + strings.Repeat("a", maxJSONBodyBytes+128) + `"}`
		req := httptest.NewRequest(http.MethodPost, "/api/nodes/pve/qemu/100/power", strings.NewReader(oversized))
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("status = %d, want %d (body=%s)", rec.Code, http.StatusRequestEntityTooLarge, rec.Body.String())
		}
		if ctrl.PowerCallCount() != 0 {
			t.Fatalf("controller called %d times on oversized JSON, want 0", ctrl.PowerCallCount())
		}
	})

	t.Run("nil controller returns 503", func(t *testing.T) {
		logger := slog.New(slog.NewTextHandler(io.Discard, nil))
		handler := NewRouter(testStaticFS(), "0.1.0-test", nil, nil, false, logger)

		req := httptest.NewRequest(http.MethodPost, "/api/nodes/pve/qemu/100/power", strings.NewReader(`{"action":"start"}`))
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("status = %d, want %d (body=%s)", rec.Code, http.StatusServiceUnavailable, rec.Body.String())
		}
	})

	t.Run("upstream errors map safely without leaking raw bodies or tokens", func(t *testing.T) {
		logger := slog.New(slog.NewTextHandler(io.Discard, nil))
		cases := []struct {
			name       string
			err        error
			wantStatus int
		}{
			{name: "read only sentinel", err: proxmox.ErrReadOnly, wantStatus: http.StatusForbidden},
			{name: "invalid input sentinel", err: proxmox.ErrInvalidInput, wantStatus: http.StatusBadRequest},
			{name: "unauthorized", err: fmt.Errorf("%w: PVEAPIToken=secret-leak", proxmox.ErrUnauthorized), wantStatus: http.StatusBadGateway},
			{name: "forbidden", err: fmt.Errorf("%w: internal-node-secret", proxmox.ErrForbidden), wantStatus: http.StatusForbidden},
			{name: "not found", err: proxmox.ErrNotFound, wantStatus: http.StatusNotFound},
			{name: "tls", err: proxmox.ErrTLS, wantStatus: http.StatusBadGateway},
			{name: "unreachable", err: proxmox.ErrUnreachable, wantStatus: http.StatusServiceUnavailable},
			{name: "upstream", err: fmt.Errorf("%w: raw-proxmox-stacktrace", proxmox.ErrUpstream), wantStatus: http.StatusBadGateway},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				ctrl := &mockProxmoxController{
					powerFn: func(context.Context, string, proxmox.GuestType, int, proxmox.PowerAction) (string, error) {
						return "", tc.err
					},
				}
				handler := NewRouter(testStaticFS(), "0.1.0-test", nil, ctrl, false, logger)
				req := httptest.NewRequest(http.MethodPost, "/api/nodes/pve/qemu/100/power", strings.NewReader(`{"action":"start"}`))
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, req)

				if rec.Code != tc.wantStatus {
					t.Fatalf("status = %d, want %d (body=%s)", rec.Code, tc.wantStatus, rec.Body.String())
				}
				body := rec.Body.String()
				if strings.Contains(body, "secret-leak") || strings.Contains(body, "internal-node-secret") || strings.Contains(body, "raw-proxmox-stacktrace") {
					t.Fatalf("response leaked raw error details: %s", body)
				}
			})
		}
	})
}

func TestBulkPowerEndpoint(t *testing.T) {
	t.Run("mixed success and failure returns ordered results and tracks only succeeded targets", func(t *testing.T) {
		var logBuf bytes.Buffer
		logger := slog.New(slog.NewTextHandler(&logBuf, nil))
		tracker := newTrackingEventsProvider()

		var inFlight atomic.Int32
		var maxInFlight atomic.Int32

		ctrl := &mockProxmoxController{
			powerFn: func(_ context.Context, node string, guestType proxmox.GuestType, vmid int, action proxmox.PowerAction) (string, error) {
				cur := inFlight.Add(1)
				for {
					prev := maxInFlight.Load()
					if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
						break
					}
				}
				time.Sleep(10 * time.Millisecond)
				inFlight.Add(-1)

				if vmid == 101 {
					return "", proxmox.ErrNotFound
				}
				return fmt.Sprintf("UPID:%s:0001:0002:0003:qm%s:%d:user@pve!tok:", node, action, vmid), nil
			},
		}

		handler := NewRouter(testStaticFS(), "0.1.0-test", tracker, ctrl, false, logger)
		payload := `{"action":"shutdown","targets":[
			{"node":"pve","type":"qemu","vmid":100},
			{"node":"pve","type":"lxc","vmid":101},
			{"node":"pve2","type":"qemu","vmid":102},
			{"node":"pve2","type":"lxc","vmid":103},
			{"node":"pve","type":"qemu","vmid":104},
			{"node":"pve","type":"qemu","vmid":105},
			{"node":"pve","type":"lxc","vmid":106}
		]}`
		req := httptest.NewRequest(http.MethodPost, "/api/bulk/power", strings.NewReader(payload))
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want %d (body=%s)", rec.Code, http.StatusOK, rec.Body.String())
		}
		if got := maxInFlight.Load(); got > bulkConcurrency {
			t.Fatalf("max concurrent PowerAction calls = %d, want <= %d", got, bulkConcurrency)
		}

		var resp bulkPowerResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode response: %v", err)
		}
		if resp.Action != "shutdown" {
			t.Fatalf("action = %q, want shutdown", resp.Action)
		}
		if len(resp.Results) != 7 {
			t.Fatalf("len(results) = %d, want 7", len(resp.Results))
		}

		wantOrder := []int{100, 101, 102, 103, 104, 105, 106}
		for i, wantVMID := range wantOrder {
			if resp.Results[i].VMID != wantVMID {
				t.Fatalf("results[%d].VMID = %d, want %d", i, resp.Results[i].VMID, wantVMID)
			}
			if wantVMID == 101 {
				if resp.Results[i].OK || resp.Results[i].Error == "" || resp.Results[i].UPID != "" {
					t.Fatalf("expected failure result for VMID 101, got %+v", resp.Results[i])
				}
			} else {
				if !resp.Results[i].OK || resp.Results[i].UPID == "" || resp.Results[i].Error != "" {
					t.Fatalf("expected success result for VMID %d, got %+v", wantVMID, resp.Results[i])
				}
			}
		}

		tracked := tracker.TrackedCalls()
		if len(tracked) != 6 {
			t.Fatalf("tracked calls = %d, want 6", len(tracked))
		}
		for _, call := range tracked {
			if call.vmid == 101 {
				t.Fatalf("failed VMID 101 should not be tracked: %+v", call)
			}
		}
	})

	t.Run("read-only mode blocks bulk power with 403", func(t *testing.T) {
		var logBuf bytes.Buffer
		logger := slog.New(slog.NewTextHandler(&logBuf, nil))
		ctrl := &mockProxmoxController{}
		handler := NewRouter(testStaticFS(), "0.1.0-test", nil, ctrl, true, logger)

		req := httptest.NewRequest(http.MethodPost, "/api/bulk/power", strings.NewReader(`{"action":"start","targets":[{"node":"pve","type":"qemu","vmid":100}]}`))
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusForbidden {
			t.Fatalf("status = %d, want %d", rec.Code, http.StatusForbidden)
		}
		if ctrl.PowerCallCount() != 0 {
			t.Fatalf("controller called %d times, want 0", ctrl.PowerCallCount())
		}
		if !strings.Contains(logBuf.String(), "blocked_read_only") {
			t.Fatalf("expected blocked_read_only audit log, got: %s", logBuf.String())
		}
	})

	t.Run("rejects empty targets, >100 targets, and invalid target upfront", func(t *testing.T) {
		logger := slog.New(slog.NewTextHandler(io.Discard, nil))
		ctrl := &mockProxmoxController{}
		handler := NewRouter(testStaticFS(), "0.1.0-test", nil, ctrl, false, logger)

		tooManyTargets := make([]bulkPowerTarget, maxBulkTargets+1)
		for i := range tooManyTargets {
			tooManyTargets[i] = bulkPowerTarget{Node: "pve", Type: "qemu", VMID: 100 + i}
		}
		tooManyBytes, err := json.Marshal(bulkPowerRequest{Action: "start", Targets: tooManyTargets})
		if err != nil {
			t.Fatalf("marshal tooManyTargets: %v", err)
		}

		cases := []struct {
			name string
			body string
		}{
			{name: "0 targets", body: `{"action":"start","targets":[]}`},
			{name: ">100 targets", body: string(tooManyBytes)},
			{name: "invalid target vmid", body: `{"action":"start","targets":[{"node":"pve","type":"qemu","vmid":100},{"node":"pve","type":"qemu","vmid":99}]}`},
			{name: "invalid target node", body: `{"action":"start","targets":[{"node":"bad_node","type":"qemu","vmid":100}]}`},
			{name: "invalid action", body: `{"action":"nuke","targets":[{"node":"pve","type":"qemu","vmid":100}]}`},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				req := httptest.NewRequest(http.MethodPost, "/api/bulk/power", strings.NewReader(tc.body))
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, req)

				if rec.Code != http.StatusBadRequest {
					t.Fatalf("%s: status = %d, want %d (body=%s)", tc.name, rec.Code, http.StatusBadRequest, rec.Body.String())
				}
			})
		}

		if ctrl.PowerCallCount() != 0 {
			t.Fatalf("controller called %d times on invalid bulk requests, want 0", ctrl.PowerCallCount())
		}
	})

	t.Run("nil controller returns 503", func(t *testing.T) {
		logger := slog.New(slog.NewTextHandler(io.Discard, nil))
		handler := NewRouter(testStaticFS(), "0.1.0-test", nil, nil, false, logger)

		req := httptest.NewRequest(http.MethodPost, "/api/bulk/power", strings.NewReader(`{"action":"start","targets":[{"node":"pve","type":"qemu","vmid":100}]}`))
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("status = %d, want %d", rec.Code, http.StatusServiceUnavailable)
		}
	})
}

func TestTasksEndpoints(t *testing.T) {
	t.Run("GET /api/tasks returns empty slice when controller is nil", func(t *testing.T) {
		logger := slog.New(slog.NewTextHandler(io.Discard, nil))
		handler := NewRouter(testStaticFS(), "0.1.0-test", nil, nil, true, logger)

		req := httptest.NewRequest(http.MethodGet, "/api/tasks", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
		}
		if strings.TrimSpace(rec.Body.String()) != `{"tasks":[]}` {
			t.Fatalf("body = %s, want {\"tasks\":[]}", rec.Body.String())
		}
	})

	t.Run("GET /api/tasks normalizes running/OK/failed, sorts newest-first, and caps at 50", func(t *testing.T) {
		tasks := make([]proxmox.ClusterTask, 0, 55)
		tasks = append(tasks,
			proxmox.ClusterTask{
				UPID:      "UPID:pve:1:1:1:qmstart:100:user@pve:",
				Node:      "pve",
				Type:      "qmstart",
				ID:        "100",
				User:      "user@pve",
				Status:    "",
				StartTime: 3000,
				EndTime:   0,
			},
			proxmox.ClusterTask{
				UPID:      "UPID:pve:1:1:2:qmstop:101:user@pve:",
				Node:      "pve",
				Type:      "qmstop",
				ID:        "101",
				User:      "user@pve",
				Status:    "OK",
				StartTime: 2000,
				EndTime:   2005,
			},
			proxmox.ClusterTask{
				UPID:      "UPID:pve:1:1:3:qmshutdown:102:user@pve:",
				Node:      "pve",
				Type:      "qmshutdown",
				ID:        "102",
				User:      "user@pve",
				Status:    "timeout waiting for guest",
				StartTime: 2500,
				EndTime:   2520,
			},
		)
		for i := 0; i < 52; i++ {
			tasks = append(tasks, proxmox.ClusterTask{
				UPID:      fmt.Sprintf("UPID:pve:1:1:%d:vzdump:%d:user@pve:", 10+i, 200+i),
				Node:      "pve",
				Type:      "vzdump",
				ID:        fmt.Sprintf("%d", 200+i),
				User:      "user@pve",
				Status:    "OK",
				StartTime: int64(100 + i),
				EndTime:   int64(110 + i),
			})
		}

		ctrl := &mockProxmoxController{clusterTasks: tasks}
		logger := slog.New(slog.NewTextHandler(io.Discard, nil))
		handler := NewRouter(testStaticFS(), "0.1.0-test", nil, ctrl, true, logger)

		req := httptest.NewRequest(http.MethodGet, "/api/tasks", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
		}

		var resp tasksResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode /api/tasks: %v", err)
		}
		if len(resp.Tasks) != maxTasksReturned {
			t.Fatalf("len(tasks) = %d, want %d", len(resp.Tasks), maxTasksReturned)
		}

		if resp.Tasks[0].StartTime != 3000 || resp.Tasks[0].Status != "running" || resp.Tasks[0].ExitStatus != "" {
			t.Fatalf("unexpected first (running) task: %+v", resp.Tasks[0])
		}
		if resp.Tasks[1].StartTime != 2500 || resp.Tasks[1].Status != "stopped" || resp.Tasks[1].ExitStatus != "timeout waiting for guest" {
			t.Fatalf("unexpected second (failed) task: %+v", resp.Tasks[1])
		}
		if resp.Tasks[2].StartTime != 2000 || resp.Tasks[2].Status != "stopped" || resp.Tasks[2].ExitStatus != "OK" {
			t.Fatalf("unexpected third (OK) task: %+v", resp.Tasks[2])
		}
		for i := 1; i < len(resp.Tasks); i++ {
			if resp.Tasks[i-1].StartTime < resp.Tasks[i].StartTime {
				t.Fatalf("tasks not sorted newest-first at index %d: %d < %d", i, resp.Tasks[i-1].StartTime, resp.Tasks[i].StartTime)
			}
		}
	})

	t.Run("task status and log handle URL-encoded UPID colons and query validation", func(t *testing.T) {
		const rawUPID = "UPID:pve:00001234:00005678:65789ABC:qmstart:100:user@pve!tok:"
		encodedUPID := strings.ReplaceAll(url.PathEscape(rawUPID), ":", "%3A")
		if !strings.Contains(encodedUPID, "%3A") {
			t.Fatalf("expected encoded UPID to contain %%3A, got %q", encodedUPID)
		}

		var gotStatusUPID string
		var gotLogUPID string
		var gotStart, gotLimit int

		ctrl := &mockProxmoxController{
			taskStatusFn: func(_ context.Context, node, upid string) (proxmox.TaskStatus, error) {
				gotStatusUPID = upid
				return proxmox.TaskStatus{
					UPID:       upid,
					Node:       node,
					Type:       "qmstart",
					ID:         "100",
					User:       "user@pve!tok",
					Status:     "stopped",
					ExitStatus: "OK",
					StartTime:  1700000123,
				}, nil
			},
			taskLogFn: func(_ context.Context, node, upid string, start, limit int) ([]proxmox.TaskLogEntry, error) {
				gotLogUPID = upid
				gotStart = start
				gotLimit = limit
				return []proxmox.TaskLogEntry{
					{LineNumber: 1, Text: "starting VM 100"},
					{LineNumber: 2, Text: "TASK OK"},
				}, nil
			},
		}

		logger := slog.New(slog.NewTextHandler(io.Discard, nil))
		handler := NewRouter(testStaticFS(), "0.1.0-test", nil, ctrl, true, logger)

		// Status with %3A encoded UPID
		statusReq := httptest.NewRequest(http.MethodGet, "/api/nodes/pve/tasks/"+encodedUPID+"/status", nil)
		statusRec := httptest.NewRecorder()
		handler.ServeHTTP(statusRec, statusReq)

		if statusRec.Code != http.StatusOK {
			t.Fatalf("GET status = %d, want %d (body=%s)", statusRec.Code, http.StatusOK, statusRec.Body.String())
		}
		if gotStatusUPID != rawUPID {
			t.Fatalf("TaskStatus got UPID %q, want %q", gotStatusUPID, rawUPID)
		}
		var item TaskItem
		if err := json.Unmarshal(statusRec.Body.Bytes(), &item); err != nil {
			t.Fatalf("decode task status: %v", err)
		}
		if item.UPID != rawUPID || item.Status != "stopped" || item.ExitStatus != "OK" || item.StartTime != 1700000123 {
			t.Fatalf("unexpected task status item: %+v", item)
		}

		// Status with unencoded colons in UPID
		gotStatusUPID = ""
		rawStatusReq := httptest.NewRequest(http.MethodGet, "/api/nodes/pve/tasks/"+rawUPID+"/status", nil)
		rawStatusRec := httptest.NewRecorder()
		handler.ServeHTTP(rawStatusRec, rawStatusReq)
		if rawStatusRec.Code != http.StatusOK || gotStatusUPID != rawUPID {
			t.Fatalf("GET raw UPID status = %d, gotUPID=%q", rawStatusRec.Code, gotStatusUPID)
		}

		// Log with %3A encoded UPID and default start/limit
		logReq := httptest.NewRequest(http.MethodGet, "/api/nodes/pve/tasks/"+encodedUPID+"/log", nil)
		logRec := httptest.NewRecorder()
		handler.ServeHTTP(logRec, logReq)

		if logRec.Code != http.StatusOK {
			t.Fatalf("GET log = %d, want %d (body=%s)", logRec.Code, http.StatusOK, logRec.Body.String())
		}
		if gotLogUPID != rawUPID || gotStart != 0 || gotLimit != defaultTaskLogLimit {
			t.Fatalf("TaskLog args = (%q, %d, %d), want (%q, 0, %d)", gotLogUPID, gotStart, gotLimit, rawUPID, defaultTaskLogLimit)
		}

		// Log with explicit start & limit
		logReq2 := httptest.NewRequest(http.MethodGet, "/api/nodes/pve/tasks/"+encodedUPID+"/log?start=10&limit=250", nil)
		logRec2 := httptest.NewRecorder()
		handler.ServeHTTP(logRec2, logReq2)

		if logRec2.Code != http.StatusOK {
			t.Fatalf("GET log2 = %d, want %d", logRec2.Code, http.StatusOK)
		}
		if gotStart != 10 || gotLimit != 250 {
			t.Fatalf("TaskLog args = (%d, %d), want (10, 250)", gotStart, gotLimit)
		}

		// Validation errors return 400
		badPaths := []string{
			"/api/nodes/pve/tasks/NOT_A_UPID/status",
			"/api/nodes/pve/tasks/UPID%3Apve%3A..%3A100/status",
			"/api/nodes/-bad/tasks/" + encodedUPID + "/status",
			"/api/nodes/pve/tasks/NOT_A_UPID/log",
			"/api/nodes/pve/tasks/" + encodedUPID + "/log?start=-1",
			"/api/nodes/pve/tasks/" + encodedUPID + "/log?start=abc",
			"/api/nodes/pve/tasks/" + encodedUPID + "/log?limit=-5",
			fmt.Sprintf("/api/nodes/pve/tasks/%s/log?limit=%d", encodedUPID, maxTaskLogLimit+1),
		}
		for _, p := range badPaths {
			req := httptest.NewRequest(http.MethodGet, p, nil)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("GET %s status = %d, want %d (body=%s)", p, rec.Code, http.StatusBadRequest, rec.Body.String())
			}
		}
	})

	t.Run("task status and log return 503 when controller is nil and map errors safely", func(t *testing.T) {
		const rawUPID = "UPID:pve:00001234:00005678:65789ABC:qmstart:100:user@pve!tok:"
		logger := slog.New(slog.NewTextHandler(io.Discard, nil))

		nilCtrlHandler := NewRouter(testStaticFS(), "0.1.0-test", nil, nil, true, logger)
		for _, p := range []string{
			"/api/nodes/pve/tasks/" + url.PathEscape(rawUPID) + "/status",
			"/api/nodes/pve/tasks/" + url.PathEscape(rawUPID) + "/log",
		} {
			req := httptest.NewRequest(http.MethodGet, p, nil)
			rec := httptest.NewRecorder()
			nilCtrlHandler.ServeHTTP(rec, req)
			if rec.Code != http.StatusServiceUnavailable {
				t.Fatalf("GET %s status = %d, want %d", p, rec.Code, http.StatusServiceUnavailable)
			}
		}

		errCtrl := &mockProxmoxController{
			tasksErr: errors.Join(proxmox.ErrUnreachable, errors.New("dial tcp 10.0.0.1:8006")),
			taskStatusFn: func(context.Context, string, string) (proxmox.TaskStatus, error) {
				return proxmox.TaskStatus{}, proxmox.ErrNotFound
			},
			taskLogFn: func(context.Context, string, string, int, int) ([]proxmox.TaskLogEntry, error) {
				return nil, nil
			},
		}
		errHandler := NewRouter(testStaticFS(), "0.1.0-test", nil, errCtrl, true, logger)

		reqTasks := httptest.NewRequest(http.MethodGet, "/api/tasks", nil)
		recTasks := httptest.NewRecorder()
		errHandler.ServeHTTP(recTasks, reqTasks)
		if recTasks.Code != http.StatusServiceUnavailable {
			t.Fatalf("GET /api/tasks error status = %d, want %d", recTasks.Code, http.StatusServiceUnavailable)
		}

		reqStatus := httptest.NewRequest(http.MethodGet, "/api/nodes/pve/tasks/"+url.PathEscape(rawUPID)+"/status", nil)
		recStatus := httptest.NewRecorder()
		errHandler.ServeHTTP(recStatus, reqStatus)
		if recStatus.Code != http.StatusNotFound {
			t.Fatalf("GET status not found = %d, want %d", recStatus.Code, http.StatusNotFound)
		}

		reqLog := httptest.NewRequest(http.MethodGet, "/api/nodes/pve/tasks/"+url.PathEscape(rawUPID)+"/log", nil)
		recLog := httptest.NewRecorder()
		errHandler.ServeHTTP(recLog, reqLog)
		if recLog.Code != http.StatusOK || strings.TrimSpace(recLog.Body.String()) != `{"lines":[]}` {
			t.Fatalf("GET empty log = %d body=%s, want 200 {\"lines\":[]}", recLog.Code, recLog.Body.String())
		}
	})
}
