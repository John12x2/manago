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
	mu                   sync.Mutex
	baseURL              string
	powerCalls           []powerCall
	powerFn              func(ctx context.Context, node string, guestType proxmox.GuestType, vmid int, action proxmox.PowerAction) (string, error)
	clusterTasks         []proxmox.ClusterTask
	tasksErr             error
	taskStatusFn         func(ctx context.Context, node, upid string) (proxmox.TaskStatus, error)
	taskLogFn            func(ctx context.Context, node, upid string, start, limit int) ([]proxmox.TaskLogEntry, error)
	guestStatusFn        func(ctx context.Context, node string, guestType proxmox.GuestType, vmid int) (proxmox.GuestStatus, error)
	guestConfigFn        func(ctx context.Context, node string, guestType proxmox.GuestType, vmid int) (proxmox.GuestConfig, error)
	guestRRDFn           func(ctx context.Context, node string, guestType proxmox.GuestType, vmid int, timeframe proxmox.RRDTimeframe) ([]proxmox.RRDPoint, error)
	qemuIfacesFn         func(ctx context.Context, node string, vmid int) ([]proxmox.NetworkInterface, error)
	lxcIfacesFn          func(ctx context.Context, node string, vmid int) ([]proxmox.NetworkInterface, error)
	snapshotsFn          func(ctx context.Context, node string, guestType proxmox.GuestType, vmid int) ([]proxmox.SnapshotInfo, error)
	createSnapshotFn     func(ctx context.Context, node string, guestType proxmox.GuestType, vmid int, params proxmox.CreateSnapshotParams) (string, error)
	rollbackSnapshotFn   func(ctx context.Context, node string, guestType proxmox.GuestType, vmid int, snapname string) (string, error)
	deleteSnapshotFn     func(ctx context.Context, node string, guestType proxmox.GuestType, vmid int, snapname string) (string, error)
	nodeBackupStoragesFn func(ctx context.Context, node string) ([]proxmox.StorageInfo, error)
	storageBackupsFn     func(ctx context.Context, node, storage string, vmid int) ([]proxmox.BackupContent, error)
	createBackupFn       func(ctx context.Context, node string, params proxmox.BackupParams) (string, error)
	snapshotWriteCalls   int
	backupWriteCalls     int
}

func (m *mockProxmoxController) BaseURL() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.baseURL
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

func (m *mockProxmoxController) GuestStatus(ctx context.Context, node string, guestType proxmox.GuestType, vmid int) (proxmox.GuestStatus, error) {
	m.mu.Lock()
	fn := m.guestStatusFn
	m.mu.Unlock()
	if fn != nil {
		return fn(ctx, node, guestType, vmid)
	}
	return proxmox.GuestStatus{VMID: vmid, Name: "guest", Status: "running"}, nil
}

func (m *mockProxmoxController) GuestConfig(ctx context.Context, node string, guestType proxmox.GuestType, vmid int) (proxmox.GuestConfig, error) {
	m.mu.Lock()
	fn := m.guestConfigFn
	m.mu.Unlock()
	if fn != nil {
		return fn(ctx, node, guestType, vmid)
	}
	return proxmox.GuestConfig{Name: "guest", Tags: []string{}, Disks: []proxmox.DiskSpec{}, NICs: []proxmox.NICSpec{}}, nil
}

func (m *mockProxmoxController) GuestRRDData(ctx context.Context, node string, guestType proxmox.GuestType, vmid int, timeframe proxmox.RRDTimeframe) ([]proxmox.RRDPoint, error) {
	m.mu.Lock()
	fn := m.guestRRDFn
	m.mu.Unlock()
	if fn != nil {
		return fn(ctx, node, guestType, vmid, timeframe)
	}
	return []proxmox.RRDPoint{}, nil
}

func (m *mockProxmoxController) QEMUAgentInterfaces(ctx context.Context, node string, vmid int) ([]proxmox.NetworkInterface, error) {
	m.mu.Lock()
	fn := m.qemuIfacesFn
	m.mu.Unlock()
	if fn != nil {
		return fn(ctx, node, vmid)
	}
	return []proxmox.NetworkInterface{}, nil
}

func (m *mockProxmoxController) LXCInterfaces(ctx context.Context, node string, vmid int) ([]proxmox.NetworkInterface, error) {
	m.mu.Lock()
	fn := m.lxcIfacesFn
	m.mu.Unlock()
	if fn != nil {
		return fn(ctx, node, vmid)
	}
	return []proxmox.NetworkInterface{}, nil
}

func (m *mockProxmoxController) PowerCallCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.powerCalls)
}

func (m *mockProxmoxController) Snapshots(ctx context.Context, node string, guestType proxmox.GuestType, vmid int) ([]proxmox.SnapshotInfo, error) {
	m.mu.Lock()
	fn := m.snapshotsFn
	m.mu.Unlock()
	if fn != nil {
		return fn(ctx, node, guestType, vmid)
	}
	return []proxmox.SnapshotInfo{}, nil
}

func (m *mockProxmoxController) CreateSnapshot(ctx context.Context, node string, guestType proxmox.GuestType, vmid int, params proxmox.CreateSnapshotParams) (string, error) {
	m.mu.Lock()
	m.snapshotWriteCalls++
	fn := m.createSnapshotFn
	m.mu.Unlock()
	if fn != nil {
		return fn(ctx, node, guestType, vmid, params)
	}
	return fmt.Sprintf("UPID:%s:00001234:00005678:65789ABC:qmsnapshot:%d:user@pve!tok:", node, vmid), nil
}

func (m *mockProxmoxController) RollbackSnapshot(ctx context.Context, node string, guestType proxmox.GuestType, vmid int, snapname string) (string, error) {
	m.mu.Lock()
	m.snapshotWriteCalls++
	fn := m.rollbackSnapshotFn
	m.mu.Unlock()
	if fn != nil {
		return fn(ctx, node, guestType, vmid, snapname)
	}
	return fmt.Sprintf("UPID:%s:00001234:00005678:65789ABC:qmrollback:%d:user@pve!tok:", node, vmid), nil
}

func (m *mockProxmoxController) DeleteSnapshot(ctx context.Context, node string, guestType proxmox.GuestType, vmid int, snapname string) (string, error) {
	m.mu.Lock()
	m.snapshotWriteCalls++
	fn := m.deleteSnapshotFn
	m.mu.Unlock()
	if fn != nil {
		return fn(ctx, node, guestType, vmid, snapname)
	}
	return fmt.Sprintf("UPID:%s:00001234:00005678:65789ABC:qmdelsnapshot:%d:user@pve!tok:", node, vmid), nil
}

func (m *mockProxmoxController) NodeBackupStorages(ctx context.Context, node string) ([]proxmox.StorageInfo, error) {
	m.mu.Lock()
	fn := m.nodeBackupStoragesFn
	m.mu.Unlock()
	if fn != nil {
		return fn(ctx, node)
	}
	return []proxmox.StorageInfo{}, nil
}

func (m *mockProxmoxController) StorageBackups(ctx context.Context, node, storage string, vmid int) ([]proxmox.BackupContent, error) {
	m.mu.Lock()
	fn := m.storageBackupsFn
	m.mu.Unlock()
	if fn != nil {
		return fn(ctx, node, storage, vmid)
	}
	return []proxmox.BackupContent{}, nil
}

func (m *mockProxmoxController) CreateBackup(ctx context.Context, node string, params proxmox.BackupParams) (string, error) {
	m.mu.Lock()
	m.backupWriteCalls++
	fn := m.createBackupFn
	m.mu.Unlock()
	if fn != nil {
		return fn(ctx, node, params)
	}
	return fmt.Sprintf("UPID:%s:00001234:00005678:65789ABC:vzdump:%d:user@pve!tok:", node, params.VMID), nil
}

func (m *mockProxmoxController) SnapshotWriteCallCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.snapshotWriteCalls
}

func (m *mockProxmoxController) BackupWriteCallCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.backupWriteCalls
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

	t.Run("GET /api/tasks filters by node and vmid before capping and validates query params", func(t *testing.T) {
		tasks := make([]proxmox.ClusterTask, 0, 60)
		// Add 55 newer tasks for other guests/nodes so un-filtered capping would drop older matches.
		for i := 0; i < 55; i++ {
			tasks = append(tasks, proxmox.ClusterTask{
				UPID:      fmt.Sprintf("UPID:pve2:1:1:%d:qmstart:200:user@pve:", i),
				Node:      "pve2",
				Type:      "qmstart",
				ID:        "200",
				User:      "user@pve",
				Status:    "OK",
				StartTime: int64(5000 + i),
				EndTime:   int64(5005 + i),
			})
		}
		tasks = append(tasks,
			proxmox.ClusterTask{
				UPID:      "UPID:pve:1:1:100:qmstart:100:user@pve:",
				Node:      "pve",
				Type:      "qmstart",
				ID:        "100",
				User:      "user@pve",
				Status:    "OK",
				StartTime: 1000,
				EndTime:   1005,
			},
			proxmox.ClusterTask{
				UPID:      "UPID:pve:1:1:101:qmstop:100:user@pve:",
				Node:      "pve",
				Type:      "qmstop",
				ID:        "100",
				User:      "user@pve",
				Status:    "OK",
				StartTime: 1200,
				EndTime:   1205,
			},
			proxmox.ClusterTask{
				UPID:      "UPID:pve2:1:1:102:qmstart:100:user@pve:",
				Node:      "pve2",
				Type:      "qmstart",
				ID:        "100",
				User:      "user@pve",
				Status:    "OK",
				StartTime: 1300,
				EndTime:   1305,
			},
		)

		ctrl := &mockProxmoxController{clusterTasks: tasks}
		logger := slog.New(slog.NewTextHandler(io.Discard, nil))
		handler := NewRouter(testStaticFS(), "0.1.0-test", nil, ctrl, true, logger)

		req := httptest.NewRequest(http.MethodGet, "/api/tasks?node=pve&vmid=100", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /api/tasks?node=pve&vmid=100 status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
		}
		var resp tasksResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode filtered tasks: %v", err)
		}
		if len(resp.Tasks) != 2 {
			t.Fatalf("len(tasks) = %d, want 2 (%+v)", len(resp.Tasks), resp.Tasks)
		}
		if resp.Tasks[0].StartTime != 1200 || resp.Tasks[1].StartTime != 1000 {
			t.Fatalf("unexpected task order/items: %+v", resp.Tasks)
		}

		// No matches returns non-nil empty tasks array.
		emptyReq := httptest.NewRequest(http.MethodGet, "/api/tasks?node=pve&vmid=999", nil)
		emptyRec := httptest.NewRecorder()
		handler.ServeHTTP(emptyRec, emptyReq)
		if emptyRec.Code != http.StatusOK || strings.TrimSpace(emptyRec.Body.String()) != `{"tasks":[]}` {
			t.Fatalf("GET empty filtered tasks = %d %s, want 200 {\"tasks\":[]}", emptyRec.Code, emptyRec.Body.String())
		}

		for _, badQuery := range []string{
			"/api/tasks?node=-bad",
			"/api/tasks?node=bad_node",
			"/api/tasks?vmid=0100",
			"/api/tasks?vmid=99",
			"/api/tasks?vmid=abc",
		} {
			badReq := httptest.NewRequest(http.MethodGet, badQuery, nil)
			badRec := httptest.NewRecorder()
			handler.ServeHTTP(badRec, badReq)
			if badRec.Code != http.StatusBadRequest {
				t.Fatalf("GET %s status = %d, want 400 (body=%s)", badQuery, badRec.Code, badRec.Body.String())
			}
		}
	})
}

func TestGuestDetailEndpoint(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	t.Run("QEMU running with agent IPs, DTO mapping, and sanitized proxmox_url", func(t *testing.T) {
		ctrl := &mockProxmoxController{
			baseURL: "https://root:secret@pve.lab.local:8006/some/path?token=xyz#frag",
			guestStatusFn: func(_ context.Context, node string, guestType proxmox.GuestType, vmid int) (proxmox.GuestStatus, error) {
				if node != "pve" || guestType != proxmox.GuestQEMU || vmid != 100 {
					t.Fatalf("unexpected GuestStatus args: %s %s %d", node, guestType, vmid)
				}
				return proxmox.GuestStatus{
					VMID:     100,
					Name:     "ubuntu-app",
					Status:   "running",
					CPU:      0.125,
					CPUs:     4,
					Mem:      2 << 30,
					MaxMem:   4 << 30,
					Disk:     10 << 30,
					MaxDisk:  32 << 30,
					Uptime:   3600,
					PID:      12345,
					Lock:     "",
					Tags:     "prod; web ",
					Template: 0,
					Agent:    1,
					NetIn:    1000,
					NetOut:   2000,
				}, nil
			},
			guestConfigFn: func(context.Context, string, proxmox.GuestType, int) (proxmox.GuestConfig, error) {
				return proxmox.GuestConfig{
					Name:         "ubuntu-app",
					Cores:        4,
					Sockets:      1,
					CPUType:      "host",
					MemoryMB:     4096,
					OSType:       "l26",
					BIOS:         "ovmf",
					Machine:      "q35",
					BootOrder:    "order=scsi0",
					OnBoot:       true,
					AgentEnabled: true,
					Features:     "nesting=1, keyctl=1",
					Description:  "App server",
					Tags:         []string{"prod", "web"},
					Disks: []proxmox.DiskSpec{
						{ID: "scsi0", Spec: "local-lvm:vm-100-disk-0", Storage: "local-lvm", Size: "32G"},
					},
					NICs: []proxmox.NICSpec{
						{ID: "net0", Bridge: "vmbr0", Model: "virtio", MAC: "AA:BB:CC:DD:EE:FF", VLAN: "20", Firewall: true},
						{ID: "net1", Bridge: "vmbr1", Model: "virtio", MAC: "AA:BB:CC:DD:EE:00", VLAN: ""},
					},
				}, nil
			},
			qemuIfacesFn: func(context.Context, string, int) ([]proxmox.NetworkInterface, error) {
				return []proxmox.NetworkInterface{
					{
						Name: "ens18",
						MAC:  "AA:BB:CC:DD:EE:FF",
						IPs: []proxmox.IPAddress{
							{Address: "192.168.10.50", Family: "ipv4", Prefix: 24},
						},
					},
				}, nil
			},
		}

		handler := NewRouter(testStaticFS(), "0.1.0-test", nil, ctrl, true, logger)
		req := httptest.NewRequest(http.MethodGet, "/api/nodes/pve/qemu/100/detail", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
		}
		assertSecurityHeaders(t, rec.Header())

		bodyStr := rec.Body.String()
		for _, leaked := range []string{"root", "secret", "token=xyz", "#frag", "/some/path"} {
			if strings.Contains(bodyStr, leaked) {
				t.Fatalf("response leaked %q: %s", leaked, bodyStr)
			}
		}

		var raw map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
			t.Fatalf("decode raw JSON: %v", err)
		}
		statusObj := raw["status"].(map[string]any)
		if agentBool, ok := statusObj["agent"].(bool); !ok || !agentBool {
			t.Fatalf("expected status.agent boolean true, got %#v", statusObj["agent"])
		}
		cfgObj := raw["config"].(map[string]any)
		featuresArr, ok := cfgObj["features"].([]any)
		if !ok || len(featuresArr) != 2 || featuresArr[0] != "nesting=1" || featuresArr[1] != "keyctl=1" {
			t.Fatalf("expected config.features string array, got %#v", cfgObj["features"])
		}
		nicsArr := cfgObj["nics"].([]any)
		if vlanNum, ok := nicsArr[0].(map[string]any)["vlan"].(float64); !ok || vlanNum != 20 {
			t.Fatalf("expected nic[0].vlan numeric 20, got %#v", nicsArr[0].(map[string]any)["vlan"])
		}
		if vlanNum1, ok := nicsArr[1].(map[string]any)["vlan"].(float64); !ok || vlanNum1 != 0 {
			t.Fatalf("expected nic[1].vlan numeric 0, got %#v", nicsArr[1].(map[string]any)["vlan"])
		}

		var resp guestDetailResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode typed detail response: %v", err)
		}
		if resp.Node != "pve" || resp.Type != "qemu" || resp.VMID != 100 {
			t.Fatalf("unexpected top-level identity: %+v", resp)
		}
		if resp.IPStatus != "ok" || resp.IPHint != "" {
			t.Fatalf("unexpected ip_status/hint: %q / %q", resp.IPStatus, resp.IPHint)
		}
		if len(resp.Interfaces) != 1 || resp.Interfaces[0].IPs[0].Address != "192.168.10.50" {
			t.Fatalf("unexpected interfaces: %+v", resp.Interfaces)
		}
		if resp.ProxmoxURL != "https://pve.lab.local:8006/#v1:0:=qemu%2F100" {
			t.Fatalf("proxmox_url = %q, want %q", resp.ProxmoxURL, "https://pve.lab.local:8006/#v1:0:=qemu%2F100")
		}
	})

	t.Run("QEMU running without agent returns 200 agent_unavailable with hint", func(t *testing.T) {
		ctrl := &mockProxmoxController{
			guestStatusFn: func(context.Context, string, proxmox.GuestType, int) (proxmox.GuestStatus, error) {
				return proxmox.GuestStatus{VMID: 100, Status: "running"}, nil
			},
			qemuIfacesFn: func(context.Context, string, int) ([]proxmox.NetworkInterface, error) {
				return nil, fmt.Errorf("%w: QEMU guest agent is not running", proxmox.ErrUpstream)
			},
		}
		handler := NewRouter(testStaticFS(), "0.1.0-test", nil, ctrl, true, logger)
		req := httptest.NewRequest(http.MethodGet, "/api/nodes/pve/qemu/100/detail", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
		var resp guestDetailResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode response: %v", err)
		}
		if resp.IPStatus != "agent_unavailable" || resp.IPHint == "" {
			t.Fatalf("got ip_status=%q ip_hint=%q, want agent_unavailable + hint", resp.IPStatus, resp.IPHint)
		}
		if resp.Interfaces == nil || len(resp.Interfaces) != 0 {
			t.Fatalf("expected non-nil empty interfaces, got %#v", resp.Interfaces)
		}
	})

	t.Run("QEMU running with 403 on agent returns 200 permission_denied with hint", func(t *testing.T) {
		ctrl := &mockProxmoxController{
			guestStatusFn: func(context.Context, string, proxmox.GuestType, int) (proxmox.GuestStatus, error) {
				return proxmox.GuestStatus{VMID: 100, Status: "running"}, nil
			},
			qemuIfacesFn: func(context.Context, string, int) ([]proxmox.NetworkInterface, error) {
				return nil, proxmox.ErrForbidden
			},
		}
		handler := NewRouter(testStaticFS(), "0.1.0-test", nil, ctrl, true, logger)
		req := httptest.NewRequest(http.MethodGet, "/api/nodes/pve/qemu/100/detail", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
		var resp guestDetailResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode response: %v", err)
		}
		if resp.IPStatus != "permission_denied" || !strings.Contains(resp.IPHint, "VM.Monitor") {
			t.Fatalf("got ip_status=%q ip_hint=%q, want permission_denied + VM.Monitor hint", resp.IPStatus, resp.IPHint)
		}
	})

	t.Run("QEMU stopped returns 200 stopped without calling guest agent", func(t *testing.T) {
		agentCalled := false
		ctrl := &mockProxmoxController{
			guestStatusFn: func(context.Context, string, proxmox.GuestType, int) (proxmox.GuestStatus, error) {
				return proxmox.GuestStatus{VMID: 100, Status: "stopped"}, nil
			},
			qemuIfacesFn: func(context.Context, string, int) ([]proxmox.NetworkInterface, error) {
				agentCalled = true
				return nil, nil
			},
		}
		handler := NewRouter(testStaticFS(), "0.1.0-test", nil, ctrl, true, logger)
		req := httptest.NewRequest(http.MethodGet, "/api/nodes/pve/qemu/100/detail", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
		if agentCalled {
			t.Fatal("QEMUAgentInterfaces should not be called when VM is stopped")
		}
		var resp guestDetailResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode response: %v", err)
		}
		if resp.IPStatus != "stopped" || resp.IPHint == "" {
			t.Fatalf("got ip_status=%q ip_hint=%q, want stopped + hint", resp.IPStatus, resp.IPHint)
		}
	})

	t.Run("LXC running returns runtime interfaces", func(t *testing.T) {
		ctrl := &mockProxmoxController{
			guestStatusFn: func(context.Context, string, proxmox.GuestType, int) (proxmox.GuestStatus, error) {
				return proxmox.GuestStatus{VMID: 200, Status: "running"}, nil
			},
			lxcIfacesFn: func(context.Context, string, int) ([]proxmox.NetworkInterface, error) {
				return []proxmox.NetworkInterface{
					{
						Name: "eth0",
						MAC:  "BC:24:11:22:33:44",
						IPs: []proxmox.IPAddress{
							{Address: "10.0.0.200", Family: "ipv4", Prefix: 24},
						},
					},
				}, nil
			},
		}
		handler := NewRouter(testStaticFS(), "0.1.0-test", nil, ctrl, true, logger)
		req := httptest.NewRequest(http.MethodGet, "/api/nodes/pve/lxc/200/detail", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
		var resp guestDetailResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode response: %v", err)
		}
		if resp.IPStatus != "ok" || len(resp.Interfaces) != 1 || resp.Interfaces[0].IPs[0].Address != "10.0.0.200" {
			t.Fatalf("unexpected LXC running response: %+v", resp)
		}
	})

	t.Run("LXC stopped with static IP returns ok and static hint", func(t *testing.T) {
		ctrl := &mockProxmoxController{
			guestStatusFn: func(context.Context, string, proxmox.GuestType, int) (proxmox.GuestStatus, error) {
				return proxmox.GuestStatus{VMID: 200, Status: "stopped"}, nil
			},
			guestConfigFn: func(context.Context, string, proxmox.GuestType, int) (proxmox.GuestConfig, error) {
				return proxmox.GuestConfig{
					Name:         "pihole",
					Unprivileged: true,
					NICs: []proxmox.NICSpec{
						{ID: "net0", Name: "eth0", MAC: "BC:24:11:22:33:44", IP: "192.168.1.53/24", IP6: "fd00::53/64"},
						{ID: "net1", Name: "lo", IP: "127.0.0.1/8"},
					},
				}, nil
			},
		}
		handler := NewRouter(testStaticFS(), "0.1.0-test", nil, ctrl, true, logger)
		req := httptest.NewRequest(http.MethodGet, "/api/nodes/pve/lxc/200/detail", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
		var resp guestDetailResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode response: %v", err)
		}
		if resp.IPStatus != "ok" || !strings.Contains(resp.IPHint, "static IP") {
			t.Fatalf("got ip_status=%q ip_hint=%q, want ok + static IP hint", resp.IPStatus, resp.IPHint)
		}
		if len(resp.Interfaces) != 1 || resp.Interfaces[0].Name != "eth0" || len(resp.Interfaces[0].IPs) != 2 {
			t.Fatalf("unexpected static LXC interfaces: %+v", resp.Interfaces)
		}
	})

	t.Run("LXC stopped with DHCP returns dhcp_stopped", func(t *testing.T) {
		ctrl := &mockProxmoxController{
			guestStatusFn: func(context.Context, string, proxmox.GuestType, int) (proxmox.GuestStatus, error) {
				return proxmox.GuestStatus{VMID: 201, Status: "stopped"}, nil
			},
			guestConfigFn: func(context.Context, string, proxmox.GuestType, int) (proxmox.GuestConfig, error) {
				return proxmox.GuestConfig{
					Name: "dhcp-ct",
					NICs: []proxmox.NICSpec{
						{ID: "net0", Name: "eth0", IP: "dhcp"},
					},
				}, nil
			},
		}
		handler := NewRouter(testStaticFS(), "0.1.0-test", nil, ctrl, true, logger)
		req := httptest.NewRequest(http.MethodGet, "/api/nodes/pve/lxc/201/detail", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
		var resp guestDetailResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode response: %v", err)
		}
		if resp.IPStatus != "dhcp_stopped" || !strings.Contains(resp.IPHint, "DHCP") {
			t.Fatalf("got ip_status=%q ip_hint=%q, want dhcp_stopped + DHCP hint", resp.IPStatus, resp.IPHint)
		}
	})

	t.Run("validation and error mapping", func(t *testing.T) {
		ctrl := &mockProxmoxController{}
		handler := NewRouter(testStaticFS(), "0.1.0-test", nil, ctrl, true, logger)

		for _, badPath := range []string{
			"/api/nodes/-bad/qemu/100/detail",
			"/api/nodes/pve/openvz/100/detail",
			"/api/nodes/pve/qemu/0100/detail",
			"/api/nodes/pve/qemu/99/detail",
		} {
			req := httptest.NewRequest(http.MethodGet, badPath, nil)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("GET %s status = %d, want 400", badPath, rec.Code)
			}
		}

		nilHandler := NewRouter(testStaticFS(), "0.1.0-test", nil, nil, true, logger)
		nilReq := httptest.NewRequest(http.MethodGet, "/api/nodes/pve/qemu/100/detail", nil)
		nilRec := httptest.NewRecorder()
		nilHandler.ServeHTTP(nilRec, nilReq)
		if nilRec.Code != http.StatusServiceUnavailable {
			t.Fatalf("nil controller status = %d, want 503", nilRec.Code)
		}

		notFoundCtrl := &mockProxmoxController{
			guestStatusFn: func(context.Context, string, proxmox.GuestType, int) (proxmox.GuestStatus, error) {
				return proxmox.GuestStatus{}, proxmox.ErrNotFound
			},
		}
		nfRec := httptest.NewRecorder()
		NewRouter(testStaticFS(), "0.1.0-test", nil, notFoundCtrl, true, logger).ServeHTTP(nfRec, httptest.NewRequest(http.MethodGet, "/api/nodes/pve/qemu/100/detail", nil))
		if nfRec.Code != http.StatusNotFound {
			t.Fatalf("404 error mapping status = %d, want 404", nfRec.Code)
		}

		upstreamCtrl := &mockProxmoxController{
			guestConfigFn: func(context.Context, string, proxmox.GuestType, int) (proxmox.GuestConfig, error) {
				return proxmox.GuestConfig{}, fmt.Errorf("%w: PVEAPIToken=secret-body", proxmox.ErrUpstream)
			},
		}
		upRec := httptest.NewRecorder()
		NewRouter(testStaticFS(), "0.1.0-test", nil, upstreamCtrl, true, logger).ServeHTTP(upRec, httptest.NewRequest(http.MethodGet, "/api/nodes/pve/qemu/100/detail", nil))
		if upRec.Code != http.StatusBadGateway {
			t.Fatalf("502 error mapping status = %d, want 502", upRec.Code)
		}
		if strings.Contains(upRec.Body.String(), "secret-body") {
			t.Fatalf("error response leaked raw upstream body: %s", upRec.Body.String())
		}
	})
}

func TestGuestRRDEndpoint(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	t.Run("defaults to hour, supports day, and preserves nil gaps", func(t *testing.T) {
		var gotTimeframes []proxmox.RRDTimeframe
		cpuVal := 0.25
		memVal := 1024.0
		ctrl := &mockProxmoxController{
			guestRRDFn: func(_ context.Context, node string, guestType proxmox.GuestType, vmid int, tf proxmox.RRDTimeframe) ([]proxmox.RRDPoint, error) {
				if node != "pve" || guestType != proxmox.GuestQEMU || vmid != 100 {
					t.Fatalf("unexpected GuestRRDData args: %s %s %d", node, guestType, vmid)
				}
				gotTimeframes = append(gotTimeframes, tf)
				return []proxmox.RRDPoint{
					{Time: 1700000000, CPU: &cpuVal, Mem: &memVal},
					{Time: 1700000060, CPU: nil, Mem: nil},
				}, nil
			},
		}

		handler := NewRouter(testStaticFS(), "0.1.0-test", nil, ctrl, true, logger)

		// Default (omitted timeframe -> hour)
		reqDefault := httptest.NewRequest(http.MethodGet, "/api/nodes/pve/qemu/100/rrddata", nil)
		recDefault := httptest.NewRecorder()
		handler.ServeHTTP(recDefault, reqDefault)
		if recDefault.Code != http.StatusOK {
			t.Fatalf("default rrddata status = %d, want 200 (body=%s)", recDefault.Code, recDefault.Body.String())
		}
		var respDefault guestRRDResponse
		if err := json.Unmarshal(recDefault.Body.Bytes(), &respDefault); err != nil {
			t.Fatalf("decode default rrddata: %v", err)
		}
		if respDefault.Timeframe != "hour" || len(respDefault.Points) != 2 {
			t.Fatalf("unexpected default rrddata response: %+v", respDefault)
		}
		if respDefault.Points[0].CPU == nil || *respDefault.Points[0].CPU != 0.25 || respDefault.Points[1].CPU != nil || respDefault.Points[1].Mem != nil {
			t.Fatalf("nil gaps not preserved: %+v", respDefault.Points)
		}

		// Explicit timeframe=hour and timeframe=day
		for _, tf := range []string{"hour", "day"} {
			req := httptest.NewRequest(http.MethodGet, "/api/nodes/pve/qemu/100/rrddata?timeframe="+tf, nil)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("timeframe=%s status = %d, want 200", tf, rec.Code)
			}
			var resp guestRRDResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
				t.Fatalf("decode timeframe=%s: %v", tf, err)
			}
			if resp.Timeframe != tf {
				t.Fatalf("resp.Timeframe = %q, want %q", resp.Timeframe, tf)
			}
		}

		if len(gotTimeframes) != 3 || gotTimeframes[0] != proxmox.TimeframeHour || gotTimeframes[1] != proxmox.TimeframeHour || gotTimeframes[2] != proxmox.TimeframeDay {
			t.Fatalf("unexpected GuestRRDData timeframes called: %+v", gotTimeframes)
		}
	})

	t.Run("invalid timeframe and path params return 400", func(t *testing.T) {
		ctrl := &mockProxmoxController{}
		handler := NewRouter(testStaticFS(), "0.1.0-test", nil, ctrl, true, logger)

		for _, badURL := range []string{
			"/api/nodes/pve/qemu/100/rrddata?timeframe=week",
			"/api/nodes/pve/qemu/100/rrddata?timeframe=year",
			"/api/nodes/-bad/qemu/100/rrddata?timeframe=hour",
			"/api/nodes/pve/bad/100/rrddata?timeframe=hour",
			"/api/nodes/pve/qemu/0100/rrddata?timeframe=hour",
		} {
			req := httptest.NewRequest(http.MethodGet, badURL, nil)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("GET %s status = %d, want 400", badURL, rec.Code)
			}
		}
	})
}

func TestSnapshotsEndpoints(t *testing.T) {
	t.Run("GET /snapshots normalizes vmstate/current, sorts chronologically with current last", func(t *testing.T) {
		logger := slog.New(slog.NewTextHandler(io.Discard, nil))
		ctrl := &mockProxmoxController{
			snapshotsFn: func(_ context.Context, node string, guestType proxmox.GuestType, vmid int) ([]proxmox.SnapshotInfo, error) {
				if node != "pve" || guestType != proxmox.GuestQEMU || vmid != 100 {
					t.Fatalf("unexpected Snapshots args: %s %s %d", node, guestType, vmid)
				}
				return []proxmox.SnapshotInfo{
					{Name: "current", Description: "You are here!", Parent: "snap_b", SnapTime: 0, VMState: 0},
					{Name: "snap_b", Description: "Second", Parent: "snap_a", SnapTime: 2000, VMState: 1},
					{Name: "snap_a_2", Description: "Tie B", Parent: "", SnapTime: 1000, VMState: 0},
					{Name: "snap_a_1", Description: "Tie A", Parent: "", SnapTime: 1000, VMState: 1},
				}, nil
			},
		}

		handler := NewRouter(testStaticFS(), "0.1.0-test", nil, ctrl, true, logger)
		req := httptest.NewRequest(http.MethodGet, "/api/nodes/pve/qemu/100/snapshots", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("GET /snapshots status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
		}
		assertSecurityHeaders(t, rec.Header())

		var resp snapshotsListResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode /snapshots: %v", err)
		}
		if len(resp.Snapshots) != 4 {
			t.Fatalf("len(snapshots) = %d, want 4", len(resp.Snapshots))
		}
		wantOrder := []string{"snap_a_1", "snap_a_2", "snap_b", "current"}
		for i, wantName := range wantOrder {
			if resp.Snapshots[i].Name != wantName {
				t.Fatalf("snapshots[%d].name = %q, want %q (all=%+v)", i, resp.Snapshots[i].Name, wantName, resp.Snapshots)
			}
		}
		if !resp.Snapshots[0].VMState || resp.Snapshots[0].Current {
			t.Fatalf("unexpected snapshots[0] flags: %+v", resp.Snapshots[0])
		}
		if resp.Snapshots[1].VMState || resp.Snapshots[1].Current {
			t.Fatalf("unexpected snapshots[1] flags: %+v", resp.Snapshots[1])
		}
		if !resp.Snapshots[3].Current || resp.Snapshots[3].VMState {
			t.Fatalf("expected current snapshot last with current=true, vmstate=false: %+v", resp.Snapshots[3])
		}
	})

	t.Run("GET /snapshots returns empty slice, handles invalid paths and nil controller", func(t *testing.T) {
		logger := slog.New(slog.NewTextHandler(io.Discard, nil))
		ctrl := &mockProxmoxController{}
		handler := NewRouter(testStaticFS(), "0.1.0-test", nil, ctrl, true, logger)

		emptyReq := httptest.NewRequest(http.MethodGet, "/api/nodes/pve/lxc/200/snapshots", nil)
		emptyRec := httptest.NewRecorder()
		handler.ServeHTTP(emptyRec, emptyReq)
		if emptyRec.Code != http.StatusOK || strings.TrimSpace(emptyRec.Body.String()) != `{"snapshots":[]}` {
			t.Fatalf("empty snapshots = %d %s, want 200 {\"snapshots\":[]}", emptyRec.Code, emptyRec.Body.String())
		}

		for _, badPath := range []string{
			"/api/nodes/-bad/qemu/100/snapshots",
			"/api/nodes/pve/openvz/100/snapshots",
			"/api/nodes/pve/qemu/0100/snapshots",
			"/api/nodes/pve/qemu/99/snapshots",
		} {
			req := httptest.NewRequest(http.MethodGet, badPath, nil)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("GET %s status = %d, want 400", badPath, rec.Code)
			}
		}

		nilHandler := NewRouter(testStaticFS(), "0.1.0-test", nil, nil, true, logger)
		nilRec := httptest.NewRecorder()
		nilHandler.ServeHTTP(nilRec, httptest.NewRequest(http.MethodGet, "/api/nodes/pve/qemu/100/snapshots", nil))
		if nilRec.Code != http.StatusServiceUnavailable {
			t.Fatalf("nil controller status = %d, want 503", nilRec.Code)
		}
	})

	t.Run("POST /snapshots returns 202 for QEMU (vmstate=true) and forces vmstate=false for LXC", func(t *testing.T) {
		const testUPID = "UPID:pve:00001234:00005678:65789ABC:qmsnapshot:100:user@pve!tok:"
		var logBuf bytes.Buffer
		logger := slog.New(slog.NewTextHandler(&logBuf, nil))

		var gotParams []proxmox.CreateSnapshotParams
		var gotTypes []proxmox.GuestType
		ctrl := &mockProxmoxController{
			createSnapshotFn: func(_ context.Context, _ string, guestType proxmox.GuestType, _ int, params proxmox.CreateSnapshotParams) (string, error) {
				gotTypes = append(gotTypes, guestType)
				gotParams = append(gotParams, params)
				return testUPID, nil
			},
		}

		handler := NewRouter(testStaticFS(), "0.1.0-test", nil, ctrl, false, logger)

		// QEMU with vmstate: true
		qemuReq := httptest.NewRequest(http.MethodPost, "/api/nodes/pve/qemu/100/snapshots", strings.NewReader(`{"name":"pre_upgrade","description":"Before apt upgrade","vmstate":true}`))
		qemuRec := httptest.NewRecorder()
		handler.ServeHTTP(qemuRec, qemuReq)

		if qemuRec.Code != http.StatusAccepted {
			t.Fatalf("POST QEMU snapshot status = %d, want 202 (body=%s)", qemuRec.Code, qemuRec.Body.String())
		}
		var qemuResp snapshotTaskResponse
		if err := json.Unmarshal(qemuRec.Body.Bytes(), &qemuResp); err != nil {
			t.Fatalf("decode QEMU snapshot response: %v", err)
		}
		if qemuResp.UPID != testUPID || qemuResp.Node != "pve" || qemuResp.Type != "qemu" || qemuResp.VMID != 100 || qemuResp.Action != "snapshot_create" || qemuResp.Snapshot != "pre_upgrade" {
			t.Fatalf("unexpected QEMU snapshot response: %+v", qemuResp)
		}

		// LXC with vmstate: true -> must force vmstate=false
		lxcReq := httptest.NewRequest(http.MethodPost, "/api/nodes/pve/lxc/200/snapshots", strings.NewReader(`{"name":"lxc_snap","description":"ct backup","vmstate":true}`))
		lxcRec := httptest.NewRecorder()
		handler.ServeHTTP(lxcRec, lxcReq)

		if lxcRec.Code != http.StatusAccepted {
			t.Fatalf("POST LXC snapshot status = %d, want 202 (body=%s)", lxcRec.Code, lxcRec.Body.String())
		}

		if len(gotParams) != 2 {
			t.Fatalf("CreateSnapshot calls = %d, want 2", len(gotParams))
		}
		if gotTypes[0] != proxmox.GuestQEMU || !gotParams[0].VMState {
			t.Fatalf("expected QEMU call with VMState=true, got type=%s params=%+v", gotTypes[0], gotParams[0])
		}
		if gotTypes[1] != proxmox.GuestLXC || gotParams[1].VMState {
			t.Fatalf("expected LXC call with VMState=false, got type=%s params=%+v", gotTypes[1], gotParams[1])
		}

		logs := logBuf.String()
		if !strings.Contains(logs, "msg=audit") || !strings.Contains(logs, "action=snapshot_create") || !strings.Contains(logs, "result=accepted") {
			t.Fatalf("expected audit log for snapshot_create, got: %s", logs)
		}
	})

	t.Run("POST /snapshots validation errors return 400 and read-only returns 403", func(t *testing.T) {
		var logBuf bytes.Buffer
		logger := slog.New(slog.NewTextHandler(&logBuf, nil))
		ctrl := &mockProxmoxController{}

		rwHandler := NewRouter(testStaticFS(), "0.1.0-test", nil, ctrl, false, logger)
		longDesc := strings.Repeat("a", 513)

		cases := []struct {
			name string
			path string
			body string
		}{
			{name: "empty name", path: "/api/nodes/pve/qemu/100/snapshots", body: `{"name":""}`},
			{name: "reserved current", path: "/api/nodes/pve/qemu/100/snapshots", body: `{"name":"current"}`},
			{name: "reserved CURRENT case-insensitive", path: "/api/nodes/pve/qemu/100/snapshots", body: `{"name":"CURRENT"}`},
			{name: "starts with digit", path: "/api/nodes/pve/qemu/100/snapshots", body: `{"name":"1snap"}`},
			{name: "invalid char", path: "/api/nodes/pve/qemu/100/snapshots", body: `{"name":"bad.snap"}`},
			{name: "too long name", path: "/api/nodes/pve/qemu/100/snapshots", body: fmt.Sprintf(`{"name":"%s"}`, strings.Repeat("a", 41))},
			{name: "description >512 bytes", path: "/api/nodes/pve/qemu/100/snapshots", body: fmt.Sprintf(`{"name":"valid","description":"%s"}`, longDesc)},
			{name: "description with NUL byte", path: "/api/nodes/pve/qemu/100/snapshots", body: `{"name":"valid","description":"bad\u0000desc"}`},
			{name: "unknown JSON field", path: "/api/nodes/pve/qemu/100/snapshots", body: `{"name":"valid","extra":1}`},
			{name: "invalid JSON syntax", path: "/api/nodes/pve/qemu/100/snapshots", body: `{bad`},
			{name: "invalid path vmid", path: "/api/nodes/pve/qemu/99/snapshots", body: `{"name":"valid"}`},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				req := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.body))
				rec := httptest.NewRecorder()
				rwHandler.ServeHTTP(rec, req)
				if rec.Code != http.StatusBadRequest {
					t.Fatalf("%s: status = %d, want 400 (body=%s)", tc.name, rec.Code, rec.Body.String())
				}
			})
		}
		if ctrl.SnapshotWriteCallCount() != 0 {
			t.Fatalf("controller called %d times on invalid snapshot create, want 0", ctrl.SnapshotWriteCallCount())
		}

		// Read-only mode blocks with 403
		roHandler := NewRouter(testStaticFS(), "0.1.0-test", nil, ctrl, true, logger)
		roReq := httptest.NewRequest(http.MethodPost, "/api/nodes/pve/qemu/100/snapshots", strings.NewReader(`{"name":"valid_snap"}`))
		roRec := httptest.NewRecorder()
		roHandler.ServeHTTP(roRec, roReq)
		if roRec.Code != http.StatusForbidden {
			t.Fatalf("read-only POST /snapshots status = %d, want 403", roRec.Code)
		}
		if ctrl.SnapshotWriteCallCount() != 0 {
			t.Fatalf("controller called %d times in read-only mode, want 0", ctrl.SnapshotWriteCallCount())
		}
		if !strings.Contains(logBuf.String(), "result=blocked_read_only") {
			t.Fatalf("expected blocked_read_only audit log, got: %s", logBuf.String())
		}
	})

	t.Run("POST /snapshots/{snapname}/rollback and DELETE /snapshots/{snapname}", func(t *testing.T) {
		const rollbackUPID = "UPID:pve:00001234:00005678:65789ABC:qmrollback:100:user@pve!tok:"
		const deleteUPID = "UPID:pve:00001234:00005678:65789ABC:qmdelsnapshot:100:user@pve!tok:"

		var logBuf bytes.Buffer
		logger := slog.New(slog.NewTextHandler(&logBuf, nil))
		ctrl := &mockProxmoxController{
			rollbackSnapshotFn: func(_ context.Context, node string, guestType proxmox.GuestType, vmid int, snapname string) (string, error) {
				if node != "pve" || guestType != proxmox.GuestQEMU || vmid != 100 || snapname != "snap-1" {
					t.Fatalf("unexpected RollbackSnapshot args: %s %s %d %s", node, guestType, vmid, snapname)
				}
				return rollbackUPID, nil
			},
			deleteSnapshotFn: func(_ context.Context, node string, guestType proxmox.GuestType, vmid int, snapname string) (string, error) {
				if node != "pve" || guestType != proxmox.GuestLXC || vmid != 200 || snapname != "snap_2" {
					t.Fatalf("unexpected DeleteSnapshot args: %s %s %d %s", node, guestType, vmid, snapname)
				}
				return deleteUPID, nil
			},
		}

		rwHandler := NewRouter(testStaticFS(), "0.1.0-test", nil, ctrl, false, logger)

		// Rollback 202
		rbReq := httptest.NewRequest(http.MethodPost, "/api/nodes/pve/qemu/100/snapshots/snap-1/rollback", nil)
		rbRec := httptest.NewRecorder()
		rwHandler.ServeHTTP(rbRec, rbReq)
		if rbRec.Code != http.StatusAccepted {
			t.Fatalf("POST rollback status = %d, want 202 (body=%s)", rbRec.Code, rbRec.Body.String())
		}
		var rbResp snapshotTaskResponse
		if err := json.Unmarshal(rbRec.Body.Bytes(), &rbResp); err != nil {
			t.Fatalf("decode rollback response: %v", err)
		}
		if rbResp.UPID != rollbackUPID || rbResp.Action != "snapshot_rollback" || rbResp.Snapshot != "snap-1" || rbResp.VMID != 100 {
			t.Fatalf("unexpected rollback response: %+v", rbResp)
		}

		// Delete 202
		delReq := httptest.NewRequest(http.MethodDelete, "/api/nodes/pve/lxc/200/snapshots/snap_2", nil)
		delRec := httptest.NewRecorder()
		rwHandler.ServeHTTP(delRec, delReq)
		if delRec.Code != http.StatusAccepted {
			t.Fatalf("DELETE snapshot status = %d, want 202 (body=%s)", delRec.Code, delRec.Body.String())
		}
		var delResp snapshotTaskResponse
		if err := json.Unmarshal(delRec.Body.Bytes(), &delResp); err != nil {
			t.Fatalf("decode delete response: %v", err)
		}
		if delResp.UPID != deleteUPID || delResp.Action != "snapshot_delete" || delResp.Snapshot != "snap_2" || delResp.VMID != 200 || delResp.Type != "lxc" {
			t.Fatalf("unexpected delete response: %+v", delResp)
		}

		// Reject invalid names & "current" (400)
		badCalls := []struct {
			method string
			path   string
		}{
			{http.MethodPost, "/api/nodes/pve/qemu/100/snapshots/current/rollback"},
			{http.MethodPost, "/api/nodes/pve/qemu/100/snapshots/CURRENT/rollback"},
			{http.MethodPost, "/api/nodes/pve/qemu/100/snapshots/1invalid/rollback"},
			{http.MethodPost, "/api/nodes/pve/qemu/100/snapshots/bad.name/rollback"},
			{http.MethodPost, "/api/nodes/-bad/qemu/100/snapshots/valid/rollback"},
			{http.MethodDelete, "/api/nodes/pve/qemu/100/snapshots/current"},
			{http.MethodDelete, "/api/nodes/pve/qemu/100/snapshots/Current"},
			{http.MethodDelete, "/api/nodes/pve/qemu/100/snapshots/1invalid"},
			{http.MethodDelete, "/api/nodes/pve/qemu/100/snapshots/bad%20name"},
			{http.MethodDelete, "/api/nodes/pve/qemu/99/snapshots/valid"},
		}
		beforeCalls := ctrl.SnapshotWriteCallCount()
		for _, bc := range badCalls {
			req := httptest.NewRequest(bc.method, bc.path, nil)
			rec := httptest.NewRecorder()
			rwHandler.ServeHTTP(rec, req)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("%s %s status = %d, want 400 (body=%s)", bc.method, bc.path, rec.Code, rec.Body.String())
			}
		}
		if ctrl.SnapshotWriteCallCount() != beforeCalls {
			t.Fatalf("controller called on invalid rollback/delete requests")
		}

		// Read-only blocks both rollback & delete with 403
		roHandler := NewRouter(testStaticFS(), "0.1.0-test", nil, ctrl, true, logger)
		for _, tc := range []struct {
			method string
			path   string
		}{
			{http.MethodPost, "/api/nodes/pve/qemu/100/snapshots/snap-1/rollback"},
			{http.MethodDelete, "/api/nodes/pve/qemu/100/snapshots/snap-1"},
		} {
			req := httptest.NewRequest(tc.method, tc.path, nil)
			rec := httptest.NewRecorder()
			roHandler.ServeHTTP(rec, req)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("read-only %s %s status = %d, want 403", tc.method, tc.path, rec.Code)
			}
		}
		if ctrl.SnapshotWriteCallCount() != beforeCalls {
			t.Fatalf("controller called in read-only mode")
		}

		// Nil controller returns 503
		nilHandler := NewRouter(testStaticFS(), "0.1.0-test", nil, nil, false, logger)
		for _, tc := range []struct {
			method string
			path   string
		}{
			{http.MethodPost, "/api/nodes/pve/qemu/100/snapshots/snap-1/rollback"},
			{http.MethodDelete, "/api/nodes/pve/qemu/100/snapshots/snap-1"},
		} {
			req := httptest.NewRequest(tc.method, tc.path, nil)
			rec := httptest.NewRecorder()
			nilHandler.ServeHTTP(rec, req)
			if rec.Code != http.StatusServiceUnavailable {
				t.Fatalf("nil controller %s %s status = %d, want 503", tc.method, tc.path, rec.Code)
			}
		}
	})
}

func TestBackupsEndpoints(t *testing.T) {
	t.Run("GET /backups lists storages sorted, skips inactive, aggregates newest-first, and captures partial warnings", func(t *testing.T) {
		logger := slog.New(slog.NewTextHandler(io.Discard, nil))
		var queriedStorages []string
		ctrl := &mockProxmoxController{
			nodeBackupStoragesFn: func(_ context.Context, node string) ([]proxmox.StorageInfo, error) {
				if node != "pve" {
					t.Fatalf("unexpected node: %s", node)
				}
				return []proxmox.StorageInfo{
					{Storage: "pbs-offsite", Type: "pbs", Avail: 500, Used: 100, Total: 600, Active: 1, Enabled: 1},
					{Storage: "archive-offline", Type: "nfs", Avail: 0, Used: 0, Total: 0, Active: 0, Enabled: 1},
					{Storage: "disabled-store", Type: "dir", Avail: 100, Used: 0, Total: 100, Active: 1, Enabled: 0},
					{Storage: "local", Type: "dir", Avail: 200, Used: 50, Total: 250, Active: 1, Enabled: 1},
				}, nil
			},
			storageBackupsFn: func(_ context.Context, node, storage string, vmid int) ([]proxmox.BackupContent, error) {
				queriedStorages = append(queriedStorages, storage)
				if node != "pve" || vmid != 100 {
					t.Fatalf("unexpected StorageBackups args: %s %d", node, vmid)
				}
				switch storage {
				case "local":
					return []proxmox.BackupContent{
						{VolID: "local:backup/vzdump-qemu-100-old.vma.zst", Format: "vma.zst", Size: 1000, CTime: 1700000100, VMID: 100, Notes: "older", Protected: 0},
						{VolID: "local:backup/vzdump-qemu-100-new.vma.zst", Format: "vma.zst", Size: 1200, CTime: 1700000300, VMID: 100, Notes: "newest", Protected: 1},
					}, nil
				case "pbs-offsite":
					return nil, fmt.Errorf("%w: PVEAPIToken=secret-token-leak", proxmox.ErrUnreachable)
				default:
					t.Fatalf("unexpected StorageBackups query for inactive/disabled storage %q", storage)
					return nil, nil
				}
			},
		}

		handler := NewRouter(testStaticFS(), "0.1.0-test", nil, ctrl, true, logger)
		req := httptest.NewRequest(http.MethodGet, "/api/nodes/pve/qemu/100/backups", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("GET /backups status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
		}
		assertSecurityHeaders(t, rec.Header())

		if strings.Contains(rec.Body.String(), "secret-token-leak") {
			t.Fatalf("GET /backups leaked secret in warning: %s", rec.Body.String())
		}

		var resp guestBackupsResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode /backups: %v", err)
		}

		if len(resp.Storages) != 4 {
			t.Fatalf("len(storages) = %d, want 4", len(resp.Storages))
		}
		wantStorages := []string{"archive-offline", "disabled-store", "local", "pbs-offsite"}
		for i, wantName := range wantStorages {
			if resp.Storages[i].Storage != wantName {
				t.Fatalf("storages[%d].storage = %q, want %q", i, resp.Storages[i].Storage, wantName)
			}
		}
		if resp.Storages[0].Active || !resp.Storages[0].Enabled {
			t.Fatalf("unexpected archive-offline flags: %+v", resp.Storages[0])
		}
		if !resp.Storages[1].Active || resp.Storages[1].Enabled {
			t.Fatalf("unexpected disabled-store flags: %+v", resp.Storages[1])
		}

		// Inactive/disabled storages must not be queried
		if len(queriedStorages) != 2 || queriedStorages[0] != "local" || queriedStorages[1] != "pbs-offsite" {
			t.Fatalf("queriedStorages = %v, want [local pbs-offsite]", queriedStorages)
		}

		// Backups sorted newest-first
		if len(resp.Backups) != 2 {
			t.Fatalf("len(backups) = %d, want 2", len(resp.Backups))
		}
		if resp.Backups[0].CTime != 1700000300 || !resp.Backups[0].Protected || resp.Backups[0].Storage != "local" {
			t.Fatalf("unexpected first backup: %+v", resp.Backups[0])
		}
		if resp.Backups[1].CTime != 1700000100 || resp.Backups[1].Protected || resp.Backups[1].Storage != "local" {
			t.Fatalf("unexpected second backup: %+v", resp.Backups[1])
		}

		// Partial storage error captured in warnings with safe message
		if len(resp.Warnings) != 1 || !strings.Contains(resp.Warnings[0], "pbs-offsite") || !strings.Contains(resp.Warnings[0], "Unable to reach Proxmox host") {
			t.Fatalf("unexpected warnings: %+v", resp.Warnings)
		}
	})

	t.Run("GET /backups maps NodeBackupStorages failure, handles invalid path and nil controller", func(t *testing.T) {
		logger := slog.New(slog.NewTextHandler(io.Discard, nil))

		errCtrl := &mockProxmoxController{
			nodeBackupStoragesFn: func(context.Context, string) ([]proxmox.StorageInfo, error) {
				return nil, fmt.Errorf("%w: PVEAPIToken=leak", proxmox.ErrForbidden)
			},
		}
		errRec := httptest.NewRecorder()
		NewRouter(testStaticFS(), "0.1.0-test", nil, errCtrl, true, logger).ServeHTTP(
			errRec,
			httptest.NewRequest(http.MethodGet, "/api/nodes/pve/qemu/100/backups", nil),
		)
		if errRec.Code != http.StatusForbidden {
			t.Fatalf("NodeBackupStorages ErrForbidden status = %d, want 403", errRec.Code)
		}
		if strings.Contains(errRec.Body.String(), "leak") {
			t.Fatalf("error leaked secret: %s", errRec.Body.String())
		}

		badRec := httptest.NewRecorder()
		NewRouter(testStaticFS(), "0.1.0-test", nil, errCtrl, true, logger).ServeHTTP(
			badRec,
			httptest.NewRequest(http.MethodGet, "/api/nodes/pve/qemu/99/backups", nil),
		)
		if badRec.Code != http.StatusBadRequest {
			t.Fatalf("invalid vmid status = %d, want 400", badRec.Code)
		}

		nilRec := httptest.NewRecorder()
		NewRouter(testStaticFS(), "0.1.0-test", nil, nil, true, logger).ServeHTTP(
			nilRec,
			httptest.NewRequest(http.MethodGet, "/api/nodes/pve/qemu/100/backups", nil),
		)
		if nilRec.Code != http.StatusServiceUnavailable {
			t.Fatalf("nil controller status = %d, want 503", nilRec.Code)
		}
	})

	t.Run("POST /backups returns 202 and defaults compress to zstd", func(t *testing.T) {
		const testUPID = "UPID:pve:00001234:00005678:65789ABC:vzdump:100:user@pve!tok:"
		var logBuf bytes.Buffer
		logger := slog.New(slog.NewTextHandler(&logBuf, nil))

		var gotParams []proxmox.BackupParams
		ctrl := &mockProxmoxController{
			createBackupFn: func(_ context.Context, node string, params proxmox.BackupParams) (string, error) {
				if node != "pve" {
					t.Fatalf("unexpected node: %s", node)
				}
				gotParams = append(gotParams, params)
				return testUPID, nil
			},
		}

		handler := NewRouter(testStaticFS(), "0.1.0-test", nil, ctrl, false, logger)

		// Default compress -> zstd
		reqDefault := httptest.NewRequest(http.MethodPost, "/api/nodes/pve/qemu/100/backups", strings.NewReader(`{"storage":"local","mode":"snapshot"}`))
		recDefault := httptest.NewRecorder()
		handler.ServeHTTP(recDefault, reqDefault)

		if recDefault.Code != http.StatusAccepted {
			t.Fatalf("POST /backups status = %d, want 202 (body=%s)", recDefault.Code, recDefault.Body.String())
		}
		var respDefault backupTaskResponse
		if err := json.Unmarshal(recDefault.Body.Bytes(), &respDefault); err != nil {
			t.Fatalf("decode /backups response: %v", err)
		}
		if respDefault.UPID != testUPID || respDefault.Node != "pve" || respDefault.Type != "qemu" || respDefault.VMID != 100 || respDefault.Storage != "local" || respDefault.Mode != "snapshot" || respDefault.Compress != "zstd" {
			t.Fatalf("unexpected default backup response: %+v", respDefault)
		}

		// Explicit compress -> gzip
		reqGzip := httptest.NewRequest(http.MethodPost, "/api/nodes/pve/lxc/200/backups", strings.NewReader(`{"storage":"pbs-store","mode":"stop","compress":"gzip"}`))
		recGzip := httptest.NewRecorder()
		handler.ServeHTTP(recGzip, reqGzip)

		if recGzip.Code != http.StatusAccepted {
			t.Fatalf("POST /backups gzip status = %d, want 202 (body=%s)", recGzip.Code, recGzip.Body.String())
		}
		var respGzip backupTaskResponse
		if err := json.Unmarshal(recGzip.Body.Bytes(), &respGzip); err != nil {
			t.Fatalf("decode gzip /backups response: %v", err)
		}
		if respGzip.Compress != "gzip" || respGzip.Mode != "stop" || respGzip.Type != "lxc" || respGzip.VMID != 200 {
			t.Fatalf("unexpected gzip backup response: %+v", respGzip)
		}

		if len(gotParams) != 2 || gotParams[0].Compress != proxmox.BackupCompressZstd || gotParams[1].Compress != proxmox.BackupCompressGzip {
			t.Fatalf("unexpected CreateBackup params: %+v", gotParams)
		}
		if !strings.Contains(logBuf.String(), "action=backup_create") || !strings.Contains(logBuf.String(), "result=accepted") {
			t.Fatalf("expected audit log for backup_create, got: %s", logBuf.String())
		}
	})

	t.Run("POST /backups rejects invalid inputs with 400 and blocks read-only with 403", func(t *testing.T) {
		var logBuf bytes.Buffer
		logger := slog.New(slog.NewTextHandler(&logBuf, nil))
		ctrl := &mockProxmoxController{}
		rwHandler := NewRouter(testStaticFS(), "0.1.0-test", nil, ctrl, false, logger)

		cases := []struct {
			name string
			path string
			body string
		}{
			{name: "empty storage", path: "/api/nodes/pve/qemu/100/backups", body: `{"storage":"","mode":"snapshot"}`},
			{name: "invalid storage chars", path: "/api/nodes/pve/qemu/100/backups", body: `{"storage":"bad/store","mode":"snapshot"}`},
			{name: "storage with dotdot", path: "/api/nodes/pve/qemu/100/backups", body: `{"storage":"a..b","mode":"snapshot"}`},
			{name: "invalid mode", path: "/api/nodes/pve/qemu/100/backups", body: `{"storage":"local","mode":"live"}`},
			{name: "invalid compress", path: "/api/nodes/pve/qemu/100/backups", body: `{"storage":"local","mode":"snapshot","compress":"lz4"}`},
			{name: "unknown field", path: "/api/nodes/pve/qemu/100/backups", body: `{"storage":"local","mode":"snapshot","extra":true}`},
			{name: "invalid path vmid", path: "/api/nodes/pve/qemu/99/backups", body: `{"storage":"local","mode":"snapshot"}`},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				req := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.body))
				rec := httptest.NewRecorder()
				rwHandler.ServeHTTP(rec, req)
				if rec.Code != http.StatusBadRequest {
					t.Fatalf("%s: status = %d, want 400 (body=%s)", tc.name, rec.Code, rec.Body.String())
				}
			})
		}
		if ctrl.BackupWriteCallCount() != 0 {
			t.Fatalf("controller called %d times on invalid backup requests, want 0", ctrl.BackupWriteCallCount())
		}

		// Read-only blocks with 403
		roHandler := NewRouter(testStaticFS(), "0.1.0-test", nil, ctrl, true, logger)
		roReq := httptest.NewRequest(http.MethodPost, "/api/nodes/pve/qemu/100/backups", strings.NewReader(`{"storage":"local","mode":"snapshot"}`))
		roRec := httptest.NewRecorder()
		roHandler.ServeHTTP(roRec, roReq)
		if roRec.Code != http.StatusForbidden {
			t.Fatalf("read-only POST /backups status = %d, want 403", roRec.Code)
		}
		if ctrl.BackupWriteCallCount() != 0 {
			t.Fatalf("controller called in read-only mode")
		}
		if !strings.Contains(logBuf.String(), "result=blocked_read_only") {
			t.Fatalf("expected blocked_read_only audit log, got: %s", logBuf.String())
		}

		// Nil controller returns 503
		nilHandler := NewRouter(testStaticFS(), "0.1.0-test", nil, nil, false, logger)
		nilReq := httptest.NewRequest(http.MethodPost, "/api/nodes/pve/qemu/100/backups", strings.NewReader(`{"storage":"local","mode":"snapshot"}`))
		nilRec := httptest.NewRecorder()
		nilHandler.ServeHTTP(nilRec, nilReq)
		if nilRec.Code != http.StatusServiceUnavailable {
			t.Fatalf("nil controller status = %d, want 503", nilRec.Code)
		}
	})
}
