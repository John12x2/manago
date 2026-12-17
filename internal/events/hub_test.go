package events

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"labdeck/internal/proxmox"
)

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type pollCall struct {
	at time.Time
}

type scriptFetcher struct {
	mu    sync.Mutex
	calls []pollCall
	fn    func(ctx context.Context, attempt int) ([]proxmox.Resource, error)
}

func (f *scriptFetcher) ClusterResources(ctx context.Context) ([]proxmox.Resource, error) {
	f.mu.Lock()
	attempt := len(f.calls) + 1
	f.calls = append(f.calls, pollCall{at: time.Now()})
	fn := f.fn
	f.mu.Unlock()

	return fn(ctx, attempt)
}

func (f *scriptFetcher) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func (f *scriptFetcher) callTimes() []time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]time.Time, len(f.calls))
	for i, c := range f.calls {
		out[i] = c.at
	}
	return out
}

func sampleResources(uptime int64) []proxmox.Resource {
	return []proxmox.Resource{
		{
			ID:      "node/pve",
			Type:    "node",
			Node:    "pve",
			Status:  "online",
			CPU:     0.12,
			MaxCPU:  8,
			Mem:     1024,
			MaxMem:  4096,
			Disk:    2048,
			MaxDisk: 8192,
			Uptime:  uptime,
		},
		{
			ID:       "qemu/100",
			Type:     "qemu",
			Node:     "pve",
			VMID:     100,
			Name:     "ubuntu-app",
			Status:   "running",
			CPU:      0.08,
			MaxCPU:   4,
			Mem:      512,
			MaxMem:   2048,
			Disk:     1024,
			MaxDisk:  4096,
			Uptime:   uptime,
			Tags:     "prod;web",
			Template: 0,
		},
	}
}

func TestNewHubUnconfigured(t *testing.T) {
	hub := NewHub(nil, 5*time.Second, true, nil)

	snap := hub.Snapshot()
	if snap.Configured {
		t.Fatalf("expected Configured=false, got true")
	}
	if snap.Connected {
		t.Fatalf("expected Connected=false, got true")
	}
	if !snap.ReadOnly {
		t.Fatalf("expected ReadOnly=true, got false")
	}
	if snap.PollIntervalSeconds != 5 {
		t.Fatalf("expected PollIntervalSeconds=5, got %d", snap.PollIntervalSeconds)
	}
	if snap.Error != "Proxmox connection not configured" {
		t.Fatalf("unexpected Error: %q", snap.Error)
	}
	if snap.LastUpdated != nil {
		t.Fatalf("expected LastUpdated=nil, got %v", snap.LastUpdated)
	}
	if snap.Nodes == nil || len(snap.Nodes) != 0 {
		t.Fatalf("expected non-nil empty Nodes slice, got %#v", snap.Nodes)
	}
	if snap.Guests == nil || len(snap.Guests) != 0 {
		t.Fatalf("expected non-nil empty Guests slice, got %#v", snap.Guests)
	}

	raw, err := json.Marshal(snap)
	if err != nil {
		t.Fatalf("json.Marshal failed: %v", err)
	}
	jsonStr := string(raw)
	if !strings.Contains(jsonStr, `"nodes":[]`) {
		t.Fatalf("expected nodes to marshal as [], got %s", jsonStr)
	}
	if !strings.Contains(jsonStr, `"guests":[]`) {
		t.Fatalf("expected guests to marshal as [], got %s", jsonStr)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	hub.Start(ctx)
	hub.Start(ctx) // idempotent

	select {
	case <-hub.Done():
	case <-time.After(time.Second):
		t.Fatalf("expected Done() to close immediately when fetcher is nil")
	}
}

func TestHubPollIntervalClamp(t *testing.T) {
	fetcher := &scriptFetcher{
		fn: func(ctx context.Context, attempt int) ([]proxmox.Resource, error) {
			return nil, nil
		},
	}

	hub := NewHub(fetcher, 200*time.Millisecond, false, nil)
	snap := hub.Snapshot()
	if snap.PollIntervalSeconds != 2 {
		t.Fatalf("expected PollIntervalSeconds to clamp to 2, got %d", snap.PollIntervalSeconds)
	}
}

func TestHubFanOutToThreeSubscribers(t *testing.T) {
	gate := make(chan struct{})
	fetcher := &scriptFetcher{
		fn: func(ctx context.Context, attempt int) ([]proxmox.Resource, error) {
			if attempt == 1 {
				return sampleResources(42), nil
			}
			<-gate
			return sampleResources(43), ctx.Err()
		},
	}

	hub := NewHub(
		fetcher,
		20*time.Millisecond,
		false,
		slog.New(slog.NewTextHandler(&syncBuffer{}, nil)),
		withMinPollInterval(10*time.Millisecond),
	)

	sub1, unsub1 := hub.Subscribe()
	defer unsub1()
	sub2, unsub2 := hub.Subscribe()
	defer unsub2()
	sub3, unsub3 := hub.Subscribe()
	defer unsub3()

	ctx, cancel := context.WithCancel(context.Background())
	defer func() {
		cancel()
		close(gate)
		<-hub.Done()
	}()

	hub.Start(ctx)

	subs := []<-chan Snapshot{sub1, sub2, sub3}
	for i, ch := range subs {
		select {
		case snap := <-ch:
			if !snap.Connected || !snap.Configured {
				t.Fatalf("subscriber %d got disconnected/unconfigured snapshot: %+v", i+1, snap)
			}
			if snap.LastUpdated == nil {
				t.Fatalf("subscriber %d got nil LastUpdated", i+1)
			}
			if len(snap.Nodes) != 1 || len(snap.Guests) != 1 {
				t.Fatalf("subscriber %d got unexpected counts: nodes=%d guests=%d", i+1, len(snap.Nodes), len(snap.Guests))
			}
			if snap.Guests[0].Uptime != 42 {
				t.Fatalf("subscriber %d expected uptime 42, got %d", i+1, snap.Guests[0].Uptime)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for subscriber %d", i+1)
		}
	}

	if got := fetcher.callCount(); got != 1 {
		t.Fatalf("expected exactly 1 upstream poll for 3 subscribers, got %d", got)
	}

	// Verify Snapshot returns a deep copy isolated from caller mutations.
	cached := hub.Snapshot()
	cached.Nodes[0].Node = "mutated"
	cached.Guests[0].Tags[0] = "mutated"
	after := hub.Snapshot()
	if after.Nodes[0].Node != "pve" || after.Guests[0].Tags[0] != "prod" {
		t.Fatalf("Snapshot() did not deep-copy state: %+v", after)
	}

	// Verify unsubscribe is idempotent and closes the channel.
	unsub3()
	unsub3()
	select {
	case _, ok := <-sub3:
		if ok {
			t.Fatalf("expected unsubscribed channel to be closed")
		}
	case <-time.After(time.Second):
		t.Fatalf("timed out verifying closed subscriber channel")
	}
}

func TestHubFailureBackoffPreservesLastKnownAndRecovers(t *testing.T) {
	const rawSecret = "super-secret-token-value-999"

	var logBuf syncBuffer
	logger := slog.New(slog.NewTextHandler(&logBuf, nil))

	var recovered atomic.Bool
	fetcher := &scriptFetcher{
		fn: func(ctx context.Context, attempt int) ([]proxmox.Resource, error) {
			switch attempt {
			case 1:
				return sampleResources(100), nil
			case 2, 3, 4:
				return nil, fmt.Errorf("upstream header PVEAPIToken=root@pam!dev=%s rejected: %w", rawSecret, proxmox.ErrUnauthorized)
			default:
				recovered.Store(true)
				return sampleResources(200), nil
			}
		},
	}

	hub := NewHub(
		fetcher,
		35*time.Millisecond,
		true,
		logger,
		withMinPollInterval(35*time.Millisecond),
		withMaxBackoff(140*time.Millisecond),
	)

	sub, unsub := hub.Subscribe()
	defer unsub()

	ctx, cancel := context.WithCancel(context.Background())
	hub.Start(ctx)

	var firstUpdated time.Time
	var snapshots []Snapshot

	deadline := time.After(5 * time.Second)
	for len(snapshots) < 6 {
		select {
		case snap := <-sub:
			snapshots = append(snapshots, snap)
			if len(snapshots) == 1 {
				if snap.LastUpdated == nil {
					t.Fatalf("expected initial poll LastUpdated != nil")
				}
				firstUpdated = *snap.LastUpdated
			}
		case <-deadline:
			cancel()
			<-hub.Done()
			t.Fatalf("timed out waiting for 6 poll snapshots, got %d", len(snapshots))
		}
	}

	cancel()
	<-hub.Done()

	// Verify failure snapshots (attempts 2, 3, 4) retained last known data and safe error.
	for idx := 1; idx <= 3; idx++ {
		s := snapshots[idx]
		if s.Connected {
			t.Fatalf("snapshot %d expected Connected=false", idx+1)
		}
		if s.Error != "Proxmox API token authentication failed" {
			t.Fatalf("snapshot %d unexpected Error: %q", idx+1, s.Error)
		}
		if strings.Contains(s.Error, rawSecret) || strings.Contains(s.Error, "PVEAPIToken") {
			t.Fatalf("snapshot %d leaked secret in Error: %q", idx+1, s.Error)
		}
		if len(s.Nodes) != 1 || len(s.Guests) != 1 || s.Guests[0].Uptime != 100 {
			t.Fatalf("snapshot %d did not preserve last known nodes/guests: %+v", idx+1, s)
		}
		if s.LastUpdated == nil || !s.LastUpdated.Equal(firstUpdated) {
			t.Fatalf("snapshot %d did not preserve LastUpdated (%v vs %v)", idx+1, s.LastUpdated, firstUpdated)
		}
	}

	// Verify recovery snapshot (attempt 5).
	rec := snapshots[4]
	if !rec.Connected || rec.Error != "" {
		t.Fatalf("recovery snapshot expected Connected=true and empty Error, got %+v", rec)
	}
	if rec.Guests[0].Uptime != 200 {
		t.Fatalf("recovery snapshot expected uptime 200, got %d", rec.Guests[0].Uptime)
	}
	if rec.LastUpdated == nil || rec.LastUpdated.Before(firstUpdated) {
		t.Fatalf("recovery snapshot expected updated LastUpdated, got %v", rec.LastUpdated)
	}

	// Verify logs never contain raw secret or PVEAPIToken.
	logs := logBuf.String()
	if strings.Contains(logs, rawSecret) || strings.Contains(logs, "PVEAPIToken") {
		t.Fatalf("logs leaked secret token: %s", logs)
	}

	// Verify exponential backoff timing and reset on recovery:
	// attempt 1 -> 2: 35ms (initial pollInterval after success)
	// attempt 2 -> 3: 70ms (doubled on first error)
	// attempt 3 -> 4: 140ms (doubled to maxBackoff)
	// attempt 4 -> 5: 140ms (capped at maxBackoff)
	// attempt 5 -> 6: 35ms (reset to pollInterval after recovery)
	times := fetcher.callTimes()
	if len(times) < 6 {
		t.Fatalf("expected at least 6 poll calls, got %d", len(times))
	}
	gap12 := times[1].Sub(times[0])
	gap23 := times[2].Sub(times[1])
	gap34 := times[3].Sub(times[2])
	gap45 := times[4].Sub(times[3])
	gap56 := times[5].Sub(times[4])

	if gap23 < 50*time.Millisecond {
		t.Fatalf("expected gap2->3 to reflect doubled backoff (~70ms), got %v", gap23)
	}
	if gap34 < 110*time.Millisecond {
		t.Fatalf("expected gap3->4 to reach maxBackoff (~140ms), got %v", gap34)
	}
	if gap45 < 110*time.Millisecond {
		t.Fatalf("expected gap4->5 to remain capped at maxBackoff (~140ms), got %v", gap45)
	}
	if gap56 >= 100*time.Millisecond {
		t.Fatalf("expected gap5->6 after recovery to reset to pollInterval (~35ms < 100ms), got %v (gap12=%v)", gap56, gap12)
	}
	if !recovered.Load() {
		t.Fatalf("expected fetcher to reach recovery path")
	}
}

func TestSafeErrorMessageMappings(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want string
	}{
		{
			name: "tls",
			err:  fmt.Errorf("secret=abc: %w", proxmox.ErrTLS),
			want: "TLS verification failed for Proxmox host",
		},
		{
			name: "unauthorized",
			err:  fmt.Errorf("secret=abc: %w", proxmox.ErrUnauthorized),
			want: "Proxmox API token authentication failed",
		},
		{
			name: "forbidden",
			err:  fmt.Errorf("secret=abc: %w", proxmox.ErrForbidden),
			want: "Proxmox API token lacks required permissions",
		},
		{
			name: "unreachable",
			err:  fmt.Errorf("secret=abc: %w", proxmox.ErrUnreachable),
			want: "Unable to reach Proxmox host",
		},
		{
			name: "upstream",
			err:  fmt.Errorf("secret=abc: %w", proxmox.ErrUpstream),
			want: "Proxmox API returned an unexpected error",
		},
		{
			name: "unknown",
			err:  errors.New("raw error with PVEAPIToken=user@pam!id=secret"),
			want: "Unable to retrieve data from Proxmox",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := safeErrorMessage(tc.err)
			if got != tc.want {
				t.Fatalf("safeErrorMessage() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestHubSlowSubscriberDoesNotBlockPollerOrFastSubscribers(t *testing.T) {
	gate := make(chan struct{})
	fetcher := &scriptFetcher{
		fn: func(ctx context.Context, attempt int) ([]proxmox.Resource, error) {
			if attempt <= 3 {
				return sampleResources(int64(attempt)), nil
			}
			<-gate
			return nil, ctx.Err()
		},
	}

	hub := NewHub(
		fetcher,
		15*time.Millisecond,
		false,
		slog.New(slog.NewTextHandler(&syncBuffer{}, nil)),
		withMinPollInterval(10*time.Millisecond),
	)

	slowCh, unsubSlow := hub.Subscribe()
	defer unsubSlow()
	fastCh, unsubFast := hub.Subscribe()
	defer unsubFast()

	ctx, cancel := context.WithCancel(context.Background())
	defer func() {
		cancel()
		close(gate)
		<-hub.Done()
	}()

	hub.Start(ctx)

	// Fast subscriber reads all 3 updates while slow subscriber never reads.
	for wantUptime := int64(1); wantUptime <= 3; wantUptime++ {
		select {
		case snap := <-fastCh:
			if len(snap.Guests) != 1 || snap.Guests[0].Uptime != wantUptime {
				t.Fatalf("fast subscriber expected uptime %d, got %+v", wantUptime, snap.Guests)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("fast subscriber blocked waiting for update %d", wantUptime)
		}
	}

	// Slow subscriber should now receive the freshest snapshot (uptime=3), with stale ones drained.
	select {
	case snap := <-slowCh:
		if len(snap.Guests) != 1 || snap.Guests[0].Uptime != 3 {
			t.Fatalf("slow subscriber expected latest uptime 3, got %+v", snap.Guests)
		}
	case <-time.After(time.Second):
		t.Fatalf("slow subscriber did not have latest snapshot buffered")
	}

	select {
	case extra := <-slowCh:
		t.Fatalf("expected only 1 buffered snapshot for slow subscriber, got extra: %+v", extra)
	default:
	}
}

func TestNormalizeResourcesSortingAndJSON(t *testing.T) {
	resources := []proxmox.Resource{
		{ID: "storage/pve-b/local", Type: "storage", Node: "pve-b", Status: "available"},
		{ID: "node/pve-b", Type: "node", Node: "pve-b", Status: " Online "},
		{ID: "node/pve-a", Type: "node", Node: "pve-a", Status: "online"},
		{ID: "qemu/102", Type: "qemu", Node: "pve-b", VMID: 102, Name: "b-vm", Status: "suspended", Tags: ""},
		{ID: "lxc/200", Type: "lxc", Node: "pve-a", VMID: 200, Name: "a-ct", Status: " PAUSED ", Tags: " infra ; ; dns "},
		{ID: "qemu/100", Type: "qemu", Node: "pve-a", VMID: 100, Name: "a-vm", Status: "Running", Tags: "prod", Template: 1, Lock: "backup"},
		{ID: "qemu/101", Type: "qemu", Node: "pve-a", VMID: 101, Name: "a-stopped", Status: "stopped"},
		{ID: "qemu/103", Type: "qemu", Node: "pve-b", VMID: 103, Name: "b-empty-status", Status: ""},
	}

	nodes, guests := normalizeResources(resources)

	if len(nodes) != 2 {
		t.Fatalf("expected 2 nodes, got %d", len(nodes))
	}
	if nodes[0].Node != "pve-a" || nodes[1].Node != "pve-b" {
		t.Fatalf("nodes not sorted by Node: %+v", nodes)
	}
	if nodes[1].Status != "online" {
		t.Fatalf("expected trimmed/lowercased node status 'online', got %q", nodes[1].Status)
	}

	if len(guests) != 5 {
		t.Fatalf("expected 5 guests (storage excluded), got %d", len(guests))
	}

	// Expected order: pve-a/100, pve-a/101, pve-a/200, pve-b/102, pve-b/103
	wantOrder := []struct {
		node   string
		vmid   int
		status string
	}{
		{"pve-a", 100, "running"},
		{"pve-a", 101, "stopped"},
		{"pve-a", 200, "paused"},
		{"pve-b", 102, "unknown"},
		{"pve-b", 103, "unknown"},
	}

	for i, w := range wantOrder {
		g := guests[i]
		if g.Node != w.node || g.VMID != w.vmid || g.Status != w.status {
			t.Fatalf("guest[%d] = (%s, %d, %s), want (%s, %d, %s)", i, g.Node, g.VMID, g.Status, w.node, w.vmid, w.status)
		}
		if g.Tags == nil {
			t.Fatalf("guest[%d] has nil Tags slice", i)
		}
	}

	if !guests[0].Template || guests[0].Lock != "backup" {
		t.Fatalf("expected guest[0] Template=true and Lock='backup', got %+v", guests[0])
	}
	if len(guests[2].Tags) != 2 || guests[2].Tags[0] != "infra" || guests[2].Tags[1] != "dns" {
		t.Fatalf("unexpected tags for guest[2]: %#v", guests[2].Tags)
	}

	snap := Snapshot{
		Nodes:  nodes,
		Guests: guests,
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		t.Fatalf("json.Marshal failed: %v", err)
	}
	jsonStr := string(raw)
	if strings.Contains(jsonStr, `"tags":null`) {
		t.Fatalf("found null tags in JSON: %s", jsonStr)
	}
	if !strings.Contains(jsonStr, `"tags":[]`) {
		t.Fatalf("expected empty tags to marshal as [], got %s", jsonStr)
	}

	emptyNodes, emptyGuests := normalizeResources(nil)
	emptyRaw, err := json.Marshal(Snapshot{Nodes: emptyNodes, Guests: emptyGuests})
	if err != nil {
		t.Fatalf("json.Marshal empty failed: %v", err)
	}
	emptyJSON := string(emptyRaw)
	if !strings.Contains(emptyJSON, `"nodes":[]`) || !strings.Contains(emptyJSON, `"guests":[]`) {
		t.Fatalf("expected empty nodes/guests to marshal as [], got %s", emptyJSON)
	}
}

func TestHubStartAndCancelExitsCleanly(t *testing.T) {
	firstPollDone := make(chan struct{})
	inSecondPoll := make(chan struct{})
	var once sync.Once

	fetcher := &scriptFetcher{
		fn: func(ctx context.Context, attempt int) ([]proxmox.Resource, error) {
			if attempt == 1 {
				defer once.Do(func() { close(firstPollDone) })
				return sampleResources(55), nil
			}
			close(inSecondPoll)
			<-ctx.Done()
			return nil, ctx.Err()
		},
	}

	hub := NewHub(
		fetcher,
		15*time.Millisecond,
		false,
		slog.New(slog.NewTextHandler(&syncBuffer{}, nil)),
		withMinPollInterval(10*time.Millisecond),
		withPollTimeout(5*time.Second),
	)

	ctx, cancel := context.WithCancel(context.Background())
	hub.Start(ctx)

	select {
	case <-firstPollDone:
	case <-time.After(time.Second):
		cancel()
		t.Fatalf("timed out waiting for first poll")
	}

	select {
	case <-inSecondPoll:
	case <-time.After(time.Second):
		cancel()
		t.Fatalf("timed out waiting to enter second poll")
	}

	cancel()

	select {
	case <-hub.Done():
	case <-time.After(time.Second):
		t.Fatalf("timed out waiting for hub.Done() after context cancellation")
	}

	// Context cancellation during shutdown should not overwrite the last connected state with an error.
	snap := hub.Snapshot()
	if !snap.Connected || snap.Error != "" {
		t.Fatalf("expected shutdown not to clobber connected snapshot, got %+v", snap)
	}
}

type taskScriptFetcher struct {
	scriptFetcher
	waitFn func(ctx context.Context, node, upid string, pollInterval time.Duration) (proxmox.TaskStatus, error)
}

func (f *taskScriptFetcher) WaitTask(ctx context.Context, node, upid string, pollInterval time.Duration) (proxmox.TaskStatus, error) {
	return f.waitFn(ctx, node, upid, pollInterval)
}

func twoGuestResources(qemuStatus, lxcStatus string) []proxmox.Resource {
	return []proxmox.Resource{
		{
			ID:     "node/pve",
			Type:   "node",
			Node:   "pve",
			Status: "online",
		},
		{
			ID:     "qemu/100",
			Type:   "qemu",
			Node:   "pve",
			VMID:   100,
			Name:   "ubuntu-app",
			Status: qemuStatus,
		},
		{
			ID:     "lxc/200",
			Type:   "lxc",
			Node:   "pve",
			VMID:   200,
			Name:   "pihole",
			Status: lxcStatus,
		},
	}
}

func findGuest(t *testing.T, snap Snapshot, vmid int) GuestSummary {
	t.Helper()
	for _, g := range snap.Guests {
		if g.VMID == vmid {
			return g
		}
	}
	t.Fatalf("guest %d not found in snapshot: %+v", vmid, snap.Guests)
	return GuestSummary{}
}

func TestHubTriggerRefreshImmediatePoll(t *testing.T) {
	fetcher := &scriptFetcher{
		fn: func(ctx context.Context, attempt int) ([]proxmox.Resource, error) {
			return sampleResources(int64(attempt)), nil
		},
	}

	hub := NewHub(
		fetcher,
		10*time.Second,
		false,
		slog.New(slog.NewTextHandler(&syncBuffer{}, nil)),
	)

	sub, unsub := hub.Subscribe()
	defer unsub()

	ctx, cancel := context.WithCancel(context.Background())
	defer func() {
		cancel()
		<-hub.Done()
	}()

	hub.Start(ctx)

	select {
	case snap := <-sub:
		if len(snap.Guests) != 1 || snap.Guests[0].Uptime != 1 {
			t.Fatalf("expected initial poll uptime 1, got %+v", snap.Guests)
		}
	case <-time.After(time.Second):
		t.Fatalf("timed out waiting for initial poll")
	}

	start := time.Now()
	hub.TriggerRefresh()
	hub.TriggerRefresh() // non-blocking coalesced trigger

	select {
	case snap := <-sub:
		if len(snap.Guests) != 1 || snap.Guests[0].Uptime != 2 {
			t.Fatalf("expected refreshed poll uptime 2, got %+v", snap.Guests)
		}
	case <-time.After(time.Second):
		t.Fatalf("TriggerRefresh did not trigger immediate poll before 10s interval")
	}
	if elapsed := time.Since(start); elapsed >= 2*time.Second {
		t.Fatalf("expected immediate refresh, took %v", elapsed)
	}
}

func TestHubTrackTaskLifecycle(t *testing.T) {
	const (
		upidStart = "UPID:pve:00002EE1:01234567:67F01300:qmstart:100:labdeck@pve!dev:"
		upidStop  = "UPID:pve:00002E68:01234000:67F010A4:vzshutdown:200:labdeck@pve!dev:"
	)

	var stateMu sync.Mutex
	qemuState := "stopped"
	lxcState := "running"

	startEntered := make(chan time.Duration, 1)
	releaseStart := make(chan struct{})
	stopEntered := make(chan struct{}, 1)
	releaseStop := make(chan struct{})

	fetcher := &taskScriptFetcher{
		scriptFetcher: scriptFetcher{
			fn: func(ctx context.Context, attempt int) ([]proxmox.Resource, error) {
				stateMu.Lock()
				q := qemuState
				l := lxcState
				stateMu.Unlock()
				return twoGuestResources(q, l), nil
			},
		},
		waitFn: func(ctx context.Context, node, upid string, pollInterval time.Duration) (proxmox.TaskStatus, error) {
			switch upid {
			case upidStart:
				startEntered <- pollInterval
				select {
				case <-releaseStart:
					return proxmox.TaskStatus{UPID: upid, Node: node, Status: "stopped", ExitStatus: "OK"}, nil
				case <-ctx.Done():
					return proxmox.TaskStatus{}, ctx.Err()
				}
			case upidStop:
				stopEntered <- struct{}{}
				select {
				case <-releaseStop:
					return proxmox.TaskStatus{UPID: upid, Node: node, Status: "stopped", ExitStatus: "OK"}, nil
				case <-ctx.Done():
					return proxmox.TaskStatus{}, ctx.Err()
				}
			default:
				return proxmox.TaskStatus{}, fmt.Errorf("unexpected upid %s", upid)
			}
		},
	}

	hub := NewHub(
		fetcher,
		10*time.Second,
		false,
		slog.New(slog.NewTextHandler(&syncBuffer{}, nil)),
		withTaskPollInterval(15*time.Millisecond),
	)

	sub, unsub := hub.Subscribe()
	defer unsub()

	ctx, cancel := context.WithCancel(context.Background())
	defer func() {
		cancel()
		<-hub.Done()
	}()

	hub.Start(ctx)

	// 1. Initial poll: qemu 100 is stopped, lxc 200 is running.
	select {
	case snap := <-sub:
		if g := findGuest(t, snap, 100); g.Status != "stopped" {
			t.Fatalf("expected initial qemu status stopped, got %q", g.Status)
		}
		if g := findGuest(t, snap, 200); g.Status != "running" {
			t.Fatalf("expected initial lxc status running, got %q", g.Status)
		}
	case <-time.After(time.Second):
		t.Fatalf("timed out waiting for initial poll")
	}

	// 2. TrackTask(ActionStart) immediately broadcasts "starting" and launches WaitTask.
	hub.TrackTask("pve", proxmox.GuestQEMU, 100, proxmox.ActionStart, upidStart)

	select {
	case snap := <-sub:
		if g := findGuest(t, snap, 100); g.Status != "starting" {
			t.Fatalf("expected immediate transient status starting, got %q", g.Status)
		}
	case <-time.After(time.Second):
		t.Fatalf("timed out waiting for immediate transient starting broadcast")
	}

	select {
	case gotInterval := <-startEntered:
		if gotInterval != 15*time.Millisecond {
			t.Fatalf("WaitTask pollInterval = %v, want 15ms", gotInterval)
		}
	case <-time.After(time.Second):
		t.Fatalf("timed out waiting for WaitTask to start")
	}

	// 3. Intermediate poll while WaitTask is still in progress keeps "starting" override.
	hub.TriggerRefresh()
	select {
	case snap := <-sub:
		if g := findGuest(t, snap, 100); g.Status != "starting" {
			t.Fatalf("expected transient status starting across intermediate poll, got %q", g.Status)
		}
	case <-time.After(time.Second):
		t.Fatalf("timed out waiting for intermediate poll broadcast")
	}

	// 4. Complete WaitTask -> override cleared and immediate refresh yields final "running" status.
	stateMu.Lock()
	qemuState = "running"
	stateMu.Unlock()
	close(releaseStart)

	select {
	case snap := <-sub:
		if g := findGuest(t, snap, 100); g.Status != "running" {
			t.Fatalf("expected final qemu status running after WaitTask completion, got %q", g.Status)
		}
	case <-time.After(time.Second):
		t.Fatalf("timed out waiting for refreshed running snapshot")
	}

	// 5. TrackTask(ActionShutdown) immediately broadcasts "stopping" and transitions to "stopped".
	hub.TrackTask("pve", proxmox.GuestLXC, 200, proxmox.ActionShutdown, upidStop)

	select {
	case snap := <-sub:
		if g := findGuest(t, snap, 200); g.Status != "stopping" {
			t.Fatalf("expected immediate transient status stopping, got %q", g.Status)
		}
	case <-time.After(time.Second):
		t.Fatalf("timed out waiting for immediate transient stopping broadcast")
	}

	select {
	case <-stopEntered:
	case <-time.After(time.Second):
		t.Fatalf("timed out waiting for stop WaitTask")
	}

	stateMu.Lock()
	lxcState = "stopped"
	stateMu.Unlock()
	close(releaseStop)

	select {
	case snap := <-sub:
		if g := findGuest(t, snap, 200); g.Status != "stopped" {
			t.Fatalf("expected final lxc status stopped after WaitTask completion, got %q", g.Status)
		}
	case <-time.After(time.Second):
		t.Fatalf("timed out waiting for refreshed stopped snapshot")
	}
}

func TestHubShutdownWithActiveTrackTaskWatcher(t *testing.T) {
	const upid = "UPID:pve:00002EE1:01234567:67F01300:qmstart:100:labdeck@pve!dev:"

	waitStarted := make(chan struct{})
	var waitExited atomic.Bool

	fetcher := &taskScriptFetcher{
		scriptFetcher: scriptFetcher{
			fn: func(ctx context.Context, attempt int) ([]proxmox.Resource, error) {
				return twoGuestResources("stopped", "stopped"), nil
			},
		},
		waitFn: func(ctx context.Context, node, gotUPID string, pollInterval time.Duration) (proxmox.TaskStatus, error) {
			close(waitStarted)
			<-ctx.Done()
			// Small delay to verify hub.Done() waits on h.wg.Wait() before closing.
			time.Sleep(20 * time.Millisecond)
			waitExited.Store(true)
			return proxmox.TaskStatus{}, ctx.Err()
		},
	}

	hub := NewHub(
		fetcher,
		10*time.Second,
		false,
		slog.New(slog.NewTextHandler(&syncBuffer{}, nil)),
		withTaskPollInterval(5*time.Millisecond),
	)

	sub, unsub := hub.Subscribe()
	defer unsub()

	ctx, cancel := context.WithCancel(context.Background())
	hub.Start(ctx)

	select {
	case <-sub:
	case <-time.After(time.Second):
		cancel()
		t.Fatalf("timed out waiting for initial poll")
	}

	hub.TrackTask("pve", proxmox.GuestQEMU, 100, proxmox.ActionStart, upid)

	select {
	case <-waitStarted:
	case <-time.After(time.Second):
		cancel()
		t.Fatalf("timed out waiting for WaitTask goroutine to start")
	}

	cancel()

	select {
	case <-hub.Done():
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for hub.Done() during active TrackTask shutdown")
	}

	if !waitExited.Load() {
		t.Fatalf("hub.Done() closed before active WaitTask watcher exited")
	}
}

func TestHubWithProxmoxURLSanitizesAndPropagates(t *testing.T) {
	t.Run("sanitizes credentials path query fragment and propagates across poll states", func(t *testing.T) {
		var attempt atomic.Int32
		fetcher := &scriptFetcher{
			fn: func(ctx context.Context, _ int) ([]proxmox.Resource, error) {
				if attempt.Add(1) == 1 {
					return sampleResources(10), nil
				}
				return nil, proxmox.ErrUnreachable
			},
		}

		hub := NewHub(
			fetcher,
			15*time.Millisecond,
			true,
			slog.New(slog.NewTextHandler(&syncBuffer{}, nil)),
			withMinPollInterval(10*time.Millisecond),
			WithProxmoxURL("https://admin:supersecret@pve.lab.local:8006/api2/json?token=xyz#frag"),
		)

		initial := hub.Snapshot()
		if initial.ProxmoxURL != "https://pve.lab.local:8006" {
			t.Fatalf("initial Snapshot().ProxmoxURL = %q, want %q", initial.ProxmoxURL, "https://pve.lab.local:8006")
		}

		sub, unsub := hub.Subscribe()
		defer unsub()

		ctx, cancel := context.WithCancel(context.Background())
		defer func() {
			cancel()
			<-hub.Done()
		}()

		hub.Start(ctx)

		// First broadcast: poll success rebuilds Snapshot and must keep ProxmoxURL.
		select {
		case snap := <-sub:
			if !snap.Connected || snap.ProxmoxURL != "https://pve.lab.local:8006" {
				t.Fatalf("success Snapshot = %+v, want ProxmoxURL=%q", snap, "https://pve.lab.local:8006")
			}
		case <-time.After(time.Second):
			t.Fatalf("timed out waiting for success snapshot")
		}

		// Second broadcast: poll error must also preserve sanitized ProxmoxURL.
		select {
		case snap := <-sub:
			if snap.Connected || snap.ProxmoxURL != "https://pve.lab.local:8006" {
				t.Fatalf("error Snapshot = %+v, want ProxmoxURL=%q", snap, "https://pve.lab.local:8006")
			}
		case <-time.After(time.Second):
			t.Fatalf("timed out waiting for error snapshot")
		}

		if got := hub.Snapshot().ProxmoxURL; got != "https://pve.lab.local:8006" {
			t.Fatalf("hub.Snapshot().ProxmoxURL = %q, want %q", got, "https://pve.lab.local:8006")
		}
	})

	t.Run("invalid proxmox url is cleared and omitted from JSON", func(t *testing.T) {
		hub := NewHub(nil, 5*time.Second, true, nil, WithProxmoxURL("javascript:alert(1)"))
		snap := hub.Snapshot()
		if snap.ProxmoxURL != "" {
			t.Fatalf("expected empty ProxmoxURL for invalid input, got %q", snap.ProxmoxURL)
		}
		raw, err := json.Marshal(snap)
		if err != nil {
			t.Fatalf("json.Marshal failed: %v", err)
		}
		if strings.Contains(string(raw), "proxmox_url") {
			t.Fatalf("expected proxmox_url to be omitted when empty, got %s", string(raw))
		}
	})
}
