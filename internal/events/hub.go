// Package events implements LabDeck's single-loop Proxmox polling and SSE pub/sub hub.
package events

import (
	"cmp"
	"context"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	"labdeck/internal/proxmox"
)

const (
	defaultMinPollInterval  = 2 * time.Second
	defaultMaxBackoff       = 30 * time.Second
	defaultPollTimeout      = 15 * time.Second
	defaultTaskPollInterval = 1 * time.Second
	defaultTransientTTL     = 5 * time.Minute
	unconfiguredErrMsg      = "Proxmox connection not configured"
)

// ResourceFetcher retrieves cluster resource summaries from Proxmox VE.
type ResourceFetcher interface {
	ClusterResources(ctx context.Context) ([]proxmox.Resource, error)
}

// TaskWaiter waits for an asynchronous Proxmox task UPID to finish.
type TaskWaiter interface {
	WaitTask(ctx context.Context, node, upid string, pollInterval time.Duration) (proxmox.TaskStatus, error)
}

// NodeSummary represents a normalized Proxmox node status entry in a Snapshot.
type NodeSummary struct {
	Node    string  `json:"node"`
	Status  string  `json:"status"`
	CPU     float64 `json:"cpu"`
	MaxCPU  int     `json:"max_cpu"`
	Mem     int64   `json:"mem"`
	MaxMem  int64   `json:"max_mem"`
	Disk    int64   `json:"disk"`
	MaxDisk int64   `json:"max_disk"`
	Uptime  int64   `json:"uptime"`
}

// GuestSummary represents a normalized QEMU VM or LXC container entry in a Snapshot.
type GuestSummary struct {
	ID       string   `json:"id"`
	VMID     int      `json:"vmid"`
	Node     string   `json:"node"`
	Type     string   `json:"type"`
	Name     string   `json:"name"`
	Status   string   `json:"status"`
	CPU      float64  `json:"cpu"`
	MaxCPU   int      `json:"max_cpu"`
	Mem      int64    `json:"mem"`
	MaxMem   int64    `json:"max_mem"`
	Disk     int64    `json:"disk"`
	MaxDisk  int64    `json:"max_disk"`
	Uptime   int64    `json:"uptime"`
	Tags     []string `json:"tags"`
	Template bool     `json:"template"`
	Lock     string   `json:"lock"`
}

// Snapshot is the state payload pushed to SSE clients and returned by the hub.
type Snapshot struct {
	Nodes               []NodeSummary  `json:"nodes"`
	Guests              []GuestSummary `json:"guests"`
	Connected           bool           `json:"connected"`
	Configured          bool           `json:"configured"`
	ReadOnly            bool           `json:"read_only"`
	PollIntervalSeconds int            `json:"poll_interval_seconds"`
	LastUpdated         *time.Time     `json:"last_updated"`
	Error               string         `json:"error"`
	ProxmoxURL          string         `json:"proxmox_url,omitempty"`
}

// Option configures optional Hub parameters.
type Option func(*Hub)

// WithProxmoxURL sets the sanitized Proxmox origin URL included in published Snapshots.
func WithProxmoxURL(rawURL string) Option {
	return func(h *Hub) {
		h.proxmoxURL = proxmox.SanitizeOriginURL(rawURL)
	}
}

func withMinPollInterval(d time.Duration) Option {
	return func(h *Hub) {
		if d > 0 {
			h.minPollInterval = d
		}
	}
}

func withMaxBackoff(d time.Duration) Option {
	return func(h *Hub) {
		if d > 0 {
			h.maxBackoff = d
		}
	}
}

func withPollTimeout(d time.Duration) Option {
	return func(h *Hub) {
		if d > 0 {
			h.pollTimeout = d
		}
	}
}

func withTaskPollInterval(d time.Duration) Option {
	return func(h *Hub) {
		if d > 0 {
			h.taskPollInterval = d
		}
	}
}

type guestKey struct {
	node      string
	guestType proxmox.GuestType
	vmid      int
}

func makeGuestKey(node string, guestType proxmox.GuestType, vmid int) guestKey {
	return guestKey{node: node, guestType: guestType, vmid: vmid}
}

type transientOverride struct {
	status    string
	upid      string
	expiresAt time.Time
}

// Hub polls Proxmox in a single background loop and fans out Snapshots to subscribers.
type Hub struct {
	fetcher          ResourceFetcher
	pollInterval     time.Duration
	minPollInterval  time.Duration
	maxBackoff       time.Duration
	pollTimeout      time.Duration
	taskPollInterval time.Duration
	proxmoxURL       string
	logger           *slog.Logger

	mu          sync.RWMutex
	snapshot    Snapshot
	lastGuests  []GuestSummary
	overrides   map[guestKey]transientOverride
	subscribers map[uint64]chan Snapshot
	nextSubID   uint64
	runCtx      context.Context
	stopping    bool

	refreshCh chan struct{}
	wg        sync.WaitGroup
	startOnce sync.Once
	done      chan struct{}
}

// NewHub creates a polling and pub/sub Hub. If fetcher is nil, the hub starts in
// unconfigured mode and Start closes Done immediately without launching a loop.
func NewHub(fetcher ResourceFetcher, pollInterval time.Duration, readOnly bool, logger *slog.Logger, opts ...Option) *Hub {
	if logger == nil {
		logger = slog.Default()
	}

	h := &Hub{
		fetcher:          fetcher,
		minPollInterval:  defaultMinPollInterval,
		maxBackoff:       defaultMaxBackoff,
		pollTimeout:      defaultPollTimeout,
		taskPollInterval: defaultTaskPollInterval,
		logger:           logger,
		overrides:        make(map[guestKey]transientOverride),
		subscribers:      make(map[uint64]chan Snapshot),
		refreshCh:        make(chan struct{}, 1),
		done:             make(chan struct{}),
	}

	for _, opt := range opts {
		if opt != nil {
			opt(h)
		}
	}

	if pollInterval < h.minPollInterval {
		pollInterval = h.minPollInterval
	}
	if h.maxBackoff < pollInterval {
		h.maxBackoff = pollInterval
	}
	h.pollInterval = pollInterval

	initial := Snapshot{
		Nodes:               []NodeSummary{},
		Guests:              []GuestSummary{},
		Connected:           false,
		Configured:          fetcher != nil,
		ReadOnly:            readOnly,
		PollIntervalSeconds: int(pollInterval / time.Second),
		LastUpdated:         nil,
		ProxmoxURL:          h.proxmoxURL,
	}
	if fetcher == nil {
		initial.Error = unconfiguredErrMsg
	}
	h.snapshot = initial

	return h
}

// Start launches the background polling loop once. Subsequent calls are no-ops.
func (h *Hub) Start(ctx context.Context) {
	if ctx == nil {
		ctx = context.Background()
	}
	h.startOnce.Do(func() {
		if h.fetcher == nil {
			close(h.done)
			return
		}
		h.mu.Lock()
		h.runCtx = ctx
		h.mu.Unlock()
		go h.run(ctx)
	})
}

// Done returns a channel that is closed when the hub's polling loop exits.
func (h *Hub) Done() <-chan struct{} {
	return h.done
}

// TriggerRefresh requests an immediate upstream poll without waiting for the next timer tick.
func (h *Hub) TriggerRefresh() {
	select {
	case h.refreshCh <- struct{}{}:
	default:
	}
}

// TrackTask records a transient power transition ("starting"/"stopping") for a guest,
// immediately broadcasts the updated snapshot, and watches the upstream task UPID if
// the fetcher implements TaskWaiter.
func (h *Hub) TrackTask(node string, guestType proxmox.GuestType, vmid int, action proxmox.PowerAction, upid string) {
	transientStatus, ok := transientStatusForAction(action)
	if !ok {
		return
	}

	now := time.Now()
	key := makeGuestKey(node, guestType, vmid)

	var (
		taskWaiter    TaskWaiter
		waitParentCtx context.Context
	)

	h.mu.Lock()
	h.overrides[key] = transientOverride{
		status:    transientStatus,
		upid:      upid,
		expiresAt: now.Add(defaultTransientTTL),
	}
	next := cloneSnapshot(h.snapshot)
	next.Guests = h.baseGuestsWithOverridesLocked(now)
	h.broadcastLocked(next)

	if waiter, implements := h.fetcher.(TaskWaiter); implements && upid != "" && !h.stopping && h.runCtx != nil && h.runCtx.Err() == nil {
		h.wg.Add(1)
		taskWaiter = waiter
		waitParentCtx = h.runCtx
	}
	h.mu.Unlock()

	if taskWaiter == nil {
		return
	}

	go h.watchTask(waitParentCtx, taskWaiter, key, node, upid)
}

func (h *Hub) watchTask(parentCtx context.Context, waiter TaskWaiter, key guestKey, node, upid string) {
	defer h.wg.Done()

	waitCtx, cancel := context.WithTimeout(parentCtx, defaultTransientTTL)
	defer cancel()

	_, err := waiter.WaitTask(waitCtx, node, upid, h.taskPollInterval)
	if parentCtx.Err() != nil {
		return
	}
	if err != nil {
		h.logger.Warn("proxmox task failed", "node", node, "vmid", key.vmid, "upid", upid, "reason", safeErrorMessage(err))
	}

	now := time.Now()
	h.mu.Lock()
	if ov, exists := h.overrides[key]; exists && ov.upid == upid {
		delete(h.overrides, key)
		if err != nil && h.lastGuests != nil {
			next := cloneSnapshot(h.snapshot)
			next.Guests = h.applyOverridesLocked(cloneGuests(h.lastGuests), now)
			h.broadcastLocked(next)
		}
	}
	h.mu.Unlock()

	h.TriggerRefresh()
}

// Snapshot returns a deep copy of the latest cached Snapshot.
func (h *Hub) Snapshot() Snapshot {
	h.mu.RLock()
	snap := cloneSnapshot(h.snapshot)
	h.mu.RUnlock()
	return snap
}

// Subscribe registers a subscriber channel (capacity 1) and returns an idempotent
// unsubscribe function that removes the subscriber and closes its channel.
func (h *Hub) Subscribe() (<-chan Snapshot, func()) {
	ch := make(chan Snapshot, 1)

	h.mu.Lock()
	id := h.nextSubID
	h.nextSubID++
	h.subscribers[id] = ch
	h.mu.Unlock()

	var once sync.Once
	unsubscribe := func() {
		once.Do(func() {
			h.mu.Lock()
			if existing, ok := h.subscribers[id]; ok {
				delete(h.subscribers, id)
				close(existing)
			}
			h.mu.Unlock()
		})
	}

	return ch, unsubscribe
}

func (h *Hub) run(ctx context.Context) {
	defer func() {
		h.mu.Lock()
		h.stopping = true
		h.mu.Unlock()
		h.wg.Wait()
		close(h.done)
	}()

	backoff := h.pollInterval
	wasConnected := false

	for {
		if ctx.Err() != nil {
			return
		}

		pollCtx, cancel := context.WithTimeout(ctx, h.pollTimeout)
		resources, err := h.fetcher.ClusterResources(pollCtx)
		cancel()

		if ctx.Err() != nil {
			return
		}

		if err != nil {
			backoff *= 2
			if backoff > h.maxBackoff {
				backoff = h.maxBackoff
			}
			safeMsg := safeErrorMessage(err)
			h.logger.Warn("proxmox poll failed", "reason", safeMsg, "backoff_ms", backoff.Milliseconds())
			h.recordPollError(safeMsg)
			wasConnected = false
		} else {
			nodes, guests := normalizeResources(resources)
			backoff = h.pollInterval
			h.recordPollSuccess(nodes, guests, time.Now())
			if !wasConnected {
				h.logger.Info("proxmox poll connected", "nodes", len(nodes), "guests", len(guests))
				wasConnected = true
			}
		}

		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			stopTimer(timer)
			return
		case <-h.refreshCh:
			stopTimer(timer)
		case <-timer.C:
		}
	}
}

func stopTimer(t *time.Timer) {
	if !t.Stop() {
		select {
		case <-t.C:
		default:
		}
	}
}

func (h *Hub) recordPollSuccess(nodes []NodeSummary, guests []GuestSummary, now time.Time) {
	nowUTC := now.UTC()
	h.mu.Lock()
	h.lastGuests = cloneGuests(guests)
	next := Snapshot{
		Nodes:               nodes,
		Guests:              h.applyOverridesLocked(guests, now),
		Connected:           true,
		Configured:          h.snapshot.Configured,
		ReadOnly:            h.snapshot.ReadOnly,
		PollIntervalSeconds: h.snapshot.PollIntervalSeconds,
		LastUpdated:         &nowUTC,
		Error:               "",
		ProxmoxURL:          h.proxmoxURL,
	}
	h.broadcastLocked(next)
	h.mu.Unlock()
}

func (h *Hub) recordPollError(safeMsg string) {
	now := time.Now()
	h.mu.Lock()
	next := cloneSnapshot(h.snapshot)
	next.Guests = h.baseGuestsWithOverridesLocked(now)
	next.Connected = false
	next.Error = safeMsg
	h.broadcastLocked(next)
	h.mu.Unlock()
}

func (h *Hub) baseGuestsWithOverridesLocked(now time.Time) []GuestSummary {
	if h.lastGuests != nil {
		return h.applyOverridesLocked(cloneGuests(h.lastGuests), now)
	}
	return h.applyOverridesLocked(cloneGuests(h.snapshot.Guests), now)
}

func (h *Hub) applyOverridesLocked(guests []GuestSummary, now time.Time) []GuestSummary {
	for k, ov := range h.overrides {
		if !ov.expiresAt.After(now) {
			delete(h.overrides, k)
		}
	}
	if len(h.overrides) == 0 {
		return guests
	}
	for i := range guests {
		k := makeGuestKey(guests[i].Node, proxmox.GuestType(guests[i].Type), guests[i].VMID)
		if ov, ok := h.overrides[k]; ok {
			guests[i].Status = ov.status
		}
	}
	return guests
}

func transientStatusForAction(action proxmox.PowerAction) (string, bool) {
	switch action {
	case proxmox.ActionStart, proxmox.ActionReboot:
		return "starting", true
	case proxmox.ActionShutdown, proxmox.ActionStop:
		return "stopping", true
	default:
		return "", false
	}
}

func (h *Hub) broadcastLocked(next Snapshot) {
	h.snapshot = cloneSnapshot(next)
	for _, ch := range h.subscribers {
		// Drain any unread stale snapshot so slow clients get the newest state without blocking.
		select {
		case <-ch:
		default:
		}
		ch <- cloneSnapshot(next)
	}
}

func normalizeResources(resources []proxmox.Resource) ([]NodeSummary, []GuestSummary) {
	nodes := []NodeSummary{}
	guests := []GuestSummary{}

	for _, r := range resources {
		switch {
		case r.Type == "node":
			nodes = append(nodes, NodeSummary{
				Node:    r.Node,
				Status:  strings.ToLower(strings.TrimSpace(r.Status)),
				CPU:     r.CPU,
				MaxCPU:  r.MaxCPU,
				Mem:     r.Mem,
				MaxMem:  r.MaxMem,
				Disk:    r.Disk,
				MaxDisk: r.MaxDisk,
				Uptime:  r.Uptime,
			})
		case r.IsGuest():
			tags := r.TagList()
			if tags == nil {
				tags = []string{}
			}
			guests = append(guests, GuestSummary{
				ID:       r.ID,
				VMID:     r.VMID,
				Node:     r.Node,
				Type:     r.Type,
				Name:     r.Name,
				Status:   normalizeGuestStatus(r.Status),
				CPU:      r.CPU,
				MaxCPU:   r.MaxCPU,
				Mem:      r.Mem,
				MaxMem:   r.MaxMem,
				Disk:     r.Disk,
				MaxDisk:  r.MaxDisk,
				Uptime:   r.Uptime,
				Tags:     tags,
				Template: r.Template != 0,
				Lock:     r.Lock,
			})
		}
	}

	slices.SortFunc(nodes, func(a, b NodeSummary) int {
		return cmp.Compare(a.Node, b.Node)
	})
	slices.SortFunc(guests, func(a, b GuestSummary) int {
		if c := cmp.Compare(a.Node, b.Node); c != 0 {
			return c
		}
		if c := cmp.Compare(a.VMID, b.VMID); c != 0 {
			return c
		}
		return cmp.Compare(a.ID, b.ID)
	})

	return nodes, guests
}

func normalizeGuestStatus(raw string) string {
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

func safeErrorMessage(err error) string {
	switch {
	case errors.Is(err, proxmox.ErrTLS):
		return "TLS verification failed for Proxmox host"
	case errors.Is(err, proxmox.ErrUnauthorized):
		return "Proxmox API token authentication failed"
	case errors.Is(err, proxmox.ErrForbidden):
		return "Proxmox API token lacks required permissions"
	case errors.Is(err, proxmox.ErrUnreachable):
		return "Unable to reach Proxmox host"
	case errors.Is(err, proxmox.ErrUpstream):
		return "Proxmox API returned an unexpected error"
	default:
		return "Unable to retrieve data from Proxmox"
	}
}

func cloneGuests(src []GuestSummary) []GuestSummary {
	guests := make([]GuestSummary, len(src))
	for i, g := range src {
		tags := make([]string, len(g.Tags))
		copy(tags, g.Tags)
		g.Tags = tags
		guests[i] = g
	}
	return guests
}

func cloneSnapshot(s Snapshot) Snapshot {
	nodes := make([]NodeSummary, len(s.Nodes))
	copy(nodes, s.Nodes)

	guests := cloneGuests(s.Guests)

	var lastUpdated *time.Time
	if s.LastUpdated != nil {
		t := *s.LastUpdated
		lastUpdated = &t
	}

	return Snapshot{
		Nodes:               nodes,
		Guests:              guests,
		Connected:           s.Connected,
		Configured:          s.Configured,
		ReadOnly:            s.ReadOnly,
		PollIntervalSeconds: s.PollIntervalSeconds,
		LastUpdated:         lastUpdated,
		Error:               s.Error,
		ProxmoxURL:          s.ProxmoxURL,
	}
}
