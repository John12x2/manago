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
	defaultMinPollInterval = 2 * time.Second
	defaultMaxBackoff      = 30 * time.Second
	defaultPollTimeout     = 15 * time.Second
	unconfiguredErrMsg     = "Proxmox connection not configured"
)

// ResourceFetcher retrieves cluster resource summaries from Proxmox VE.
type ResourceFetcher interface {
	ClusterResources(ctx context.Context) ([]proxmox.Resource, error)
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
}

// Option configures optional Hub parameters.
type Option func(*Hub)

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

// Hub polls Proxmox in a single background loop and fans out Snapshots to subscribers.
type Hub struct {
	fetcher         ResourceFetcher
	pollInterval    time.Duration
	minPollInterval time.Duration
	maxBackoff      time.Duration
	pollTimeout     time.Duration
	logger          *slog.Logger

	mu          sync.RWMutex
	snapshot    Snapshot
	subscribers map[uint64]chan Snapshot
	nextSubID   uint64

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
		fetcher:         fetcher,
		minPollInterval: defaultMinPollInterval,
		maxBackoff:      defaultMaxBackoff,
		pollTimeout:     defaultPollTimeout,
		logger:          logger,
		subscribers:     make(map[uint64]chan Snapshot),
		done:            make(chan struct{}),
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
		go h.run(ctx)
	})
}

// Done returns a channel that is closed when the hub's polling loop exits.
func (h *Hub) Done() <-chan struct{} {
	return h.done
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
	defer close(h.done)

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
			h.recordPollSuccess(nodes, guests, time.Now().UTC())
			if !wasConnected {
				h.logger.Info("proxmox poll connected", "nodes", len(nodes), "guests", len(guests))
				wasConnected = true
			}
		}

		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func (h *Hub) recordPollSuccess(nodes []NodeSummary, guests []GuestSummary, nowUTC time.Time) {
	h.mu.Lock()
	next := Snapshot{
		Nodes:               nodes,
		Guests:              guests,
		Connected:           true,
		Configured:          h.snapshot.Configured,
		ReadOnly:            h.snapshot.ReadOnly,
		PollIntervalSeconds: h.snapshot.PollIntervalSeconds,
		LastUpdated:         &nowUTC,
		Error:               "",
	}
	h.broadcastLocked(next)
	h.mu.Unlock()
}

func (h *Hub) recordPollError(safeMsg string) {
	h.mu.Lock()
	next := cloneSnapshot(h.snapshot)
	next.Connected = false
	next.Error = safeMsg
	h.broadcastLocked(next)
	h.mu.Unlock()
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

func cloneSnapshot(s Snapshot) Snapshot {
	nodes := make([]NodeSummary, len(s.Nodes))
	copy(nodes, s.Nodes)

	guests := make([]GuestSummary, len(s.Guests))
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

	return Snapshot{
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
