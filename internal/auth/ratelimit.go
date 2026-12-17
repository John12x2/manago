package auth

import (
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

const (
	freeFailures      = 5
	baseBackoff       = 2 * time.Second
	maxBackoff        = 15 * time.Minute
	entryTTL          = 30 * time.Minute
	defaultMaxEntries = 4096
)

type rateEntry struct {
	failures     int
	lastAttempt  time.Time
	blockedUntil time.Time
}

// RateLimiterOption configures optional RateLimiter behavior.
type RateLimiterOption func(*RateLimiter)

// WithRateNow overrides the clock function used by RateLimiter (primarily for testing).
func WithRateNow(fn func() time.Time) RateLimiterOption {
	return func(rl *RateLimiter) {
		if fn != nil {
			rl.now = fn
		}
	}
}

// WithMaxEntries sets the maximum number of IP entries retained in memory.
func WithMaxEntries(n int) RateLimiterOption {
	return func(rl *RateLimiter) {
		if n <= 0 {
			rl.maxEntries = defaultMaxEntries
			return
		}
		rl.maxEntries = n
	}
}

// RateLimiter tracks failed login attempts per IP with exponential backoff.
type RateLimiter struct {
	mu         sync.Mutex
	entries    map[string]rateEntry
	maxEntries int
	now        func() time.Time
}

// NewRateLimiter creates an IP-based exponential backoff rate limiter.
func NewRateLimiter(opts ...RateLimiterOption) *RateLimiter {
	rl := &RateLimiter{
		entries:    make(map[string]rateEntry),
		maxEntries: defaultMaxEntries,
		now:        time.Now,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(rl)
		}
	}
	return rl
}

// Allow reports whether ip is currently allowed to attempt authentication and any remaining cooldown duration.
func (rl *RateLimiter) Allow(ip string) (bool, time.Duration) {
	key := normalizeIP(ip)

	rl.mu.Lock()
	defer rl.mu.Unlock()

	entry, ok := rl.entries[key]
	if !ok {
		return true, 0
	}

	now := rl.now()
	if isRateEntryExpired(entry, now) {
		delete(rl.entries, key)
		return true, 0
	}

	if now.Before(entry.blockedUntil) {
		return false, entry.blockedUntil.Sub(now)
	}
	return true, 0
}

// RecordFailure records a failed authentication attempt for ip and returns any enforced backoff duration.
func (rl *RateLimiter) RecordFailure(ip string) time.Duration {
	key := normalizeIP(ip)

	rl.mu.Lock()
	defer rl.mu.Unlock()

	now := rl.now()

	entry, exists := rl.entries[key]
	if exists && isRateEntryExpired(entry, now) {
		delete(rl.entries, key)
		entry = rateEntry{}
		exists = false
	}

	if !exists && len(rl.entries) >= rl.maxEntries {
		rl.pruneExpiredLocked(now)
		if len(rl.entries) >= rl.maxEntries {
			rl.evictOldestLocked()
		}
	}

	entry.failures++
	entry.lastAttempt = now

	var backoff time.Duration
	if entry.failures > freeFailures {
		shift := min(entry.failures-freeFailures-1, 10)
		backoff = baseBackoff << shift
		if backoff > maxBackoff {
			backoff = maxBackoff
		}
		entry.blockedUntil = now.Add(backoff)
	}

	rl.entries[key] = entry
	return backoff
}

// RecordSuccess clears any recorded failure history for ip.
func (rl *RateLimiter) RecordSuccess(ip string) {
	key := normalizeIP(ip)
	rl.mu.Lock()
	delete(rl.entries, key)
	rl.mu.Unlock()
}

func (rl *RateLimiter) pruneExpiredLocked(now time.Time) {
	for k, entry := range rl.entries {
		if isRateEntryExpired(entry, now) {
			delete(rl.entries, k)
		}
	}
}

func (rl *RateLimiter) evictOldestLocked() {
	var oldestKey string
	var oldestEntry rateEntry
	first := true
	for k, entry := range rl.entries {
		if first ||
			entry.lastAttempt.Before(oldestEntry.lastAttempt) ||
			(entry.lastAttempt.Equal(oldestEntry.lastAttempt) && k < oldestKey) {
			oldestKey = k
			oldestEntry = entry
			first = false
		}
	}
	if !first {
		delete(rl.entries, oldestKey)
	}
}

func isRateEntryExpired(entry rateEntry, now time.Time) bool {
	return now.Sub(entry.lastAttempt) > entryTTL && !now.Before(entry.blockedUntil)
}

func normalizeIP(ip string) string {
	ip = strings.TrimSpace(ip)
	if ip == "" {
		return "unknown"
	}
	if addr, err := netip.ParseAddr(ip); err == nil {
		return addr.Unmap().String()
	}
	return ip
}

func parseIPCandidate(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", false
	}
	if addr, err := netip.ParseAddr(raw); err == nil {
		return addr.Unmap().String(), true
	}
	if host, _, err := net.SplitHostPort(raw); err == nil {
		if addr, err := netip.ParseAddr(strings.TrimSpace(host)); err == nil {
			return addr.Unmap().String(), true
		}
	}
	return "", false
}

// ClientIP extracts the normalized client IP address, honoring proxy headers only when trustProxy is true.
func ClientIP(r *http.Request, trustProxy bool) string {
	if r == nil {
		return "unknown"
	}

	if trustProxy {
		if ip, ok := parseIPCandidate(r.Header.Get("X-Real-IP")); ok {
			return ip
		}
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			for part := range strings.SplitSeq(xff, ",") {
				if ip, ok := parseIPCandidate(part); ok {
					return ip
				}
			}
		}
	}

	if ip, ok := parseIPCandidate(r.RemoteAddr); ok {
		return ip
	}
	if trimmed := strings.TrimSpace(r.RemoteAddr); trimmed != "" {
		return trimmed
	}
	return "unknown"
}
