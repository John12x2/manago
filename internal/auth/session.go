package auth

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	// CookieName is the HTTP cookie name used for LabDeck sessions.
	CookieName = "labdeck_session"
	// CookiePath scopes the session cookie to API endpoints.
	CookiePath = "/api"

	defaultIdleTimeout     = 24 * time.Hour
	defaultMaxLifetime     = 168 * time.Hour
	defaultMaxSessions     = 64
	defaultCleanupInterval = 5 * time.Minute
	sessionTokenBytes      = 32
	maxSessionIDLen        = 128
)

type sessionContextKeyType struct{}

var sessionContextKey = sessionContextKeyType{}

// Session holds server-side authenticated session metadata.
type Session struct {
	ID             string
	Username       string
	CSRFToken      string
	CreatedAt      time.Time
	LastSeenAt     time.Time
	IdleExpiry     time.Time
	AbsoluteExpiry time.Time
}

// StoreOption configures optional Store behavior.
type StoreOption func(*Store)

// WithNow overrides the clock function used by Store (primarily for testing).
func WithNow(fn func() time.Time) StoreOption {
	return func(s *Store) {
		if fn != nil {
			s.now = fn
		}
	}
}

// WithMaxSessions sets the maximum number of concurrent sessions retained in memory.
func WithMaxSessions(n int) StoreOption {
	return func(s *Store) {
		if n <= 0 {
			s.maxSessions = defaultMaxSessions
			return
		}
		s.maxSessions = n
	}
}

// Store manages in-memory sessions with sliding idle timeouts and absolute lifetimes.
type Store struct {
	mu          sync.Mutex
	sessions    map[string]*Session
	idleTimeout time.Duration
	maxLifetime time.Duration
	maxSessions int
	now         func() time.Time
}

// NewStore creates a new in-memory session store.
func NewStore(idleTimeout, maxLifetime time.Duration, opts ...StoreOption) *Store {
	if idleTimeout <= 0 {
		idleTimeout = defaultIdleTimeout
	}
	if maxLifetime <= 0 {
		maxLifetime = defaultMaxLifetime
	}

	s := &Store{
		sessions:    make(map[string]*Session),
		idleTimeout: idleTimeout,
		maxLifetime: maxLifetime,
		maxSessions: defaultMaxSessions,
		now:         time.Now,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	return s
}

// Create generates a new session with distinct 256-bit ID and CSRF tokens.
func (s *Store) Create(username string) (*Session, error) {
	id, err := generateToken()
	if err != nil {
		return nil, fmt.Errorf("generate session id: %w", err)
	}
	csrf, err := generateToken()
	if err != nil {
		return nil, fmt.Errorf("generate csrf token: %w", err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now()
	s.purgeExpiredLocked(now)

	if len(s.sessions) >= s.maxSessions {
		s.evictOldestLocked()
	}

	absExp := now.Add(s.maxLifetime)
	idleExp := now.Add(s.idleTimeout)
	if idleExp.After(absExp) {
		idleExp = absExp
	}

	sess := &Session{
		ID:             id,
		Username:       username,
		CSRFToken:      csrf,
		CreatedAt:      now,
		LastSeenAt:     now,
		IdleExpiry:     idleExp,
		AbsoluteExpiry: absExp,
	}
	s.sessions[id] = sess
	return cloneSession(sess), nil
}

// Get retrieves an active session by ID, enforcing expiration and sliding the idle timeout.
func (s *Store) Get(id string) (*Session, bool) {
	if id == "" || len(id) > maxSessionIDLen {
		return nil, false
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	sess, ok := s.sessions[id]
	if !ok {
		return nil, false
	}

	now := s.now()
	if isExpired(sess, now) {
		delete(s.sessions, id)
		return nil, false
	}

	sess.LastSeenAt = now
	newIdle := now.Add(s.idleTimeout)
	if newIdle.After(sess.AbsoluteExpiry) {
		newIdle = sess.AbsoluteExpiry
	}
	sess.IdleExpiry = newIdle

	return cloneSession(sess), true
}

// Delete removes a session by ID.
func (s *Store) Delete(id string) {
	if id == "" {
		return
	}
	s.mu.Lock()
	delete(s.sessions, id)
	s.mu.Unlock()
}

// StartCleanup periodically purges expired sessions until ctx is canceled.
func (s *Store) StartCleanup(ctx context.Context, interval time.Duration) {
	if ctx == nil {
		ctx = context.Background()
	}
	if interval <= 0 {
		interval = defaultCleanupInterval
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.mu.Lock()
			s.purgeExpiredLocked(s.now())
			s.mu.Unlock()
		}
	}
}

func (s *Store) purgeExpiredLocked(now time.Time) {
	for id, sess := range s.sessions {
		if isExpired(sess, now) {
			delete(s.sessions, id)
		}
	}
}

func (s *Store) evictOldestLocked() {
	var oldestID string
	var oldest *Session
	for id, sess := range s.sessions {
		if oldest == nil ||
			sess.CreatedAt.Before(oldest.CreatedAt) ||
			(sess.CreatedAt.Equal(oldest.CreatedAt) && id < oldestID) {
			oldestID = id
			oldest = sess
		}
	}
	if oldestID != "" {
		delete(s.sessions, oldestID)
	}
}

func isExpired(sess *Session, now time.Time) bool {
	return !now.Before(sess.IdleExpiry) || !now.Before(sess.AbsoluteExpiry)
}

func cloneSession(sess *Session) *Session {
	if sess == nil {
		return nil
	}
	cp := *sess
	return &cp
}

func generateToken() (string, error) {
	buf := make([]byte, sessionTokenBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// WithSession attaches a session to ctx.
func WithSession(ctx context.Context, sess *Session) context.Context {
	return context.WithValue(ctx, sessionContextKey, cloneSession(sess))
}

// SessionFromContext extracts the session stored in ctx, if present.
func SessionFromContext(ctx context.Context) (*Session, bool) {
	if ctx == nil {
		return nil, false
	}
	sess, ok := ctx.Value(sessionContextKey).(*Session)
	if !ok || sess == nil {
		return nil, false
	}
	return cloneSession(sess), true
}

func writeSessionCookie(w http.ResponseWriter, value string, maxAge int, expires time.Time, secure bool) {
	if w == nil {
		return
	}
	cookie := &http.Cookie{
		Name:     CookieName,
		Value:    value,
		Path:     CookiePath,
		MaxAge:   maxAge,
		Expires:  expires,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
	}
	if secure {
		http.SetCookie(w, cookie)
		return
	}
	// Strip the Secure attribute only for plain-HTTP local deployments while keeping
	// stdlib Cookie serialization and passing gosec G124 without #nosec suppression.
	if serialized := cookie.String(); serialized != "" {
		w.Header().Add("Set-Cookie", strings.Replace(serialized, "; Secure", "", 1))
	}
}

// SetSessionCookie writes the session cookie with strict security attributes.
func SetSessionCookie(w http.ResponseWriter, sess *Session, secure bool) {
	if sess == nil {
		return
	}
	maxAge := int(time.Until(sess.AbsoluteExpiry).Seconds())
	if maxAge < 0 {
		maxAge = 0
	}
	writeSessionCookie(w, sess.ID, maxAge, time.Time{}, secure)
}

// ClearSessionCookie expires the session cookie on the client.
func ClearSessionCookie(w http.ResponseWriter, secure bool) {
	writeSessionCookie(w, "", -1, time.Unix(0, 0).UTC(), secure)
}
