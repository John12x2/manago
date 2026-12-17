package auth

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestHashAndVerifyPassword(t *testing.T) {
	t.Parallel()

	pass := "correct horse 🐎 battery staple"
	h1, err := HashPassword(pass)
	if err != nil {
		t.Fatalf("HashPassword failed: %v", err)
	}
	h2, err := HashPassword(pass)
	if err != nil {
		t.Fatalf("second HashPassword failed: %v", err)
	}

	if h1 == h2 {
		t.Fatal("expected distinct salts to produce different hashes")
	}
	if !strings.HasPrefix(h1, "$argon2id$v=19$m=19456,t=2,p=1$") {
		t.Fatalf("unexpected PHC prefix: %q", h1)
	}
	if err := ValidatePasswordHashFormat(h1); err != nil {
		t.Fatalf("ValidatePasswordHashFormat rejected valid hash: %v", err)
	}

	ok, err := VerifyPassword(pass, h1)
	if err != nil || !ok {
		t.Fatalf("VerifyPassword valid password got (%v, %v), want (true, nil)", ok, err)
	}

	ok, err = VerifyPassword("wrong-password-123", h1)
	if err != nil || ok {
		t.Fatalf("VerifyPassword wrong password got (%v, %v), want (false, nil)", ok, err)
	}
}

func TestPasswordLengthBounds(t *testing.T) {
	t.Parallel()

	if _, err := HashPassword(strings.Repeat("a", MinPasswordLen-1)); err == nil {
		t.Fatal("expected error for password shorter than MinPasswordLen")
	}
	if _, err := HashPassword(strings.Repeat("a", MaxPasswordLen+1)); err == nil {
		t.Fatal("expected error for password longer than MaxPasswordLen")
	}

	minPass := strings.Repeat("a", MinPasswordLen)
	minHash, err := HashPassword(minPass)
	if err != nil {
		t.Fatalf("HashPassword at MinPasswordLen failed: %v", err)
	}
	ok, err := VerifyPassword(minPass, minHash)
	if err != nil || !ok {
		t.Fatalf("VerifyPassword at MinPasswordLen got (%v, %v)", ok, err)
	}

	maxPass := strings.Repeat("b", MaxPasswordLen)
	maxHash, err := HashPassword(maxPass)
	if err != nil {
		t.Fatalf("HashPassword at MaxPasswordLen failed: %v", err)
	}
	ok, err = VerifyPassword(maxPass, maxHash)
	if err != nil || !ok {
		t.Fatalf("VerifyPassword at MaxPasswordLen got (%v, %v)", ok, err)
	}

	if ok, err := VerifyPassword("", minHash); err != nil || ok {
		t.Fatalf("expected (false, nil) for empty password, got (%v, %v)", ok, err)
	}
	if ok, err := VerifyPassword(strings.Repeat("x", MaxPasswordLen+1), minHash); err != nil || ok {
		t.Fatalf("expected (false, nil) for oversized password, got (%v, %v)", ok, err)
	}
}

func TestValidatePasswordHashFormat(t *testing.T) {
	t.Parallel()

	validSalt := base64.RawStdEncoding.EncodeToString(make([]byte, 16))
	validKey := base64.RawStdEncoding.EncodeToString(make([]byte, 32))
	shortSalt := base64.RawStdEncoding.EncodeToString(make([]byte, 8))
	longSalt := base64.RawStdEncoding.EncodeToString(make([]byte, 65))
	shortKey := base64.RawStdEncoding.EncodeToString(make([]byte, 15))
	longKey := base64.RawStdEncoding.EncodeToString(make([]byte, 65))

	cases := []struct {
		name    string
		encoded string
		wantErr bool
	}{
		{"valid_min_bounds", "$argon2id$v=19$m=8192,t=1,p=1$" + validSalt + "$" + validKey, false},
		{"valid_max_bounds", "$argon2id$v=19$m=262144,t=10,p=8$" + validSalt + "$" + validKey, false},
		{"wrong_algo", "$argon2i$v=19$m=19456,t=2,p=1$" + validSalt + "$" + validKey, true},
		{"wrong_version", "$argon2id$v=18$m=19456,t=2,p=1$" + validSalt + "$" + validKey, true},
		{"memory_too_low", "$argon2id$v=19$m=4096,t=2,p=1$" + validSalt + "$" + validKey, true},
		{"memory_too_high", "$argon2id$v=19$m=524288,t=2,p=1$" + validSalt + "$" + validKey, true},
		{"time_too_low", "$argon2id$v=19$m=19456,t=0,p=1$" + validSalt + "$" + validKey, true},
		{"time_too_high", "$argon2id$v=19$m=19456,t=11,p=1$" + validSalt + "$" + validKey, true},
		{"threads_too_low", "$argon2id$v=19$m=19456,t=2,p=0$" + validSalt + "$" + validKey, true},
		{"threads_too_high", "$argon2id$v=19$m=19456,t=2,p=9$" + validSalt + "$" + validKey, true},
		{"salt_too_short", "$argon2id$v=19$m=19456,t=2,p=1$" + shortSalt + "$" + validKey, true},
		{"salt_too_long", "$argon2id$v=19$m=19456,t=2,p=1$" + longSalt + "$" + validKey, true},
		{"key_too_short", "$argon2id$v=19$m=19456,t=2,p=1$" + validSalt + "$" + shortKey, true},
		{"key_too_long", "$argon2id$v=19$m=19456,t=2,p=1$" + validSalt + "$" + longKey, true},
		{"bad_base64", "$argon2id$v=19$m=19456,t=2,p=1$!!!$" + validKey, true},
		{"missing_parts", "$argon2id$v=19$m=19456,t=2,p=1$" + validSalt, true},
		{"bad_param_order", "$argon2id$v=19$t=2,m=19456,p=1$" + validSalt + "$" + validKey, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := ValidatePasswordHashFormat(tc.encoded)
			if (err != nil) != tc.wantErr {
				t.Fatalf("ValidatePasswordHashFormat(%q) err=%v, wantErr=%v", tc.encoded, err, tc.wantErr)
			}
		})
	}
}

func TestVerifyCredentials(t *testing.T) {
	t.Parallel()

	pass := "super-secret-passphrase"
	hash, err := HashPassword(pass)
	if err != nil {
		t.Fatalf("HashPassword failed: %v", err)
	}

	if !VerifyCredentials("admin", pass, "admin", hash) {
		t.Fatal("expected valid credentials to succeed")
	}
	if VerifyCredentials("admin", "wrong-passphrase", "admin", hash) {
		t.Fatal("expected wrong password to fail")
	}
	if VerifyCredentials("other", pass, "admin", hash) {
		t.Fatal("expected wrong username to fail")
	}
	if VerifyCredentials("admin", pass, "admin", "") {
		t.Fatal("expected empty expectedHash to fail")
	}
	if VerifyCredentials("", pass, "", hash) {
		t.Fatal("expected empty expectedUser to fail")
	}
}

func TestSessionStoreLifecycleAndExpiration(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	store := NewStore(10*time.Minute, 25*time.Minute, WithNow(clock), WithMaxSessions(2))

	s1, err := store.Create("admin")
	if err != nil {
		t.Fatalf("Create s1 failed: %v", err)
	}
	if s1.ID == s1.CSRFToken {
		t.Fatal("session ID and CSRFToken must be distinct")
	}
	rawID, err := base64.RawURLEncoding.DecodeString(s1.ID)
	if err != nil || len(rawID) != 32 {
		t.Fatalf("expected 32-byte base64url session ID, got len=%d err=%v", len(rawID), err)
	}
	rawCSRF, err := base64.RawURLEncoding.DecodeString(s1.CSRFToken)
	if err != nil || len(rawCSRF) != 32 {
		t.Fatalf("expected 32-byte base64url CSRF token, got len=%d err=%v", len(rawCSRF), err)
	}

	// Mutating returned copy must not affect stored session.
	s1.Username = "tampered"
	got, ok := store.Get(s1.ID)
	if !ok || got.Username != "admin" {
		t.Fatalf("expected stored username 'admin', got (%v, %v)", got, ok)
	}

	// Reject empty / oversized IDs.
	if _, ok := store.Get(""); ok {
		t.Fatal("expected empty ID lookup to fail")
	}
	if _, ok := store.Get(strings.Repeat("a", 129)); ok {
		t.Fatal("expected oversized ID lookup to fail")
	}

	// Slide idle timeout by advancing 8 minutes.
	now = now.Add(8 * time.Minute)
	got, ok = store.Get(s1.ID)
	if !ok {
		t.Fatal("expected s1 still active before idle timeout")
	}
	if !got.IdleExpiry.Equal(now.Add(10 * time.Minute)) {
		t.Fatalf("expected slid IdleExpiry %v, got %v", now.Add(10*time.Minute), got.IdleExpiry)
	}

	// Slide again at +18m (total elapsed): IdleExpiry must be capped at AbsoluteExpiry (+25m).
	now = now.Add(10 * time.Minute) // t = +18m; previous IdleExpiry was +18m! Wait: +18m == IdleExpiry -> expired!
	if _, ok := store.Get(s1.ID); ok {
		t.Fatal("expected s1 expired exactly at IdleExpiry")
	}

	// Test absolute lifetime cap with continuous sliding before idle expiry.
	s2, err := store.Create("admin")
	if err != nil {
		t.Fatalf("Create s2 failed: %v", err)
	}
	now = now.Add(9 * time.Minute)
	if _, ok := store.Get(s2.ID); !ok {
		t.Fatal("expected s2 active at +9m")
	}
	now = now.Add(9 * time.Minute) // +18m from s2 creation; newIdle (+28m) capped at AbsoluteExpiry (+25m)
	got, ok = store.Get(s2.ID)
	if !ok {
		t.Fatal("expected s2 active at +18m")
	}
	if !got.IdleExpiry.Equal(s2.AbsoluteExpiry) {
		t.Fatalf("expected IdleExpiry capped at AbsoluteExpiry %v, got %v", s2.AbsoluteExpiry, got.IdleExpiry)
	}
	now = s2.AbsoluteExpiry
	if _, ok := store.Get(s2.ID); ok {
		t.Fatal("expected s2 expired at AbsoluteExpiry")
	}
}

func TestSessionStoreEvictionDeleteAndCleanup(t *testing.T) {
	t.Parallel()

	var unixSec atomic.Int64
	unixSec.Store(1700000000)
	clock := func() time.Time { return time.Unix(unixSec.Load(), 0).UTC() }

	store := NewStore(10*time.Minute, 1*time.Hour, WithNow(clock), WithMaxSessions(2))

	s1, err := store.Create("u1")
	if err != nil {
		t.Fatal(err)
	}
	unixSec.Add(1)
	s2, err := store.Create("u2")
	if err != nil {
		t.Fatal(err)
	}
	unixSec.Add(1)
	s3, err := store.Create("u3")
	if err != nil {
		t.Fatal(err)
	}

	if _, ok := store.Get(s1.ID); ok {
		t.Fatal("expected oldest session s1 to be evicted when maxSessions=2")
	}
	if _, ok := store.Get(s2.ID); !ok {
		t.Fatal("expected s2 to remain")
	}
	if _, ok := store.Get(s3.ID); !ok {
		t.Fatal("expected s3 to remain")
	}

	store.Delete(s2.ID)
	if _, ok := store.Get(s2.ID); ok {
		t.Fatal("expected s2 deleted")
	}

	// Verify cleanup goroutine purges expired sessions and exits cleanly on cancel.
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		store.StartCleanup(ctx, 10*time.Millisecond)
		close(done)
	}()

	unixSec.Add(20 * 60) // advance past 10m idle timeout
	time.Sleep(50 * time.Millisecond)

	store.mu.Lock()
	remaining := len(store.sessions)
	store.mu.Unlock()
	if remaining != 0 {
		t.Fatalf("expected cleanup goroutine to purge expired sessions, remaining=%d", remaining)
	}

	cancel()
	select {
	case <-done:
	case <-time.After(1 * time.Second):
		t.Fatal("StartCleanup did not exit cleanly after context cancel")
	}
}

func TestSessionContextAndCookies(t *testing.T) {
	t.Parallel()

	if _, ok := SessionFromContext(context.Background()); ok {
		t.Fatal("expected no session in empty context")
	}

	store := NewStore(1*time.Hour, 2*time.Hour)
	sess, err := store.Create("admin")
	if err != nil {
		t.Fatal(err)
	}

	ctx := WithSession(context.Background(), sess)
	got, ok := SessionFromContext(ctx)
	if !ok || got.ID != sess.ID {
		t.Fatalf("SessionFromContext got (%v, %v)", got, ok)
	}

	rec := httptest.NewRecorder()
	SetSessionCookie(rec, sess, true)
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("expected 1 cookie, got %d", len(cookies))
	}
	c := cookies[0]
	if c.Name != CookieName || c.Value != sess.ID || c.Path != CookiePath {
		t.Fatalf("unexpected cookie metadata: %+v", c)
	}
	if !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteStrictMode {
		t.Fatalf("unexpected cookie security flags: HttpOnly=%v Secure=%v SameSite=%v", c.HttpOnly, c.Secure, c.SameSite)
	}
	if c.MaxAge <= 0 {
		t.Fatalf("expected positive MaxAge, got %d", c.MaxAge)
	}

	// Expired AbsoluteExpiry clamps MaxAge >= 0.
	pastSess := *sess
	pastSess.AbsoluteExpiry = time.Now().Add(-10 * time.Minute)
	recPast := httptest.NewRecorder()
	SetSessionCookie(recPast, &pastSess, false)
	cPast := recPast.Result().Cookies()[0]
	if cPast.MaxAge < 0 || cPast.Secure {
		t.Fatalf("expected clamped MaxAge>=0 and Secure=false, got MaxAge=%d Secure=%v", cPast.MaxAge, cPast.Secure)
	}

	recClear := httptest.NewRecorder()
	ClearSessionCookie(recClear, true)
	cClear := recClear.Result().Cookies()[0]
	if cClear.Name != CookieName || cClear.Path != CookiePath || cClear.MaxAge != -1 || !cClear.HttpOnly || !cClear.Secure || cClear.SameSite != http.SameSiteStrictMode {
		t.Fatalf("unexpected cleared cookie: %+v", cClear)
	}
}

func TestCSRFMiddlewareAndOriginChecks(t *testing.T) {
	t.Parallel()

	sess := &Session{
		ID:        "sess-id",
		Username:  "admin",
		CSRFToken: "valid-csrf-token",
	}

	okHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	mw := CSRFMiddleware(false, nil)(okHandler)

	// Safe methods pass without session/token/origin.
	for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodOptions} {
		req := httptest.NewRequest(method, "https://labdeck.local/api/guests", nil)
		rec := httptest.NewRecorder()
		mw.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("safe method %s got %d, want 200", method, rec.Code)
		}
	}

	mutatingMethods := []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete}
	for _, method := range mutatingMethods {
		// Valid origin + valid CSRF token -> 200.
		req := httptest.NewRequest(method, "https://labdeck.local/api/action", nil)
		req.Host = "labdeck.local"
		req.Header.Set("Origin", "https://labdeck.local")
		req.Header.Set(CSRFHeader, sess.CSRFToken)
		req = req.WithContext(WithSession(req.Context(), sess))
		rec := httptest.NewRecorder()
		mw.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s valid request got %d, want 200", method, rec.Code)
		}

		// Missing X-CSRF-Token -> 403.
		reqMissing := httptest.NewRequest(method, "https://labdeck.local/api/action", nil)
		reqMissing.Host = "labdeck.local"
		reqMissing.Header.Set("Origin", "https://labdeck.local")
		reqMissing = reqMissing.WithContext(WithSession(reqMissing.Context(), sess))
		recMissing := httptest.NewRecorder()
		mw.ServeHTTP(recMissing, reqMissing)
		if recMissing.Code != http.StatusForbidden {
			t.Fatalf("%s missing CSRF token got %d, want 403", method, recMissing.Code)
		}

		// Wrong X-CSRF-Token -> 403.
		reqWrong := httptest.NewRequest(method, "https://labdeck.local/api/action", nil)
		reqWrong.Host = "labdeck.local"
		reqWrong.Header.Set("Origin", "https://labdeck.local")
		reqWrong.Header.Set(CSRFHeader, "wrong-token")
		reqWrong = reqWrong.WithContext(WithSession(reqWrong.Context(), sess))
		recWrong := httptest.NewRecorder()
		mw.ServeHTTP(recWrong, reqWrong)
		if recWrong.Code != http.StatusForbidden {
			t.Fatalf("%s wrong CSRF token got %d, want 403", method, recWrong.Code)
		}
	}

	// Mismatched Origin -> 403.
	reqBadOrigin := httptest.NewRequest(http.MethodPost, "https://labdeck.local/api/action", nil)
	reqBadOrigin.Host = "labdeck.local"
	reqBadOrigin.Header.Set("Origin", "https://evil.example")
	reqBadOrigin.Header.Set(CSRFHeader, sess.CSRFToken)
	reqBadOrigin = reqBadOrigin.WithContext(WithSession(reqBadOrigin.Context(), sess))
	recBadOrigin := httptest.NewRecorder()
	mw.ServeHTTP(recBadOrigin, reqBadOrigin)
	if recBadOrigin.Code != http.StatusForbidden {
		t.Fatalf("mismatched Origin got %d, want 403", recBadOrigin.Code)
	}

	// Origin: null -> 403.
	reqNullOrigin := httptest.NewRequest(http.MethodPost, "https://labdeck.local/api/action", nil)
	reqNullOrigin.Host = "labdeck.local"
	reqNullOrigin.Header.Set("Origin", "null")
	reqNullOrigin.Header.Set(CSRFHeader, sess.CSRFToken)
	reqNullOrigin = reqNullOrigin.WithContext(WithSession(reqNullOrigin.Context(), sess))
	recNullOrigin := httptest.NewRecorder()
	mw.ServeHTTP(recNullOrigin, reqNullOrigin)
	if recNullOrigin.Code != http.StatusForbidden {
		t.Fatalf("null Origin got %d, want 403", recNullOrigin.Code)
	}

	// Sec-Fetch-Site: cross-site without Origin -> 403.
	reqCrossSite := httptest.NewRequest(http.MethodPost, "https://labdeck.local/api/action", nil)
	reqCrossSite.Host = "labdeck.local"
	reqCrossSite.Header.Set("Sec-Fetch-Site", "cross-site")
	reqCrossSite.Header.Set(CSRFHeader, sess.CSRFToken)
	reqCrossSite = reqCrossSite.WithContext(WithSession(reqCrossSite.Context(), sess))
	recCrossSite := httptest.NewRecorder()
	mw.ServeHTTP(recCrossSite, reqCrossSite)
	if recCrossSite.Code != http.StatusForbidden {
		t.Fatalf("cross-site Sec-Fetch-Site got %d, want 403", recCrossSite.Code)
	}

	// Trust proxy vs untrusted proxy for X-Forwarded-Host.
	reqProxy := httptest.NewRequest(http.MethodPost, "http://internal:8080/api/action", nil)
	reqProxy.Host = "internal:8080"
	reqProxy.Header.Set("X-Forwarded-Host", "lab.example.com, proxy.internal")
	reqProxy.Header.Set("Origin", "https://lab.example.com")
	if CheckOrigin(reqProxy, false) {
		t.Fatal("expected CheckOrigin with trustProxy=false to reject X-Forwarded-Host origin")
	}
	if !CheckOrigin(reqProxy, true) {
		t.Fatal("expected CheckOrigin with trustProxy=true to accept X-Forwarded-Host origin")
	}

	// Custom onFail handler invoked.
	customFailCalled := false
	mwCustom := CSRFMiddleware(false, func(w http.ResponseWriter, _ *http.Request) {
		customFailCalled = true
		w.WriteHeader(http.StatusTeapot)
	})(okHandler)
	reqFail := httptest.NewRequest(http.MethodPost, "https://labdeck.local/api/action", nil)
	recFail := httptest.NewRecorder()
	mwCustom.ServeHTTP(recFail, reqFail)
	if !customFailCalled || recFail.Code != http.StatusTeapot {
		t.Fatalf("expected custom onFail handler to run, called=%v code=%d", customFailCalled, recFail.Code)
	}
}

func TestRateLimiterBackoffResetAndClientIP(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	rl := NewRateLimiter(WithRateNow(func() time.Time { return now }), WithMaxEntries(2))
	ip := "192.0.2.10"

	// First 5 failures allowed with 0 backoff.
	for i := 1; i <= 5; i++ {
		if ok, rem := rl.Allow(ip); !ok || rem != 0 {
			t.Fatalf("attempt %d should be allowed, got (%v, %v)", i, ok, rem)
		}
		if backoff := rl.RecordFailure(ip); backoff != 0 {
			t.Fatalf("failure %d should have 0 backoff, got %v", i, backoff)
		}
	}

	// 6th -> 2s, 7th -> 4s, 8th -> 8s.
	expectedBackoffs := []time.Duration{2 * time.Second, 4 * time.Second, 8 * time.Second}
	for idx, want := range expectedBackoffs {
		got := rl.RecordFailure(ip)
		if got != want {
			t.Fatalf("failure %d backoff got %v, want %v", 6+idx, got, want)
		}
		ok, rem := rl.Allow(ip)
		if ok || rem != want {
			t.Fatalf("Allow after failure %d got (%v, %v), want (false, %v)", 6+idx, ok, rem, want)
		}
	}

	// Advance past 8s cooldown -> allowed again.
	now = now.Add(8 * time.Second)
	if ok, rem := rl.Allow(ip); !ok || rem != 0 {
		t.Fatalf("expected unblocked after cooldown, got (%v, %v)", ok, rem)
	}

	// Escalate to cap at 15m.
	var last time.Duration
	for range 12 {
		last = rl.RecordFailure(ip)
	}
	if last != 15*time.Minute {
		t.Fatalf("expected backoff capped at 15m, got %v", last)
	}

	// RecordSuccess resets state immediately.
	rl.RecordSuccess(ip)
	if ok, rem := rl.Allow(ip); !ok || rem != 0 {
		t.Fatalf("expected allowed immediately after RecordSuccess, got (%v, %v)", ok, rem)
	}

	// ClientIP extraction with trustProxy false vs true.
	req := httptest.NewRequest(http.MethodPost, "/api/login", nil)
	req.RemoteAddr = "198.51.100.2:43210"
	req.Header.Set("X-Real-IP", "203.0.113.5")
	req.Header.Set("X-Forwarded-For", "203.0.113.9, 10.0.0.1")

	if got := ClientIP(req, false); got != "198.51.100.2" {
		t.Fatalf("ClientIP trustProxy=false got %q, want 198.51.100.2", got)
	}
	if got := ClientIP(req, true); got != "203.0.113.5" {
		t.Fatalf("ClientIP trustProxy=true with X-Real-IP got %q, want 203.0.113.5", got)
	}

	req.Header.Del("X-Real-IP")
	req.Header.Set("X-Forwarded-For", "invalid-ip, 203.0.113.9, 10.0.0.1")
	if got := ClientIP(req, true); got != "203.0.113.9" {
		t.Fatalf("ClientIP trustProxy=true with XFF got %q, want 203.0.113.9", got)
	}

	reqEmpty := httptest.NewRequest(http.MethodPost, "/api/login", nil)
	reqEmpty.RemoteAddr = ""
	if got := ClientIP(reqEmpty, false); got != "unknown" {
		t.Fatalf("ClientIP empty RemoteAddr got %q, want unknown", got)
	}
}
