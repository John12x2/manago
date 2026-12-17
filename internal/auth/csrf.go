package auth

import (
	"crypto/subtle"
	"net/http"
	"net/url"
	"strings"
)

// CSRFHeader is the HTTP request header carrying the per-session anti-CSRF token.
const CSRFHeader = "X-CSRF-Token"

// IsSafeMethod reports whether method is an HTTP method without state-changing semantics.
func IsSafeMethod(method string) bool {
	switch strings.ToUpper(method) {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	default:
		return false
	}
}

// ExpectedHost determines the expected target host for origin checks, honoring X-Forwarded-Host only when trustProxy is true.
func ExpectedHost(r *http.Request, trustProxy bool) string {
	if r == nil {
		return ""
	}
	if trustProxy {
		if fwd := r.Header.Get("X-Forwarded-Host"); fwd != "" {
			first, _, _ := strings.Cut(fwd, ",")
			if host := strings.TrimSpace(first); host != "" {
				return host
			}
		}
	}
	return strings.TrimSpace(r.Host)
}

// CheckOrigin validates request origin headers against the expected host for CSRF defense-in-depth.
func CheckOrigin(r *http.Request, trustProxy bool) bool {
	expectedHost := ExpectedHost(r, trustProxy)
	if expectedHost == "" {
		return false
	}

	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
		if strings.EqualFold(origin, "null") {
			return false
		}
		u, err := url.Parse(origin)
		if err != nil {
			return false
		}
		scheme := strings.ToLower(u.Scheme)
		if (scheme != "http" && scheme != "https") || u.Host == "" {
			return false
		}
		return strings.EqualFold(u.Host, expectedHost)
	}

	if strings.EqualFold(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")), "cross-site") {
		return false
	}

	if referer := strings.TrimSpace(r.Header.Get("Referer")); referer != "" {
		u, err := url.Parse(referer)
		if err != nil {
			return false
		}
		scheme := strings.ToLower(u.Scheme)
		if (scheme != "http" && scheme != "https") || u.Host == "" {
			return false
		}
		return strings.EqualFold(u.Host, expectedHost)
	}

	return true
}

// CheckCSRFToken validates the request's X-CSRF-Token header against sess.CSRFToken in constant time.
func CheckCSRFToken(r *http.Request, sess *Session) bool {
	if r == nil || sess == nil || sess.CSRFToken == "" {
		return false
	}
	token := r.Header.Get(CSRFHeader)
	if token == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(token), []byte(sess.CSRFToken)) == 1
}

// CSRFMiddleware enforces Origin and per-session X-CSRF-Token validation on state-changing HTTP requests.
func CSRFMiddleware(trustProxy bool, onFail func(http.ResponseWriter, *http.Request)) func(http.Handler) http.Handler {
	fail := onFail
	if fail == nil {
		fail = func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "forbidden", http.StatusForbidden)
		}
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if IsSafeMethod(r.Method) {
				next.ServeHTTP(w, r)
				return
			}

			if !CheckOrigin(r, trustProxy) {
				fail(w, r)
				return
			}

			sess, ok := SessionFromContext(r.Context())
			if !ok || !CheckCSRFToken(r, sess) {
				fail(w, r)
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}
