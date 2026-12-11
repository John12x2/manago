// Package proxmox provides validation, types, error handling, and API access for Proxmox VE.
package proxmox

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

const redactedMarker = "[REDACTED]"

var (
	// ErrReadOnly indicates a write operation was attempted while read-only mode is enabled.
	ErrReadOnly = errors.New("proxmox client is in read-only mode")
	// ErrUnauthorized indicates upstream authentication with the Proxmox API token failed.
	ErrUnauthorized = errors.New("proxmox authentication failed")
	// ErrForbidden indicates the configured Proxmox token lacks permission for the operation.
	ErrForbidden = errors.New("proxmox permission denied")
	// ErrNotFound indicates the requested Proxmox node, guest, snapshot, or task was not found.
	ErrNotFound = errors.New("proxmox resource not found")
	// ErrUnreachable indicates the upstream Proxmox host could not be reached.
	ErrUnreachable = errors.New("proxmox host unreachable")
	// ErrTLS indicates a TLS handshake or certificate verification error occurred.
	ErrTLS = errors.New("proxmox TLS verification failed")
	// ErrInvalidInput indicates caller-supplied parameters failed server-side validation.
	ErrInvalidInput = errors.New("invalid proxmox input")
	// ErrTaskFailed indicates an upstream Proxmox background task completed with an error status.
	ErrTaskFailed = errors.New("proxmox task failed")
	// ErrUpstream indicates an unexpected upstream Proxmox API error response.
	ErrUpstream = errors.New("proxmox upstream error")
)

var (
	pveTokenPattern = regexp.MustCompile(`(?i)PVEAPIToken=[^\s"']+`)

	knownSentinels = []error{
		ErrReadOnly,
		ErrUnauthorized,
		ErrForbidden,
		ErrNotFound,
		ErrUnreachable,
		ErrTLS,
		ErrInvalidInput,
		ErrTaskFailed,
		ErrUpstream,
		context.Canceled,
		context.DeadlineExceeded,
	}
)

// APIError represents a sanitized error returned by an upstream Proxmox VE API call.
// Message must never contain raw upstream HTTP response bodies or API tokens.
type APIError struct {
	StatusCode int
	Sentinel   error
	Message    string
}

// Error implements the error interface without exposing raw upstream bodies or secrets.
func (e APIError) Error() string {
	msg := e.Message
	if msg == "" && e.Sentinel != nil {
		msg = e.Sentinel.Error()
	}
	if e.StatusCode > 0 {
		if msg != "" {
			return fmt.Sprintf("proxmox api error (status %d): %s", e.StatusCode, msg)
		}
		return fmt.Sprintf("proxmox api error (status %d)", e.StatusCode)
	}
	if msg != "" {
		return fmt.Sprintf("proxmox api error: %s", msg)
	}
	return "proxmox api error"
}

// Unwrap returns the underlying sentinel error for errors.Is matching.
func (e APIError) Unwrap() error {
	return e.Sentinel
}

type sanitizedError struct {
	msg   string
	cause error
}

func (e *sanitizedError) Error() string {
	return e.msg
}

func (e *sanitizedError) Unwrap() error {
	return e.cause
}

// scrubString replaces any PVEAPIToken=... substring and any occurrence of a non-empty
// secret in s with [REDACTED].
func scrubString(s, secret string) string {
	if s == "" {
		return ""
	}
	out := pveTokenPattern.ReplaceAllString(s, redactedMarker)
	if secret != "" {
		// Split around already-redacted markers so a short secret cannot corrupt "[REDACTED]".
		parts := strings.Split(out, redactedMarker)
		for i, part := range parts {
			parts[i] = strings.ReplaceAll(part, secret, redactedMarker)
		}
		out = strings.Join(parts, redactedMarker)
	}
	return out
}

// sanitizeError returns nil when err is nil; otherwise it scrubs secret values and
// PVEAPIToken strings from the error message while preserving known sentinel matching
// and scrubbed APIError unwrapping without retaining the raw error.
func sanitizeError(err error, secret string) error {
	if err == nil {
		return nil
	}

	cleanedMsg := scrubString(err.Error(), secret)

	var apiErr APIError
	if errors.As(err, &apiErr) {
		apiErr.Message = scrubString(apiErr.Message, secret)
		return &sanitizedError{
			msg:   cleanedMsg,
			cause: apiErr,
		}
	}

	var cause error
	for _, sentinel := range knownSentinels {
		if errors.Is(err, sentinel) {
			cause = sentinel
			break
		}
	}

	return &sanitizedError{
		msg:   cleanedMsg,
		cause: cause,
	}
}
