package proxmox

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestValidateVMID(t *testing.T) {
	tests := []struct {
		name    string
		vmid    int
		wantErr bool
	}{
		{name: "min valid", vmid: 100, wantErr: false},
		{name: "typical", vmid: 105, wantErr: false},
		{name: "max valid", vmid: 999999999, wantErr: false},
		{name: "zero", vmid: 0, wantErr: true},
		{name: "negative", vmid: -100, wantErr: true},
		{name: "below min", vmid: 99, wantErr: true},
		{name: "above max", vmid: 1000000000, wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateVMID(tc.vmid)
			if tc.wantErr {
				if !errors.Is(err, ErrInvalidInput) {
					t.Fatalf("ValidateVMID(%d) error = %v, want wrapping ErrInvalidInput", tc.vmid, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("ValidateVMID(%d) unexpected error: %v", tc.vmid, err)
			}
		})
	}
}

func TestParseVMID(t *testing.T) {
	tests := []struct {
		name    string
		raw     string
		want    int
		wantErr bool
	}{
		{name: "min valid", raw: "100", want: 100},
		{name: "typical", raw: "420", want: 420},
		{name: "max valid", raw: "999999999", want: 999999999},
		{name: "empty", raw: "", wantErr: true},
		{name: "zero", raw: "0", wantErr: true},
		{name: "below min", raw: "99", wantErr: true},
		{name: "above max", raw: "1000000000", wantErr: true},
		{name: "leading zero", raw: "0100", wantErr: true},
		{name: "plus sign", raw: "+100", wantErr: true},
		{name: "minus sign", raw: "-100", wantErr: true},
		{name: "leading space", raw: " 100", wantErr: true},
		{name: "trailing space", raw: "100 ", wantErr: true},
		{name: "path traversal", raw: "../100", wantErr: true},
		{name: "encoded slash", raw: "100%2f", wantErr: true},
		{name: "alpha", raw: "100a", wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseVMID(tc.raw)
			if tc.wantErr {
				if !errors.Is(err, ErrInvalidInput) {
					t.Fatalf("ParseVMID(%q) error = %v, want wrapping ErrInvalidInput", tc.raw, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseVMID(%q) unexpected error: %v", tc.raw, err)
			}
			if got != tc.want {
				t.Fatalf("ParseVMID(%q) = %d, want %d", tc.raw, got, tc.want)
			}
		})
	}
}

func TestValidateNode(t *testing.T) {
	tests := []struct {
		name    string
		node    string
		wantErr bool
	}{
		{name: "simple", node: "pve", wantErr: false},
		{name: "with digits and hyphen", node: "pve-node-01", wantErr: false},
		{name: "single char", node: "a", wantErr: false},
		{name: "max 63 chars", node: strings.Repeat("a", 63), wantErr: false},
		{name: "empty", node: "", wantErr: true},
		{name: "64 chars", node: strings.Repeat("a", 64), wantErr: true},
		{name: "leading hyphen", node: "-pve", wantErr: true},
		{name: "trailing hyphen", node: "pve-", wantErr: true},
		{name: "dots in node", node: "pve.local", wantErr: true},
		{name: "underscore", node: "pve_1", wantErr: true},
		{name: "traversal", node: "../etc", wantErr: true},
		{name: "encoded slash", node: "pve%2f1", wantErr: true},
		{name: "space", node: "pve 1", wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateNode(tc.node)
			if tc.wantErr {
				if !errors.Is(err, ErrInvalidInput) {
					t.Fatalf("ValidateNode(%q) error = %v, want wrapping ErrInvalidInput", tc.node, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("ValidateNode(%q) unexpected error: %v", tc.node, err)
			}
		})
	}
}

func TestValidateGuestType(t *testing.T) {
	if err := ValidateGuestType(GuestQEMU); err != nil {
		t.Fatalf("ValidateGuestType(qemu) unexpected error: %v", err)
	}
	if err := ValidateGuestType(GuestLXC); err != nil {
		t.Fatalf("ValidateGuestType(lxc) unexpected error: %v", err)
	}

	invalid := []GuestType{"", "QEMU", "vm", "ct", "qemu/../lxc", "openvz"}
	for _, gt := range invalid {
		if err := ValidateGuestType(gt); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("ValidateGuestType(%q) error = %v, want wrapping ErrInvalidInput", gt, err)
		}
	}
}

func TestValidatePowerAction(t *testing.T) {
	valid := []PowerAction{ActionStart, ActionShutdown, ActionStop, ActionReboot}
	for _, a := range valid {
		if err := ValidatePowerAction(a); err != nil {
			t.Fatalf("ValidatePowerAction(%q) unexpected error: %v", a, err)
		}
	}

	invalid := []PowerAction{"", "START", "reset", "suspend", "resume", "start/../stop"}
	for _, a := range invalid {
		if err := ValidatePowerAction(a); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("ValidatePowerAction(%q) error = %v, want wrapping ErrInvalidInput", a, err)
		}
	}
}

func TestValidateSnapshotName(t *testing.T) {
	tests := []struct {
		name    string
		snap    string
		wantErr bool
	}{
		{name: "simple", snap: "pre_upgrade", wantErr: false},
		{name: "with hyphen and digits", snap: "Snap-2026_01", wantErr: false},
		{name: "single letter", snap: "a", wantErr: false},
		{name: "max 40 chars", snap: "a" + strings.Repeat("1", 39), wantErr: false},
		{name: "empty", snap: "", wantErr: true},
		{name: "starts with digit", snap: "1snap", wantErr: true},
		{name: "starts with underscore", snap: "_snap", wantErr: true},
		{name: "starts with hyphen", snap: "-snap", wantErr: true},
		{name: "over 40 chars", snap: "a" + strings.Repeat("1", 40), wantErr: true},
		{name: "dot", snap: "snap.1", wantErr: true},
		{name: "slash", snap: "snap/1", wantErr: true},
		{name: "traversal", snap: "../snap", wantErr: true},
		{name: "encoded slash", snap: "snap%2f1", wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateSnapshotName(tc.snap)
			if tc.wantErr {
				if !errors.Is(err, ErrInvalidInput) {
					t.Fatalf("ValidateSnapshotName(%q) error = %v, want wrapping ErrInvalidInput", tc.snap, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("ValidateSnapshotName(%q) unexpected error: %v", tc.snap, err)
			}
		})
	}
}

func TestValidateUPID(t *testing.T) {
	validUPID := "UPID:pve-01:00001A2B:00123456:65A1B2C3:qmstart:100:root@pam!labdeck:"
	tests := []struct {
		name    string
		upid    string
		wantErr bool
	}{
		{name: "standard", upid: validUPID, wantErr: false},
		{name: "with dot plus minus", upid: "UPID:node1:0001:0002:0003:vzdump:100:user+1@pve.local-host!tok:", wantErr: false},
		{name: "empty", upid: "", wantErr: true},
		{name: "over 256 chars", upid: "UPID:" + strings.Repeat("a", 252), wantErr: true},
		{name: "missing prefix", upid: "pve-01:0001:0002", wantErr: true},
		{name: "lowercase prefix", upid: "upid:pve-01:0001", wantErr: true},
		{name: "forward slash", upid: "UPID:pve/01", wantErr: true},
		{name: "backslash", upid: `UPID:pve\01`, wantErr: true},
		{name: "double dot", upid: "UPID:pve..01", wantErr: true},
		{name: "query char", upid: "UPID:pve?foo=bar", wantErr: true},
		{name: "fragment char", upid: "UPID:pve#frag", wantErr: true},
		{name: "space", upid: "UPID:pve 01", wantErr: true},
		{name: "newline", upid: "UPID:pve\n01", wantErr: true},
		{name: "null byte", upid: "UPID:pve\x0001", wantErr: true},
		{name: "percent encoded", upid: "UPID:pve%2f01", wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateUPID(tc.upid)
			if tc.wantErr {
				if !errors.Is(err, ErrInvalidInput) {
					t.Fatalf("ValidateUPID(%q) error = %v, want wrapping ErrInvalidInput", tc.upid, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("ValidateUPID(%q) unexpected error: %v", tc.upid, err)
			}
		})
	}
}

func TestNormalizeFingerprint(t *testing.T) {
	rawHex := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	withColons := "01:23:45:67:89:AB:CD:EF:01:23:45:67:89:ab:cd:ef:01:23:45:67:89:ab:cd:ef:01:23:45:67:89:ab:cd:ef"
	withSpaces := "  0123 4567 89ab cdef\t0123:4567:89ab:cdef\n0123456789abcdef0123456789abcdef  "

	expected, err := NormalizeFingerprint(rawHex)
	if err != nil {
		t.Fatalf("NormalizeFingerprint(rawHex) unexpected error: %v", err)
	}
	if len(expected) != 32 {
		t.Fatalf("len(decoded) = %d, want 32", len(expected))
	}

	for _, tc := range []struct {
		name string
		in   string
	}{
		{name: "colons and mixed case", in: withColons},
		{name: "spaces tabs newlines", in: withSpaces},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := NormalizeFingerprint(tc.in)
			if err != nil {
				t.Fatalf("NormalizeFingerprint(%q) unexpected error: %v", tc.in, err)
			}
			if !bytes.Equal(got, expected) {
				t.Fatalf("got %x, want %x", got, expected)
			}
		})
	}

	invalid := []string{
		"",
		"01:23:45",
		rawHex + "00",
		strings.Repeat("zz", 32),
		strings.ReplaceAll(withColons, ":", "-"),
	}
	for _, in := range invalid {
		if _, err := NormalizeFingerprint(in); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("NormalizeFingerprint(%q) error = %v, want wrapping ErrInvalidInput", in, err)
		}
	}
}

func TestBuildPath(t *testing.T) {
	tests := []struct {
		name     string
		segments []string
		want     string
	}{
		{
			name:     "no segments",
			segments: nil,
			want:     "/api2/json",
		},
		{
			name:     "cluster resources",
			segments: []string{"cluster", "resources"},
			want:     "/api2/json/cluster/resources",
		},
		{
			name:     "guest status",
			segments: []string{"nodes", "pve1", "qemu", "100", "status", "current"},
			want:     "/api2/json/nodes/pve1/qemu/100/status/current",
		},
		{
			name:     "escapes special characters per segment",
			segments: []string{"nodes", "../etc", "foo/bar", "a?b#c", "%2f"},
			want:     "/api2/json/nodes/..%2Fetc/foo%2Fbar/a%3Fb%23c/%252f",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := buildPath(tc.segments...)
			if got != tc.want {
				t.Fatalf("buildPath(%v) = %q, want %q", tc.segments, got, tc.want)
			}
		})
	}
}

func TestScrubStringAndSanitizeError(t *testing.T) {
	const secret = "s3cr3t-tok3n-val"

	t.Run("scrubString", func(t *testing.T) {
		in := `GET failed: header Authorization="PVEAPIToken=user@pam!labdeck=s3cr3t-tok3n-val" and raw s3cr3t-tok3n-val and lower pveapitoken=other@pve!id=abc`
		got := scrubString(in, secret)
		if strings.Contains(got, secret) {
			t.Fatalf("scrubString leaked secret: %q", got)
		}
		if strings.Contains(strings.ToLower(got), "pveapitoken=") {
			t.Fatalf("scrubString leaked PVEAPIToken: %q", got)
		}
		if strings.Count(got, "[REDACTED]") != 3 {
			t.Fatalf("expected 3 redactions, got %q", got)
		}
	})

	t.Run("scrubString empty inputs and short secret", func(t *testing.T) {
		if got := scrubString("", secret); got != "" {
			t.Fatalf("got %q, want empty", got)
		}
		// Ensure a short secret matching part of "[REDACTED]" does not corrupt "[REDACTED]".
		got := scrubString("PVEAPIToken=u@p!t=xyz ED", "ED")
		if got != "[REDACTED] [REDACTED]" {
			t.Fatalf("got %q, want %q", got, "[REDACTED] [REDACTED]")
		}
	})

	t.Run("sanitizeError nil", func(t *testing.T) {
		if err := sanitizeError(nil, secret); err != nil {
			t.Fatalf("sanitizeError(nil) = %v, want nil", err)
		}
	})

	t.Run("sanitizeError preserves sentinel and scrubs token", func(t *testing.T) {
		rawErr := fmt.Errorf("%w: header PVEAPIToken=root@pam!dev=%s rejected", ErrUnauthorized, secret)
		sanitized := sanitizeError(rawErr, secret)
		if sanitized == nil {
			t.Fatal("expected non-nil error")
		}
		if !errors.Is(sanitized, ErrUnauthorized) {
			t.Fatalf("expected errors.Is(sanitized, ErrUnauthorized) to be true")
		}
		if strings.Contains(sanitized.Error(), secret) || strings.Contains(sanitized.Error(), "PVEAPIToken=") {
			t.Fatalf("sanitized error leaked secret: %q", sanitized.Error())
		}
		if unwrapped := errors.Unwrap(sanitized); unwrapped != ErrUnauthorized {
			t.Fatalf("errors.Unwrap(sanitized) = %v, want ErrUnauthorized", unwrapped)
		}
	})

	t.Run("sanitizeError preserves context sentinel and scrubs APIError", func(t *testing.T) {
		ctxErr := fmt.Errorf("%w: token %s", context.DeadlineExceeded, secret)
		if !errors.Is(sanitizeError(ctxErr, secret), context.DeadlineExceeded) {
			t.Fatal("expected context.DeadlineExceeded to remain matchable")
		}

		apiErr := APIError{
			StatusCode: 403,
			Sentinel:   ErrForbidden,
			Message:    "denied for PVEAPIToken=u@p!id=" + secret,
		}
		sanitized := sanitizeError(apiErr, secret)
		if !errors.Is(sanitized, ErrForbidden) {
			t.Fatal("expected ErrForbidden to remain matchable")
		}
		var gotAPI APIError
		if !errors.As(sanitized, &gotAPI) {
			t.Fatal("expected APIError to remain extractable via errors.As")
		}
		if strings.Contains(gotAPI.Message, secret) || strings.Contains(gotAPI.Message, "PVEAPIToken=") {
			t.Fatalf("scrubbed APIError.Message leaked secret: %q", gotAPI.Message)
		}
	})
}

func TestResourceMethods(t *testing.T) {
	tests := []struct {
		resType   string
		wantGuest bool
	}{
		{resType: "qemu", wantGuest: true},
		{resType: "lxc", wantGuest: true},
		{resType: "node", wantGuest: false},
		{resType: "storage", wantGuest: false},
		{resType: "", wantGuest: false},
	}

	for _, tc := range tests {
		r := Resource{Type: tc.resType}
		if got := r.IsGuest(); got != tc.wantGuest {
			t.Errorf("Resource{Type:%q}.IsGuest() = %v, want %v", tc.resType, got, tc.wantGuest)
		}
	}

	tagTests := []struct {
		tags string
		want []string
	}{
		{tags: "", want: nil},
		{tags: " ; ; ", want: nil},
		{tags: "prod; web ; ; db ", want: []string{"prod", "web", "db"}},
		{tags: "homelab", want: []string{"homelab"}},
	}

	for _, tc := range tagTests {
		r := Resource{Tags: tc.tags}
		got := r.TagList()
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("Resource{Tags:%q}.TagList() = %#v, want %#v", tc.tags, got, tc.want)
		}
	}
}

func TestTaskStatusMethods(t *testing.T) {
	running := TaskStatus{Status: "running"}
	if !running.IsRunning() {
		t.Error("expected running task IsRunning() = true")
	}
	if running.IsOK() {
		t.Error("expected running task IsOK() = false")
	}

	ok := TaskStatus{Status: "stopped", ExitStatus: "OK"}
	if ok.IsRunning() {
		t.Error("expected stopped task IsRunning() = false")
	}
	if !ok.IsOK() {
		t.Error("expected stopped OK task IsOK() = true")
	}

	failed := TaskStatus{Status: "stopped", ExitStatus: "command failed"}
	if failed.IsRunning() {
		t.Error("expected failed task IsRunning() = false")
	}
	if failed.IsOK() {
		t.Error("expected failed task IsOK() = false")
	}
}

func TestTypesJSONUnmarshal(t *testing.T) {
	raw := `{
		"data": {
			"version": "8.2.4",
			"release": "8.2",
			"repoid": "90c123ab"
		}
	}`
	var env apiEnvelope[VersionInfo]
	if err := json.Unmarshal([]byte(raw), &env); err != nil {
		t.Fatalf("json.Unmarshal failed: %v", err)
	}
	if env.Data.Version != "8.2.4" || env.Data.Release != "8.2" || env.Data.RepoID != "90c123ab" {
		t.Fatalf("unexpected VersionInfo: %+v", env.Data)
	}
}
