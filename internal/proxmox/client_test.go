package proxmox

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"labdeck/internal/config"
)

const (
	testTokenID     = "labdeck@pve!readonly"
	testTokenSecret = "super-secret-uuid-1234-5678"
	testUPID        = "UPID:pve:0001A2B3:01234567:67F01234:qmstart:100:labdeck@pve!readonly:"
)

func loadFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatalf("read fixture %s: %v", name, err)
	}
	return b
}

func certSHA256Hex(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:])
}

func formatColonFingerprint(hexStr string) string {
	upper := strings.ToUpper(hexStr)
	var parts []string
	for i := 0; i < len(upper); i += 2 {
		parts = append(parts, upper[i:i+2])
	}
	return strings.Join(parts, ":")
}

func writeCertPEM(t *testing.T, dir, filename string, der []byte) string {
	t.Helper()
	path := filepath.Join(dir, filename)
	block := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(path, block, 0o600); err != nil {
		t.Fatalf("write PEM %s: %v", path, err)
	}
	return path
}

func generateDummyCertDER(t *testing.T) []byte {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(99),
		Subject:      pkix.Name{CommonName: "wrong-ca"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		IsCA:         true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	return der
}

func newPinnedTestClient(t *testing.T, srv *httptest.Server, readOnly bool, opts ...Option) *Client {
	t.Helper()
	cfg := config.ProxmoxConfig{
		URL:         srv.URL,
		TokenID:     testTokenID,
		TokenSecret: config.Secret(testTokenSecret),
		ReadOnly:    readOnly,
		TLS: config.TLSConfig{
			CertFingerprint: certSHA256Hex(srv.Certificate()),
		},
	}
	c, err := NewClient(cfg, opts...)
	if err != nil {
		t.Fatalf("NewClient() error: %v", err)
	}
	return c
}

func TestTLSModes(t *testing.T) {
	versionJSON := loadFixture(t, "version.json")

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(versionJSON)
	}))
	defer srv.Close()

	plainFP := certSHA256Hex(srv.Certificate())
	colonFP := formatColonFingerprint(plainFP)
	wrongFP := strings.Repeat("00", 32)

	t.Run("fingerprint pinning plain hex", func(t *testing.T) {
		c, err := NewClient(config.ProxmoxConfig{
			URL:         srv.URL,
			TokenID:     testTokenID,
			TokenSecret: config.Secret(testTokenSecret),
			TLS:         config.TLSConfig{CertFingerprint: plainFP},
		})
		if err != nil {
			t.Fatalf("NewClient() unexpected error: %v", err)
		}
		v, err := c.Version(context.Background())
		if err != nil {
			t.Fatalf("Version() unexpected error: %v", err)
		}
		if v.Version != "9.3.1" {
			t.Fatalf("Version().Version = %q, want %q", v.Version, "9.3.1")
		}
	})

	t.Run("fingerprint pinning colon-separated uppercase", func(t *testing.T) {
		c, err := NewClient(config.ProxmoxConfig{
			URL:         srv.URL,
			TokenID:     testTokenID,
			TokenSecret: config.Secret(testTokenSecret),
			TLS:         config.TLSConfig{CertFingerprint: colonFP},
		})
		if err != nil {
			t.Fatalf("NewClient() unexpected error: %v", err)
		}
		if _, err := c.Version(context.Background()); err != nil {
			t.Fatalf("Version() unexpected error: %v", err)
		}
	})

	t.Run("fingerprint mismatch returns ErrTLS", func(t *testing.T) {
		c, err := NewClient(config.ProxmoxConfig{
			URL:         srv.URL,
			TokenID:     testTokenID,
			TokenSecret: config.Secret(testTokenSecret),
			TLS:         config.TLSConfig{CertFingerprint: wrongFP},
		})
		if err != nil {
			t.Fatalf("NewClient() unexpected error: %v", err)
		}
		_, err = c.Version(context.Background())
		if !errors.Is(err, ErrTLS) {
			t.Fatalf("Version() error = %v, want ErrTLS", err)
		}
	})

	t.Run("custom CA bundle passes", func(t *testing.T) {
		caPath := writeCertPEM(t, t.TempDir(), "ca.pem", srv.Certificate().Raw)
		c, err := NewClient(config.ProxmoxConfig{
			URL:         srv.URL,
			TokenID:     testTokenID,
			TokenSecret: config.Secret(testTokenSecret),
			TLS:         config.TLSConfig{CACertPath: caPath},
		})
		if err != nil {
			t.Fatalf("NewClient() unexpected error: %v", err)
		}
		if _, err := c.Version(context.Background()); err != nil {
			t.Fatalf("Version() unexpected error: %v", err)
		}
	})

	t.Run("wrong custom CA returns ErrTLS", func(t *testing.T) {
		wrongCAPath := writeCertPEM(t, t.TempDir(), "wrong-ca.pem", generateDummyCertDER(t))
		c, err := NewClient(config.ProxmoxConfig{
			URL:         srv.URL,
			TokenID:     testTokenID,
			TokenSecret: config.Secret(testTokenSecret),
			TLS:         config.TLSConfig{CACertPath: wrongCAPath},
		})
		if err != nil {
			t.Fatalf("NewClient() unexpected error: %v", err)
		}
		_, err = c.Version(context.Background())
		if !errors.Is(err, ErrTLS) {
			t.Fatalf("Version() error = %v, want ErrTLS", err)
		}
	})

	t.Run("default TLS rejects self-signed server with ErrTLS", func(t *testing.T) {
		c, err := NewClient(config.ProxmoxConfig{
			URL:         srv.URL,
			TokenID:     testTokenID,
			TokenSecret: config.Secret(testTokenSecret),
		})
		if err != nil {
			t.Fatalf("NewClient() unexpected error: %v", err)
		}
		_, err = c.Version(context.Background())
		if !errors.Is(err, ErrTLS) {
			t.Fatalf("Version() error = %v, want ErrTLS", err)
		}
	})

	t.Run("insecure_skip_verify succeeds and logs WARN", func(t *testing.T) {
		var logBuf bytes.Buffer
		logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))

		c, err := NewClient(config.ProxmoxConfig{
			URL:         srv.URL,
			TokenID:     testTokenID,
			TokenSecret: config.Secret(testTokenSecret),
			TLS:         config.TLSConfig{InsecureSkipVerify: true},
		}, WithLogger(logger))
		if err != nil {
			t.Fatalf("NewClient() unexpected error: %v", err)
		}
		if _, err := c.Version(context.Background()); err != nil {
			t.Fatalf("Version() unexpected error: %v", err)
		}
		logs := logBuf.String()
		if !strings.Contains(logs, "WARN") || !strings.Contains(logs, "insecure_skip_verify=true") {
			t.Fatalf("expected WARN log mentioning insecure_skip_verify=true, got %q", logs)
		}
	})

	t.Run("contradictory fingerprint and insecure_skip_verify rejected", func(t *testing.T) {
		_, err := NewClient(config.ProxmoxConfig{
			URL:         srv.URL,
			TokenID:     testTokenID,
			TokenSecret: config.Secret(testTokenSecret),
			TLS: config.TLSConfig{
				CertFingerprint:    plainFP,
				InsecureSkipVerify: true,
			},
		})
		if !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("NewClient() error = %v, want ErrInvalidInput", err)
		}
	})
}

func TestClientAuthHeaderAndEndpoints(t *testing.T) {
	versionJSON := loadFixture(t, "version.json")
	resourcesJSON := loadFixture(t, "cluster_resources.json")
	tasksJSON := loadFixture(t, "cluster_tasks.json")
	qemuJSON := loadFixture(t, "guest_status_qemu.json")
	lxcJSON := loadFixture(t, "guest_status_lxc.json")

	expectedAuth := "PVEAPIToken=" + testTokenID + "=" + testTokenSecret

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != expectedAuth {
			t.Errorf("Authorization header = %q, want %q", got, expectedAuth)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if strings.Contains(r.URL.RawQuery, testTokenSecret) || strings.Contains(r.RequestURI, testTokenSecret) {
			t.Errorf("secret leaked in URL/query: %q", r.RequestURI)
		}

		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api2/json/version":
			_, _ = w.Write(versionJSON)
		case "/api2/json/cluster/resources":
			_, _ = w.Write(resourcesJSON)
		case "/api2/json/cluster/tasks":
			_, _ = w.Write(tasksJSON)
		case "/api2/json/nodes/pve/qemu/100/status/current":
			_, _ = w.Write(qemuJSON)
		case "/api2/json/nodes/pve/lxc/200/status/current":
			_, _ = w.Write(lxcJSON)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c := newPinnedTestClient(t, srv, true)
	ctx := context.Background()

	v, err := c.Version(ctx)
	if err != nil {
		t.Fatalf("Version() error: %v", err)
	}
	if v.Version != "9.3.1" || v.Release != "9.3" || v.RepoID != "abcd1234" {
		t.Fatalf("Version() = %+v, unexpected fields", v)
	}

	resources, err := c.ClusterResources(ctx)
	if err != nil {
		t.Fatalf("ClusterResources() error: %v", err)
	}
	if len(resources) != 6 {
		t.Fatalf("len(ClusterResources()) = %d, want 6", len(resources))
	}
	guestCount := 0
	for _, res := range resources {
		if res.IsGuest() {
			guestCount++
		}
	}
	if guestCount != 4 {
		t.Fatalf("guest count = %d, want 4", guestCount)
	}
	if got := resources[1].TagList(); len(got) != 2 || got[0] != "prod" || got[1] != "web" {
		t.Fatalf("resources[1].TagList() = %v, want [prod web]", got)
	}

	qemuStatus, err := c.GuestStatus(ctx, "pve", GuestQEMU, 100)
	if err != nil {
		t.Fatalf("GuestStatus(qemu) error: %v", err)
	}
	if qemuStatus.VMID != 100 || qemuStatus.Name != "ubuntu-app" || qemuStatus.Status != "running" {
		t.Fatalf("GuestStatus(qemu) = %+v", qemuStatus)
	}

	lxcStatus, err := c.GuestStatus(ctx, "pve", GuestLXC, 200)
	if err != nil {
		t.Fatalf("GuestStatus(lxc) error: %v", err)
	}
	if lxcStatus.VMID != 200 || lxcStatus.Name != "pihole" || lxcStatus.Status != "running" {
		t.Fatalf("GuestStatus(lxc) = %+v", lxcStatus)
	}

	tasks, err := c.ClusterTasks(ctx)
	if err != nil {
		t.Fatalf("ClusterTasks() error: %v", err)
	}
	if len(tasks) != 3 {
		t.Fatalf("len(ClusterTasks()) = %d, want 3", len(tasks))
	}
	if tasks[0].UPID != "UPID:pve:00002EE1:01234567:67F01300:qmstart:100:labdeck@pve!dev:" ||
		tasks[0].Node != "pve" || tasks[0].Type != "qmstart" || tasks[0].ID != "100" ||
		tasks[0].User != "labdeck@pve!dev" || tasks[0].PID != 12001 ||
		tasks[0].StartTime != 1733900100 || tasks[0].EndTime != 0 || tasks[0].Status != "" {
		t.Fatalf("tasks[0] (running) = %+v", tasks[0])
	}
	if tasks[1].UPID != "UPID:pve:00002E68:01234000:67F010A4:vzshutdown:200:root@pam:" ||
		tasks[1].Node != "pve" || tasks[1].Type != "vzshutdown" || tasks[1].ID != "200" ||
		tasks[1].User != "root@pam" || tasks[1].PID != 11880 ||
		tasks[1].StartTime != 1733899500 || tasks[1].EndTime != 1733899504 || tasks[1].Status != "OK" {
		t.Fatalf("tasks[1] (stopped OK) = %+v", tasks[1])
	}
	if tasks[2].UPID != "UPID:pve:00002DB4:01233900:67F00E4C:qmstop:101:labdeck@pve!dev:" ||
		tasks[2].Node != "pve" || tasks[2].Type != "qmstop" || tasks[2].ID != "101" ||
		tasks[2].User != "labdeck@pve!dev" || tasks[2].PID != 11700 ||
		tasks[2].StartTime != 1733899000 || tasks[2].EndTime != 1733899002 || tasks[2].Status != "VM 101 not running" {
		t.Fatalf("tasks[2] (stopped error) = %+v", tasks[2])
	}
}

func TestPowerActionReadOnlyAndWrite(t *testing.T) {
	upidJSON := loadFixture(t, "power_action_upid.json")

	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Method != http.MethodPost {
			t.Errorf("method = %s, want POST", r.Method)
		}
		if r.URL.Path != "/api2/json/nodes/pve/qemu/100/status/start" {
			t.Errorf("path = %q, want /api2/json/nodes/pve/qemu/100/status/start", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(upidJSON)
	}))
	defer srv.Close()

	roClient := newPinnedTestClient(t, srv, true)
	_, err := roClient.PowerAction(context.Background(), "pve", GuestQEMU, 100, ActionStart)
	if !errors.Is(err, ErrReadOnly) {
		t.Fatalf("read-only PowerAction() error = %v, want ErrReadOnly", err)
	}
	if got := hits.Load(); got != 0 {
		t.Fatalf("read-only PowerAction() made %d HTTP requests, want 0", got)
	}

	rwClient := newPinnedTestClient(t, srv, false)
	upid, err := rwClient.PowerAction(context.Background(), "pve", GuestQEMU, 100, ActionStart)
	if err != nil {
		t.Fatalf("read-write PowerAction() error: %v", err)
	}
	if upid != testUPID {
		t.Fatalf("PowerAction() upid = %q, want %q", upid, testUPID)
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("read-write PowerAction() made %d HTTP requests, want 1", got)
	}
}

func TestTasksAndWaitTask(t *testing.T) {
	runningJSON := loadFixture(t, "task_status_running.json")
	stoppedOKJSON := loadFixture(t, "task_status_stopped_ok.json")
	stoppedErrJSON := loadFixture(t, "task_status_stopped_err.json")
	taskLogJSON := loadFixture(t, "task_log.json")

	escapedUPID := url.PathEscape(testUPID)

	t.Run("TaskStatus and TaskLog path escaping and query params", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case strings.HasPrefix(r.RequestURI, "/api2/json/nodes/pve/tasks/"+escapedUPID+"/status"):
				_, _ = w.Write(stoppedOKJSON)
			case strings.HasPrefix(r.RequestURI, "/api2/json/nodes/pve/tasks/"+escapedUPID+"/log"):
				q := r.URL.Query()
				if q.Get("start") != "10" || q.Get("limit") != "50" {
					t.Errorf("query = %v, want start=10&limit=50", q)
				}
				_, _ = w.Write(taskLogJSON)
			default:
				t.Errorf("unexpected RequestURI: %q", r.RequestURI)
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		c := newPinnedTestClient(t, srv, true)
		st, err := c.TaskStatus(context.Background(), "pve", testUPID)
		if err != nil {
			t.Fatalf("TaskStatus() error: %v", err)
		}
		if !st.IsOK() || st.UPID != testUPID {
			t.Fatalf("TaskStatus() = %+v, want stopped/OK", st)
		}

		entries, err := c.TaskLog(context.Background(), "pve", testUPID, 10, 50)
		if err != nil {
			t.Fatalf("TaskLog() error: %v", err)
		}
		if len(entries) != 2 || entries[0].LineNumber != 1 || entries[1].Text != "TASK OK" {
			t.Fatalf("TaskLog() = %+v", entries)
		}
	})

	t.Run("WaitTask running to OK", func(t *testing.T) {
		var calls atomic.Int32
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if calls.Add(1) == 1 {
				_, _ = w.Write(runningJSON)
				return
			}
			_, _ = w.Write(stoppedOKJSON)
		}))
		defer srv.Close()

		c := newPinnedTestClient(t, srv, true)
		st, err := c.WaitTask(context.Background(), "pve", testUPID, 5*time.Millisecond)
		if err != nil {
			t.Fatalf("WaitTask() error: %v", err)
		}
		if !st.IsOK() {
			t.Fatalf("WaitTask() = %+v, want OK", st)
		}
		if calls.Load() < 2 {
			t.Fatalf("WaitTask() polls = %d, want >= 2", calls.Load())
		}
	})

	t.Run("WaitTask running to failed returns ErrTaskFailed", func(t *testing.T) {
		var calls atomic.Int32
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if calls.Add(1) == 1 {
				_, _ = w.Write(runningJSON)
				return
			}
			_, _ = w.Write(stoppedErrJSON)
		}))
		defer srv.Close()

		c := newPinnedTestClient(t, srv, true)
		_, err := c.WaitTask(context.Background(), "pve", testUPID, 5*time.Millisecond)
		if !errors.Is(err, ErrTaskFailed) {
			t.Fatalf("WaitTask() error = %v, want ErrTaskFailed", err)
		}
	})

	t.Run("WaitTask context canceled", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(runningJSON)
		}))
		defer srv.Close()

		c := newPinnedTestClient(t, srv, true)
		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
		defer cancel()

		_, err := c.WaitTask(ctx, "pve", testUPID, 50*time.Millisecond)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("WaitTask() error = %v, want context.DeadlineExceeded", err)
		}
	})
}

func TestErrorMappingSanitizationAndLimits(t *testing.T) {
	t.Run("HTTP status code mapping and body/secret scrubbing", func(t *testing.T) {
		cases := []struct {
			name         string
			status       int
			body         string
			wantSentinel error
		}{
			{name: "401", status: http.StatusUnauthorized, body: "bad auth", wantSentinel: ErrUnauthorized},
			{name: "403", status: http.StatusForbidden, body: "forbidden", wantSentinel: ErrForbidden},
			{name: "404", status: http.StatusNotFound, body: "missing", wantSentinel: ErrNotFound},
			{
				name:         "500 strips raw html and secret",
				status:       http.StatusInternalServerError,
				body:         fmt.Sprintf("<html><body>Internal failure for PVEAPIToken=%s=%s</body></html>", testTokenID, testTokenSecret),
				wantSentinel: ErrUpstream,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.WriteHeader(tc.status)
					_, _ = w.Write([]byte(tc.body))
				}))
				defer srv.Close()

				c := newPinnedTestClient(t, srv, true)
				_, err := c.Version(context.Background())
				if !errors.Is(err, tc.wantSentinel) {
					t.Fatalf("Version() error = %v, want %v", err, tc.wantSentinel)
				}
				if strings.Contains(err.Error(), "<html>") || strings.Contains(err.Error(), testTokenSecret) {
					t.Fatalf("error leaked raw body or secret: %q", err.Error())
				}
			})
		}
	})

	t.Run("oversized response body rejected", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"data":{"version":"` + strings.Repeat("x", 2048) + `"}}`))
		}))
		defer srv.Close()

		c := newPinnedTestClient(t, srv, true, WithMaxResponseBytes(256))
		_, err := c.Version(context.Background())
		if !errors.Is(err, ErrUpstream) {
			t.Fatalf("Version() error = %v, want ErrUpstream", err)
		}
	})

	t.Run("unreachable server returns ErrUnreachable", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
		c := newPinnedTestClient(t, srv, true)
		srv.Close()

		_, err := c.Version(context.Background())
		if !errors.Is(err, ErrUnreachable) {
			t.Fatalf("Version() error = %v, want ErrUnreachable", err)
		}
		if strings.Contains(err.Error(), testTokenSecret) {
			t.Fatalf("error leaked secret: %q", err.Error())
		}
	})

	t.Run("redirect rejected without forwarding auth header", func(t *testing.T) {
		var redirectTargetHits atomic.Int32
		target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			redirectTargetHits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer target.Close()

		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target.URL+"/steal", http.StatusFound)
		}))
		defer srv.Close()

		c := newPinnedTestClient(t, srv, true)
		_, err := c.Version(context.Background())
		if err == nil {
			t.Fatal("expected error when server redirects")
		}
		if redirectTargetHits.Load() != 0 {
			t.Fatalf("redirect target received %d hits, want 0", redirectTargetHits.Load())
		}
	})

	t.Run("invalid inputs fail before any HTTP request", func(t *testing.T) {
		var hits atomic.Int32
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
		}))
		defer srv.Close()

		c := newPinnedTestClient(t, srv, false)
		ctx := context.Background()

		if _, err := c.GuestStatus(ctx, "../pve", GuestQEMU, 100); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("GuestStatus invalid node error = %v, want ErrInvalidInput", err)
		}
		if _, err := c.GuestStatus(ctx, "pve", GuestType("openvz"), 100); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("GuestStatus invalid type error = %v, want ErrInvalidInput", err)
		}
		if _, err := c.GuestStatus(ctx, "pve", GuestQEMU, 99); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("GuestStatus invalid vmid error = %v, want ErrInvalidInput", err)
		}
		if _, err := c.PowerAction(ctx, "pve", GuestQEMU, 100, PowerAction("destroy")); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("PowerAction invalid action error = %v, want ErrInvalidInput", err)
		}
		if _, err := c.TaskStatus(ctx, "pve", "not-a-upid"); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("TaskStatus invalid upid error = %v, want ErrInvalidInput", err)
		}
		if _, err := c.TaskLog(ctx, "pve", testUPID, -1, 10); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("TaskLog negative start error = %v, want ErrInvalidInput", err)
		}
		if _, err := c.TaskLog(ctx, "pve", testUPID, 0, -5); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("TaskLog negative limit error = %v, want ErrInvalidInput", err)
		}
		if _, err := c.WaitTask(ctx, "pve", "bad", time.Millisecond); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("WaitTask invalid upid error = %v, want ErrInvalidInput", err)
		}

		if got := hits.Load(); got != 0 {
			t.Fatalf("invalid inputs triggered %d HTTP requests, want 0", got)
		}
	})

	t.Run("slog logging Client redacts secret", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
		defer srv.Close()

		c := newPinnedTestClient(t, srv, true)
		var buf bytes.Buffer
		logger := slog.New(slog.NewTextHandler(&buf, nil))
		logger.Info("proxmox client ready", "client", c)

		logged := buf.String()
		if strings.Contains(logged, testTokenSecret) {
			t.Fatalf("slog output leaked token secret: %q", logged)
		}
		if !strings.Contains(logged, srv.URL) || !strings.Contains(logged, "read_only=true") {
			t.Fatalf("slog output missing expected metadata: %q", logged)
		}
	})
}

func TestValidateRRDTimeframeAndSanitizeOriginURL(t *testing.T) {
	t.Run("ValidateRRDTimeframe", func(t *testing.T) {
		if err := ValidateRRDTimeframe(TimeframeHour); err != nil {
			t.Fatalf("ValidateRRDTimeframe(hour) error: %v", err)
		}
		if err := ValidateRRDTimeframe(TimeframeDay); err != nil {
			t.Fatalf("ValidateRRDTimeframe(day) error: %v", err)
		}
		for _, bad := range []RRDTimeframe{"", "week", "month", "year", "hour;drop"} {
			if err := ValidateRRDTimeframe(bad); !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("ValidateRRDTimeframe(%q) error = %v, want ErrInvalidInput", bad, err)
			}
		}
	})

	t.Run("SanitizeOriginURL", func(t *testing.T) {
		cases := []struct {
			raw  string
			want string
		}{
			{raw: "https://user:pass@pve.lab:8006/api2/json?foo=bar#frag", want: "https://pve.lab:8006"},
			{raw: "  http://192.168.1.10:8006/extra/path  ", want: "http://192.168.1.10:8006"},
			{raw: "HTTPS://PVE.Example.com", want: "https://PVE.Example.com"},
			{raw: "ftp://pve.lab:21/files", want: ""},
			{raw: "javascript:alert(1)", want: ""},
			{raw: "/relative/path", want: ""},
			{raw: "https://", want: ""},
			{raw: "", want: ""},
		}
		for _, tc := range cases {
			if got := SanitizeOriginURL(tc.raw); got != tc.want {
				t.Fatalf("SanitizeOriginURL(%q) = %q, want %q", tc.raw, got, tc.want)
			}
		}
	})

	t.Run("Client BaseURL returns sanitized origin", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
		defer srv.Close()

		c, err := NewClient(config.ProxmoxConfig{
			URL:         "https://user:secret@" + strings.TrimPrefix(srv.URL, "https://") + "/api2/json?x=1#y",
			TokenID:     testTokenID,
			TokenSecret: config.Secret(testTokenSecret),
			TLS:         config.TLSConfig{CertFingerprint: certSHA256Hex(srv.Certificate())},
		})
		if err != nil {
			t.Fatalf("NewClient() error: %v", err)
		}
		if got := c.BaseURL(); got != srv.URL {
			t.Fatalf("BaseURL() = %q, want %q", got, srv.URL)
		}
		var nilClient *Client
		if got := nilClient.BaseURL(); got != "" {
			t.Fatalf("(*Client)(nil).BaseURL() = %q, want empty", got)
		}
	})
}

func TestGuestConfigRRDAndInterfaces(t *testing.T) {
	qemuCfgJSON := loadFixture(t, "qemu_config.json")
	lxcCfgJSON := loadFixture(t, "lxc_config.json")
	rrdHourJSON := loadFixture(t, "rrddata_hour.json")
	qemuAgentIfacesJSON := loadFixture(t, "qemu_agent_interfaces.json")
	lxcIfacesJSON := loadFixture(t, "lxc_interfaces.json")

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api2/json/nodes/pve/qemu/100/config":
			_, _ = w.Write(qemuCfgJSON)
		case "/api2/json/nodes/pve/lxc/200/config":
			_, _ = w.Write(lxcCfgJSON)
		case "/api2/json/nodes/pve/qemu/100/rrddata":
			q := r.URL.Query()
			if q.Get("timeframe") != "hour" || q.Get("cf") != "AVERAGE" {
				t.Errorf("rrddata query = %v, want timeframe=hour&cf=AVERAGE", q)
			}
			_, _ = w.Write(rrdHourJSON)
		case "/api2/json/nodes/pve/qemu/100/agent/network-get-interfaces":
			_, _ = w.Write(qemuAgentIfacesJSON)
		case "/api2/json/nodes/pve/lxc/200/interfaces":
			_, _ = w.Write(lxcIfacesJSON)
		default:
			t.Errorf("unexpected path: %q", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c := newPinnedTestClient(t, srv, true)
	ctx := context.Background()

	t.Run("GuestConfig QEMU strips sensitive keys and sorts disks and NICs", func(t *testing.T) {
		cfg, err := c.GuestConfig(ctx, "pve", GuestQEMU, 100)
		if err != nil {
			t.Fatalf("GuestConfig(qemu) error: %v", err)
		}
		if cfg.Name != "ubuntu-app" || cfg.Cores != 4 || cfg.Sockets != 1 || cfg.CPUType != "x86-64-v2-AES" {
			t.Fatalf("unexpected CPU/name fields: %+v", cfg)
		}
		if cfg.MemoryMB != 4096 || cfg.BalloonMB != 2048 || cfg.OSType != "l26" || cfg.BIOS != "ovmf" {
			t.Fatalf("unexpected memory/OS fields: %+v", cfg)
		}
		if cfg.Machine != "q35" || cfg.BootOrder != "order=scsi0;net0" || !cfg.OnBoot || !cfg.AgentEnabled {
			t.Fatalf("unexpected boot/agent fields: %+v", cfg)
		}
		if cfg.Description != "Primary Ubuntu application VM" || len(cfg.Tags) != 2 || cfg.Tags[0] != "prod" || cfg.Tags[1] != "web" {
			t.Fatalf("unexpected description/tags: %+v", cfg)
		}

		if len(cfg.Disks) != 2 {
			t.Fatalf("len(Disks) = %d, want 2: %+v", len(cfg.Disks), cfg.Disks)
		}
		if cfg.Disks[0].ID != "efidisk0" || cfg.Disks[0].Storage != "local-lvm" || cfg.Disks[0].Size != "4M" {
			t.Fatalf("Disks[0] = %+v, want efidisk0", cfg.Disks[0])
		}
		if cfg.Disks[1].ID != "scsi0" || cfg.Disks[1].Spec != "local-lvm:vm-100-disk-0" || cfg.Disks[1].Size != "32G" {
			t.Fatalf("Disks[1] = %+v, want scsi0", cfg.Disks[1])
		}

		if len(cfg.NICs) != 2 {
			t.Fatalf("len(NICs) = %d, want 2: %+v", len(cfg.NICs), cfg.NICs)
		}
		if cfg.NICs[0].ID != "net0" || cfg.NICs[0].Model != "virtio" || cfg.NICs[0].MAC != "BC:24:11:12:34:56" ||
			cfg.NICs[0].Bridge != "vmbr0" || cfg.NICs[0].VLAN != "10" || !cfg.NICs[0].Firewall {
			t.Fatalf("NICs[0] = %+v", cfg.NICs[0])
		}
		if cfg.NICs[1].ID != "net1" || cfg.NICs[1].Model != "e1000" || cfg.NICs[1].MAC != "BC:24:11:65:43:21" ||
			cfg.NICs[1].Bridge != "vmbr1" || cfg.NICs[1].Firewall {
			t.Fatalf("NICs[1] = %+v", cfg.NICs[1])
		}

		marshaled, err := json.Marshal(cfg)
		if err != nil {
			t.Fatalf("json.Marshal(GuestConfig) error: %v", err)
		}
		s := string(marshaled)
		for _, forbidden := range []string{"cipassword", "super-secret-cloudinit-pw", "sshkeys", "ssh-ed25519"} {
			if strings.Contains(s, forbidden) {
				t.Fatalf("GuestConfig JSON leaked sensitive data %q: %s", forbidden, s)
			}
		}
	})

	t.Run("GuestConfig LXC parses numeric strings and sorts rootfs before mp0", func(t *testing.T) {
		cfg, err := c.GuestConfig(ctx, "pve", GuestLXC, 200)
		if err != nil {
			t.Fatalf("GuestConfig(lxc) error: %v", err)
		}
		if cfg.Name != "pihole" || cfg.Cores != 2 || cfg.MemoryMB != 1024 || cfg.SwapMB != 512 {
			t.Fatalf("unexpected LXC compute fields: %+v", cfg)
		}
		if cfg.OSType != "debian" || cfg.Arch != "amd64" || !cfg.Unprivileged || cfg.Features != "nesting=1,keyctl=1" || !cfg.OnBoot {
			t.Fatalf("unexpected LXC OS/feature fields: %+v", cfg)
		}
		if len(cfg.Disks) != 2 || cfg.Disks[0].ID != "rootfs" || cfg.Disks[0].MountPoint != "/" ||
			cfg.Disks[1].ID != "mp0" || cfg.Disks[1].MountPoint != "/data" || cfg.Disks[1].Size != "20G" {
			t.Fatalf("unexpected LXC disks: %+v", cfg.Disks)
		}
		if len(cfg.NICs) != 2 || cfg.NICs[0].ID != "net0" || cfg.NICs[0].Name != "eth0" ||
			cfg.NICs[0].MAC != "BC:24:11:AA:BB:CC" || cfg.NICs[0].IP != "192.168.1.50/24" {
			t.Fatalf("unexpected LXC NICs[0]: %+v", cfg.NICs)
		}
		if cfg.NICs[1].ID != "net1" || cfg.NICs[1].Name != "eth1" || cfg.NICs[1].IP != "dhcp" {
			t.Fatalf("unexpected LXC NICs[1]: %+v", cfg.NICs)
		}
	})

	t.Run("ParseGuestConfig deterministic disk and NIC ordering", func(t *testing.T) {
		cfg := ParseGuestConfig(GuestQEMU, map[string]any{
			"mp1":       "local:100/mp1.raw,mp=/b",
			"ide0":      "none,media=cdrom",
			"sata0":     "local:100/sata.raw",
			"virtio0":   "local:100/virtio.raw",
			"scsi10":    "local:100/scsi10.raw",
			"scsi2":     "local:100/scsi2.raw",
			"tpmstate0": "local:100/tpm.raw",
			"efidisk0":  "local:100/efi.raw",
			"rootfs":    "local:100/root.raw",
			"net10":     "virtio=BC:24:11:00:00:10,bridge=vmbr0",
			"net2":      "virtio=BC:24:11:00:00:02,bridge=vmbr0",
			"net0":      "virtio=BC:24:11:00:00:00,bridge=vmbr0",
			"agent":     1,
		})
		if !cfg.AgentEnabled {
			t.Fatalf("expected AgentEnabled=true for integer 1")
		}
		wantDisks := []string{"rootfs", "efidisk0", "tpmstate0", "scsi2", "scsi10", "virtio0", "sata0", "ide0", "mp1"}
		if len(cfg.Disks) != len(wantDisks) {
			t.Fatalf("len(Disks) = %d, want %d", len(cfg.Disks), len(wantDisks))
		}
		for i, id := range wantDisks {
			if cfg.Disks[i].ID != id {
				t.Fatalf("Disks[%d].ID = %q, want %q", i, cfg.Disks[i].ID, id)
			}
		}
		wantNICs := []string{"net0", "net2", "net10"}
		if len(cfg.NICs) != len(wantNICs) {
			t.Fatalf("len(NICs) = %d, want %d", len(cfg.NICs), len(wantNICs))
		}
		for i, id := range wantNICs {
			if cfg.NICs[i].ID != id {
				t.Fatalf("NICs[%d].ID = %q, want %q", i, cfg.NICs[i].ID, id)
			}
		}
	})

	t.Run("GuestRRDData preserves null gaps", func(t *testing.T) {
		points, err := c.GuestRRDData(ctx, "pve", GuestQEMU, 100, TimeframeHour)
		if err != nil {
			t.Fatalf("GuestRRDData() error: %v", err)
		}
		if len(points) != 5 {
			t.Fatalf("len(points) = %d, want 5", len(points))
		}
		if points[0].CPU == nil || *points[0].CPU != 0.082 || points[0].MaxMem == nil || *points[0].MaxMem != 4294967296 {
			t.Fatalf("unexpected points[0]: %+v", points[0])
		}
		gap := points[2]
		if gap.Time != 1733900120 {
			t.Fatalf("gap.Time = %d, want 1733900120", gap.Time)
		}
		if gap.CPU != nil || gap.MaxCPU != nil || gap.Mem != nil || gap.MaxMem != nil ||
			gap.NetIn != nil || gap.NetOut != nil || gap.DiskRead != nil || gap.DiskWrite != nil {
			t.Fatalf("expected all metric pointers nil on gap point, got %+v", gap)
		}
	})

	t.Run("QEMUAgentInterfaces filters loopback and marks link-local", func(t *testing.T) {
		ifaces, err := c.QEMUAgentInterfaces(ctx, "pve", 100)
		if err != nil {
			t.Fatalf("QEMUAgentInterfaces() error: %v", err)
		}
		if len(ifaces) != 1 {
			t.Fatalf("len(ifaces) = %d, want 1 (lo filtered): %+v", len(ifaces), ifaces)
		}
		eth0 := ifaces[0]
		if eth0.Name != "eth0" || eth0.MAC != "bc:24:11:12:34:56" || len(eth0.IPs) != 3 {
			t.Fatalf("unexpected eth0: %+v", eth0)
		}
		if eth0.IPs[0] != (IPAddress{Address: "192.168.1.42", Family: "ipv4", Prefix: 24, LinkLocal: false}) {
			t.Fatalf("IPs[0] = %+v", eth0.IPs[0])
		}
		if eth0.IPs[1] != (IPAddress{Address: "2001:db8:1::42", Family: "ipv6", Prefix: 64, LinkLocal: false}) {
			t.Fatalf("IPs[1] = %+v", eth0.IPs[1])
		}
		if eth0.IPs[2] != (IPAddress{Address: "fe80::be24:11ff:fe12:3456", Family: "ipv6", Prefix: 64, LinkLocal: true}) {
			t.Fatalf("IPs[2] = %+v", eth0.IPs[2])
		}
	})

	t.Run("LXCInterfaces deduplicates ip-addresses and inet/inet6 and filters loopback", func(t *testing.T) {
		ifaces, err := c.LXCInterfaces(ctx, "pve", 200)
		if err != nil {
			t.Fatalf("LXCInterfaces() error: %v", err)
		}
		if len(ifaces) != 1 {
			t.Fatalf("len(ifaces) = %d, want 1 (lo filtered): %+v", len(ifaces), ifaces)
		}
		eth0 := ifaces[0]
		if eth0.Name != "eth0" || eth0.MAC != "bc:24:11:aa:bb:cc" || len(eth0.IPs) != 4 {
			t.Fatalf("unexpected eth0 (expected 4 deduplicated IPs): %+v", eth0)
		}
		want := []IPAddress{
			{Address: "192.168.1.50", Family: "ipv4", Prefix: 24, LinkLocal: false},
			{Address: "2001:db8:1::50", Family: "ipv6", Prefix: 64, LinkLocal: false},
			{Address: "fe80::be24:11ff:feaa:bbcc", Family: "ipv6", Prefix: 64, LinkLocal: true},
			{Address: "2001:db8:1::51", Family: "ipv6", Prefix: 64, LinkLocal: false},
		}
		for i, w := range want {
			if eth0.IPs[i] != w {
				t.Fatalf("eth0.IPs[%d] = %+v, want %+v", i, eth0.IPs[i], w)
			}
		}
	})

	t.Run("invalid inputs fail before HTTP request", func(t *testing.T) {
		var hits atomic.Int32
		rejectSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
		}))
		defer rejectSrv.Close()
		rc := newPinnedTestClient(t, rejectSrv, true)

		if _, err := rc.GuestConfig(ctx, "../pve", GuestQEMU, 100); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("GuestConfig bad node = %v, want ErrInvalidInput", err)
		}
		if _, err := rc.GuestConfig(ctx, "pve", GuestType("bad"), 100); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("GuestConfig bad type = %v, want ErrInvalidInput", err)
		}
		if _, err := rc.GuestConfig(ctx, "pve", GuestQEMU, 10); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("GuestConfig bad vmid = %v, want ErrInvalidInput", err)
		}
		if _, err := rc.GuestRRDData(ctx, "pve", GuestQEMU, 100, RRDTimeframe("week")); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("GuestRRDData bad timeframe = %v, want ErrInvalidInput", err)
		}
		if _, err := rc.GuestRRDData(ctx, "pve", GuestQEMU, 100, RRDTimeframe("")); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("GuestRRDData empty timeframe = %v, want ErrInvalidInput", err)
		}
		if _, err := rc.QEMUAgentInterfaces(ctx, "bad/node", 100); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("QEMUAgentInterfaces bad node = %v, want ErrInvalidInput", err)
		}
		if _, err := rc.QEMUAgentInterfaces(ctx, "pve", 0); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("QEMUAgentInterfaces bad vmid = %v, want ErrInvalidInput", err)
		}
		if _, err := rc.LXCInterfaces(ctx, "bad/node", 200); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("LXCInterfaces bad node = %v, want ErrInvalidInput", err)
		}
		if _, err := rc.LXCInterfaces(ctx, "pve", 1); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("LXCInterfaces bad vmid = %v, want ErrInvalidInput", err)
		}
		if got := hits.Load(); got != 0 {
			t.Fatalf("invalid inputs triggered %d HTTP requests, want 0", got)
		}
	})
}

func TestSnapshotAndBackupValidation(t *testing.T) {
	t.Run("ValidateSnapshotName rejects reserved current", func(t *testing.T) {
		for _, reserved := range []string{"current", "CURRENT", "Current"} {
			if err := ValidateSnapshotName(reserved); !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("ValidateSnapshotName(%q) error = %v, want ErrInvalidInput", reserved, err)
			}
		}
		if err := ValidateSnapshotName("currently"); err != nil {
			t.Fatalf("ValidateSnapshotName(currently) unexpected error: %v", err)
		}
		if err := ValidateSnapshotName("before-upgrade"); err != nil {
			t.Fatalf("ValidateSnapshotName(before-upgrade) unexpected error: %v", err)
		}
	})

	t.Run("ValidateSnapshotDescription", func(t *testing.T) {
		valid := []string{"", "Clean base install", strings.Repeat("a", 512)}
		for _, desc := range valid {
			if err := ValidateSnapshotDescription(desc); err != nil {
				t.Fatalf("ValidateSnapshotDescription(%q) unexpected error: %v", desc, err)
			}
		}
		invalid := []string{strings.Repeat("a", 513), "bad\x00desc"}
		for _, desc := range invalid {
			if err := ValidateSnapshotDescription(desc); !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("ValidateSnapshotDescription(%q) error = %v, want ErrInvalidInput", desc, err)
			}
		}
	})

	t.Run("ValidateStorageName", func(t *testing.T) {
		valid := []string{"a", "local", "local-lvm", "nas_backups.1", "A" + strings.Repeat("z0_-.", 12) + "abc"}
		for _, s := range valid {
			if err := ValidateStorageName(s); err != nil {
				t.Fatalf("ValidateStorageName(%q) unexpected error: %v", s, err)
			}
		}
		invalid := []string{
			"",
			strings.Repeat("a", 65),
			"1local",
			"-local",
			".local",
			"_local",
			"local..bak",
			"local/bak",
			"local%2fbak",
			"local bak",
		}
		for _, s := range invalid {
			if err := ValidateStorageName(s); !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("ValidateStorageName(%q) error = %v, want ErrInvalidInput", s, err)
			}
		}
	})

	t.Run("ValidateBackupMode", func(t *testing.T) {
		for _, m := range []BackupMode{BackupModeSnapshot, BackupModeSuspend, BackupModeStop} {
			if err := ValidateBackupMode(m); err != nil {
				t.Fatalf("ValidateBackupMode(%q) unexpected error: %v", m, err)
			}
		}
		for _, m := range []BackupMode{"", "SNAPSHOT", "live", "snapshot;stop"} {
			if err := ValidateBackupMode(m); !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("ValidateBackupMode(%q) error = %v, want ErrInvalidInput", m, err)
			}
		}
	})

	t.Run("ValidateBackupCompress", func(t *testing.T) {
		for _, c := range []BackupCompress{"", BackupCompressZstd, BackupCompressGzip, BackupCompressLzo, BackupCompressNone} {
			if err := ValidateBackupCompress(c); err != nil {
				t.Fatalf("ValidateBackupCompress(%q) unexpected error: %v", c, err)
			}
		}
		for _, c := range []BackupCompress{"lz4", "ZSTD", "1", "none"} {
			if err := ValidateBackupCompress(c); !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("ValidateBackupCompress(%q) error = %v, want ErrInvalidInput", c, err)
			}
		}
	})
}

func TestSnapshotsAndBackupsClient(t *testing.T) {
	snapshotsJSON := loadFixture(t, "snapshots.json")
	storagesJSON := loadFixture(t, "node_storages.json")
	backupsJSON := loadFixture(t, "storage_backups.json")
	upidJSON := loadFixture(t, "power_action_upid.json")

	t.Run("Snapshots and write operations", func(t *testing.T) {
		var sawCreateQEMU, sawCreateLXC, sawRollback, sawDelete bool

		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/api2/json/nodes/pve/qemu/100/snapshot":
				_, _ = w.Write(snapshotsJSON)

			case r.Method == http.MethodPost && r.URL.Path == "/api2/json/nodes/pve/qemu/100/snapshot":
				sawCreateQEMU = true
				if err := r.ParseForm(); err != nil {
					t.Errorf("ParseForm() error: %v", err)
				}
				if got := r.PostForm.Get("snapname"); got != "before-upgrade" {
					t.Errorf("snapname = %q, want before-upgrade", got)
				}
				if got := r.PostForm.Get("description"); got != "Before OS upgrade" {
					t.Errorf("description = %q, want Before OS upgrade", got)
				}
				if got := r.PostForm.Get("vmstate"); got != "1" {
					t.Errorf("vmstate = %q, want 1 for QEMU", got)
				}
				_, _ = w.Write(upidJSON)

			case r.Method == http.MethodPost && r.URL.Path == "/api2/json/nodes/pve/lxc/200/snapshot":
				sawCreateLXC = true
				if err := r.ParseForm(); err != nil {
					t.Errorf("ParseForm() error: %v", err)
				}
				if got := r.PostForm.Get("snapname"); got != "baseline" {
					t.Errorf("snapname = %q, want baseline", got)
				}
				if r.PostForm.Has("description") {
					t.Errorf("unexpected description form param for empty/whitespace description: %q", r.PostForm.Get("description"))
				}
				if r.PostForm.Has("vmstate") {
					t.Errorf("vmstate should be omitted for LXC, got %q", r.PostForm.Get("vmstate"))
				}
				_, _ = w.Write(upidJSON)

			case r.Method == http.MethodPost && r.URL.Path == "/api2/json/nodes/pve/qemu/100/snapshot/baseline/rollback":
				sawRollback = true
				body, _ := io.ReadAll(r.Body)
				if len(body) != 0 {
					t.Errorf("expected empty rollback body, got %q", string(body))
				}
				_, _ = w.Write(upidJSON)

			case r.Method == http.MethodDelete && r.URL.Path == "/api2/json/nodes/pve/qemu/100/snapshot/before-upgrade":
				sawDelete = true
				if ct := r.Header.Get("Content-Type"); ct != "" {
					t.Errorf("unexpected Content-Type on DELETE: %q", ct)
				}
				body, _ := io.ReadAll(r.Body)
				if len(body) != 0 {
					t.Errorf("expected empty DELETE body, got %q", string(body))
				}
				_, _ = w.Write(upidJSON)

			default:
				t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		c := newPinnedTestClient(t, srv, false)
		ctx := context.Background()

		snaps, err := c.Snapshots(ctx, "pve", GuestQEMU, 100)
		if err != nil {
			t.Fatalf("Snapshots() error: %v", err)
		}
		if len(snaps) != 3 {
			t.Fatalf("len(Snapshots()) = %d, want 3", len(snaps))
		}
		if snaps[0].Name != "baseline" || snaps[0].Parent != "" || snaps[0].SnapTime != 1733900000 ||
			snaps[0].Description != "Clean base install" || snaps[0].VMState != 0 {
			t.Fatalf("snaps[0] = %+v", snaps[0])
		}
		if snaps[1].Name != "before-upgrade" || snaps[1].Parent != "baseline" || snaps[1].SnapTime != 1733950000 ||
			snaps[1].Description != "Before OS upgrade" || snaps[1].VMState != 1 {
			t.Fatalf("snaps[1] = %+v", snaps[1])
		}
		if snaps[2].Name != "current" || snaps[2].Parent != "before-upgrade" || snaps[2].Description != "You are here!" {
			t.Fatalf("snaps[2] = %+v", snaps[2])
		}

		upid, err := c.CreateSnapshot(ctx, "pve", GuestQEMU, 100, CreateSnapshotParams{
			Name:        "before-upgrade",
			Description: "  Before OS upgrade  ",
			VMState:     true,
		})
		if err != nil || upid != testUPID {
			t.Fatalf("CreateSnapshot(qemu) = (%q, %v), want (%q, nil)", upid, err, testUPID)
		}

		upid, err = c.CreateSnapshot(ctx, "pve", GuestLXC, 200, CreateSnapshotParams{
			Name:        "baseline",
			Description: "   ",
			VMState:     true,
		})
		if err != nil || upid != testUPID {
			t.Fatalf("CreateSnapshot(lxc) = (%q, %v), want (%q, nil)", upid, err, testUPID)
		}

		upid, err = c.RollbackSnapshot(ctx, "pve", GuestQEMU, 100, "baseline")
		if err != nil || upid != testUPID {
			t.Fatalf("RollbackSnapshot() = (%q, %v), want (%q, nil)", upid, err, testUPID)
		}

		upid, err = c.DeleteSnapshot(ctx, "pve", GuestQEMU, 100, "before-upgrade")
		if err != nil || upid != testUPID {
			t.Fatalf("DeleteSnapshot() = (%q, %v), want (%q, nil)", upid, err, testUPID)
		}

		if !sawCreateQEMU || !sawCreateLXC || !sawRollback || !sawDelete {
			t.Fatalf("missing expected requests: createQEMU=%v createLXC=%v rollback=%v delete=%v",
				sawCreateQEMU, sawCreateLXC, sawRollback, sawDelete)
		}
	})

	t.Run("NodeBackupStorages, StorageBackups, and CreateBackup", func(t *testing.T) {
		var backupCalls atomic.Int32
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/api2/json/nodes/pve/storage":
				if got := r.URL.Query().Get("content"); got != "backup" {
					t.Errorf("storage query content = %q, want backup", got)
				}
				_, _ = w.Write(storagesJSON)

			case r.Method == http.MethodGet && r.URL.Path == "/api2/json/nodes/pve/storage/local/content":
				q := r.URL.Query()
				if q.Get("content") != "backup" || q.Get("vmid") != "100" {
					t.Errorf("storage content query = %v, want content=backup&vmid=100", q)
				}
				_, _ = w.Write(backupsJSON)

			case r.Method == http.MethodPost && r.URL.Path == "/api2/json/nodes/pve/vzdump":
				call := backupCalls.Add(1)
				if err := r.ParseForm(); err != nil {
					t.Errorf("ParseForm() error: %v", err)
				}
				if r.PostForm.Get("vmid") != "100" || r.PostForm.Get("storage") != "local" {
					t.Errorf("unexpected vmid/storage form = %v", r.PostForm)
				}
				if call == 1 {
					if r.PostForm.Get("mode") != "snapshot" || r.PostForm.Get("compress") != "zstd" {
						t.Errorf("call 1 mode/compress = %v, want snapshot/zstd", r.PostForm)
					}
				} else {
					if r.PostForm.Get("mode") != "stop" || r.PostForm.Get("compress") != "gzip" {
						t.Errorf("call 2 mode/compress = %v, want stop/gzip", r.PostForm)
					}
				}
				_, _ = w.Write(upidJSON)

			default:
				t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		c := newPinnedTestClient(t, srv, false)
		ctx := context.Background()

		storages, err := c.NodeBackupStorages(ctx, "pve")
		if err != nil {
			t.Fatalf("NodeBackupStorages() error: %v", err)
		}
		if len(storages) != 2 {
			t.Fatalf("len(NodeBackupStorages()) = %d, want 2", len(storages))
		}
		if storages[0].Storage != "local" || storages[0].Type != "dir" || storages[0].Content != "backup,iso,vztmpl" ||
			storages[0].Avail != 53687091200 || storages[0].Used != 10737418240 || storages[0].Total != 64424509440 ||
			storages[0].Active != 1 || storages[0].Enabled != 1 {
			t.Fatalf("storages[0] = %+v", storages[0])
		}
		if storages[1].Storage != "nas-backups" || storages[1].Type != "nfs" || storages[1].Active != 0 || storages[1].Enabled != 1 {
			t.Fatalf("storages[1] = %+v", storages[1])
		}

		backups, err := c.StorageBackups(ctx, "pve", "local", 100)
		if err != nil {
			t.Fatalf("StorageBackups() error: %v", err)
		}
		if len(backups) != 2 {
			t.Fatalf("len(StorageBackups()) = %d, want 2", len(backups))
		}
		if backups[0].VolID != "local:backup/vzdump-qemu-100-2026_12_10-02_00_00.vma.zst" ||
			backups[0].Format != "vma.zst" || backups[0].Size != 2147483648 ||
			backups[0].CTime != 1765332000 || backups[0].VMID != 100 ||
			backups[0].Notes != "Nightly automated backup" || backups[0].Protected != 1 {
			t.Fatalf("backups[0] = %+v", backups[0])
		}
		if backups[1].VolID != "local:backup/vzdump-qemu-100-2026_12_01-02_00_00.vma.zst" || backups[1].Protected != 0 {
			t.Fatalf("backups[1] = %+v", backups[1])
		}

		upid, err := c.CreateBackup(ctx, "pve", BackupParams{
			VMID:    100,
			Storage: "local",
			Mode:    BackupModeSnapshot,
		})
		if err != nil || upid != testUPID {
			t.Fatalf("CreateBackup(default compress) = (%q, %v), want (%q, nil)", upid, err, testUPID)
		}

		upid, err = c.CreateBackup(ctx, "pve", BackupParams{
			VMID:     100,
			Storage:  "local",
			Mode:     BackupModeStop,
			Compress: BackupCompressGzip,
		})
		if err != nil || upid != testUPID {
			t.Fatalf("CreateBackup(gzip) = (%q, %v), want (%q, nil)", upid, err, testUPID)
		}
	})

	t.Run("null data arrays return non-nil empty slices", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"data": null}`))
		}))
		defer srv.Close()

		c := newPinnedTestClient(t, srv, true)
		ctx := context.Background()

		snaps, err := c.Snapshots(ctx, "pve", GuestQEMU, 100)
		if err != nil || snaps == nil || len(snaps) != 0 {
			t.Fatalf("Snapshots(null) = (%#v, %v), want non-nil empty slice", snaps, err)
		}
		storages, err := c.NodeBackupStorages(ctx, "pve")
		if err != nil || storages == nil || len(storages) != 0 {
			t.Fatalf("NodeBackupStorages(null) = (%#v, %v), want non-nil empty slice", storages, err)
		}
		backups, err := c.StorageBackups(ctx, "pve", "local", 100)
		if err != nil || backups == nil || len(backups) != 0 {
			t.Fatalf("StorageBackups(null) = (%#v, %v), want non-nil empty slice", backups, err)
		}
	})

	t.Run("read-only mode blocks all snapshot and backup write methods with zero HTTP requests", func(t *testing.T) {
		var hits atomic.Int32
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
		}))
		defer srv.Close()

		ro := newPinnedTestClient(t, srv, true)
		ctx := context.Background()

		if _, err := ro.CreateSnapshot(ctx, "pve", GuestQEMU, 100, CreateSnapshotParams{Name: "snap1"}); !errors.Is(err, ErrReadOnly) {
			t.Fatalf("CreateSnapshot() error = %v, want ErrReadOnly", err)
		}
		if _, err := ro.RollbackSnapshot(ctx, "pve", GuestQEMU, 100, "snap1"); !errors.Is(err, ErrReadOnly) {
			t.Fatalf("RollbackSnapshot() error = %v, want ErrReadOnly", err)
		}
		if _, err := ro.DeleteSnapshot(ctx, "pve", GuestQEMU, 100, "snap1"); !errors.Is(err, ErrReadOnly) {
			t.Fatalf("DeleteSnapshot() error = %v, want ErrReadOnly", err)
		}
		if _, err := ro.CreateBackup(ctx, "pve", BackupParams{VMID: 100, Storage: "local", Mode: BackupModeSnapshot}); !errors.Is(err, ErrReadOnly) {
			t.Fatalf("CreateBackup() error = %v, want ErrReadOnly", err)
		}

		if got := hits.Load(); got != 0 {
			t.Fatalf("read-only writes made %d HTTP requests, want 0", got)
		}
	})

	t.Run("invalid inputs rejected before HTTP request", func(t *testing.T) {
		var hits atomic.Int32
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
		}))
		defer srv.Close()

		rw := newPinnedTestClient(t, srv, false)
		ctx := context.Background()

		if _, err := rw.Snapshots(ctx, "../pve", GuestQEMU, 100); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("Snapshots bad node = %v, want ErrInvalidInput", err)
		}
		if _, err := rw.Snapshots(ctx, "pve", GuestType("bad"), 100); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("Snapshots bad guestType = %v, want ErrInvalidInput", err)
		}
		if _, err := rw.Snapshots(ctx, "pve", GuestQEMU, 99); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("Snapshots bad vmid = %v, want ErrInvalidInput", err)
		}

		if _, err := rw.CreateSnapshot(ctx, "pve", GuestQEMU, 100, CreateSnapshotParams{Name: "current"}); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("CreateSnapshot reserved current = %v, want ErrInvalidInput", err)
		}
		if _, err := rw.CreateSnapshot(ctx, "pve", GuestQEMU, 100, CreateSnapshotParams{Name: "1bad"}); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("CreateSnapshot bad snapname = %v, want ErrInvalidInput", err)
		}
		if _, err := rw.CreateSnapshot(ctx, "pve", GuestQEMU, 100, CreateSnapshotParams{Name: "good", Description: strings.Repeat("x", 513)}); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("CreateSnapshot oversized description = %v, want ErrInvalidInput", err)
		}

		if _, err := rw.RollbackSnapshot(ctx, "pve", GuestQEMU, 100, "CURRENT"); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("RollbackSnapshot reserved CURRENT = %v, want ErrInvalidInput", err)
		}
		if _, err := rw.RollbackSnapshot(ctx, "pve", GuestQEMU, 100, "../snap"); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("RollbackSnapshot bad snapname = %v, want ErrInvalidInput", err)
		}

		if _, err := rw.DeleteSnapshot(ctx, "pve", GuestQEMU, 100, "current"); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("DeleteSnapshot reserved current = %v, want ErrInvalidInput", err)
		}
		if _, err := rw.DeleteSnapshot(ctx, "pve", GuestQEMU, 100, "snap/1"); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("DeleteSnapshot bad snapname = %v, want ErrInvalidInput", err)
		}

		if _, err := rw.NodeBackupStorages(ctx, "pve/bad"); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("NodeBackupStorages bad node = %v, want ErrInvalidInput", err)
		}

		if _, err := rw.StorageBackups(ctx, "pve", "local..bad", 100); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("StorageBackups bad storage = %v, want ErrInvalidInput", err)
		}
		if _, err := rw.StorageBackups(ctx, "pve", "local", 50); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("StorageBackups bad vmid = %v, want ErrInvalidInput", err)
		}

		if _, err := rw.CreateBackup(ctx, "pve", BackupParams{VMID: 99, Storage: "local", Mode: BackupModeSnapshot}); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("CreateBackup bad vmid = %v, want ErrInvalidInput", err)
		}
		if _, err := rw.CreateBackup(ctx, "pve", BackupParams{VMID: 100, Storage: "1bad", Mode: BackupModeSnapshot}); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("CreateBackup bad storage = %v, want ErrInvalidInput", err)
		}
		if _, err := rw.CreateBackup(ctx, "pve", BackupParams{VMID: 100, Storage: "local", Mode: BackupMode("invalid")}); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("CreateBackup bad mode = %v, want ErrInvalidInput", err)
		}
		if _, err := rw.CreateBackup(ctx, "pve", BackupParams{VMID: 100, Storage: "local", Mode: BackupModeSnapshot, Compress: BackupCompress("lz4")}); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("CreateBackup bad compress = %v, want ErrInvalidInput", err)
		}

		if got := hits.Load(); got != 0 {
			t.Fatalf("invalid inputs triggered %d HTTP requests, want 0", got)
		}
	})
}
