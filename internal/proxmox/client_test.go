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
	"encoding/pem"
	"errors"
	"fmt"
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
