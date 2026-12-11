package main

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

func setupTestServer(t *testing.T, delay time.Duration) (*httptest.Server, *http.Client, string) {
	t.Helper()

	secret, err := generateRandomHex(16)
	if err != nil {
		t.Fatalf("generateRandomHex() error: %v", err)
	}
	if len(secret) != 32 {
		t.Fatalf("len(secret) = %d, want 32", len(secret))
	}

	cert, fingerprint, err := generateSelfSignedCert()
	if err != nil {
		t.Fatalf("generateSelfSignedCert() error: %v", err)
	}
	if cert.Leaf == nil {
		t.Fatal("cert.Leaf is nil")
	}
	sum := sha256.Sum256(cert.Leaf.Raw)
	if got := hex.EncodeToString(sum[:]); got != fingerprint {
		t.Fatalf("fingerprint = %q, want %q", fingerprint, got)
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	ms := newMockServer(mockPrincipal, secret, delay, logger)
	t.Cleanup(ms.Close)

	srv := httptest.NewUnstartedServer(ms.handler())
	srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	pool := x509.NewCertPool()
	pool.AddCert(cert.Leaf)

	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS12,
				RootCAs:    pool,
			},
		},
	}

	authHeader := "PVEAPIToken=" + mockPrincipal + "=" + secret
	return srv, client, authHeader
}

func doJSONRequest(t *testing.T, client *http.Client, method, targetURL, authHeader string, out any) (int, []byte) {
	t.Helper()

	req, err := http.NewRequest(method, targetURL, nil)
	if err != nil {
		t.Fatalf("NewRequest(%s %s) error: %v", method, targetURL, err)
	}
	if authHeader != "" {
		req.Header.Set("Authorization", authHeader)
	}

	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("Do(%s %s) error: %v", method, targetURL, err)
	}
	defer func() {
		_ = resp.Body.Close()
	}()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("ReadAll(%s %s) error: %v", method, targetURL, err)
	}

	if out != nil && resp.StatusCode >= 200 && resp.StatusCode < 300 {
		if err := json.Unmarshal(body, out); err != nil {
			t.Fatalf("Unmarshal(%s %s) error: %v; body=%s", method, targetURL, err, string(body))
		}
	}
	return resp.StatusCode, body
}

func TestMockPVEAuthAndEndpoints(t *testing.T) {
	srv, client, authHeader := setupTestServer(t, 40*time.Millisecond)

	// 1. Auth rejection on missing and invalid headers.
	for _, badAuth := range []string{"", "PVEAPIToken=" + mockPrincipal + "=wrong"} {
		code, body := doJSONRequest(t, client, http.MethodGet, srv.URL+"/api2/json/version", badAuth, nil)
		if code != http.StatusUnauthorized {
			t.Fatalf("auth=%q status = %d, want 401; body=%s", badAuth, code, string(body))
		}
		var errEnv apiErrorEnvelope
		if err := json.Unmarshal(body, &errEnv); err != nil {
			t.Fatalf("unmarshal 401 JSON error: %v", err)
		}
		if errEnv.Error == "" {
			t.Fatalf("expected non-empty error field in 401 response, got %s", string(body))
		}
	}

	// 2. GET /api2/json/version
	var verEnv struct {
		Data versionInfo `json:"data"`
	}
	code, _ := doJSONRequest(t, client, http.MethodGet, srv.URL+"/api2/json/version", authHeader, &verEnv)
	if code != http.StatusOK {
		t.Fatalf("version status = %d, want 200", code)
	}
	if verEnv.Data.Version != "9.3.1" || verEnv.Data.Release != "9.3" || verEnv.Data.RepoID != "mockpve" {
		t.Fatalf("version data = %+v", verEnv.Data)
	}

	// 3. GET /api2/json/cluster/resources
	var resEnv struct {
		Data []resourceItem `json:"data"`
	}
	code, _ = doJSONRequest(t, client, http.MethodGet, srv.URL+"/api2/json/cluster/resources", authHeader, &resEnv)
	if code != http.StatusOK {
		t.Fatalf("cluster/resources status = %d, want 200", code)
	}
	if len(resEnv.Data) != 8 {
		t.Fatalf("len(cluster/resources) = %d, want 8 (1 node + 6 guests + 1 storage)", len(resEnv.Data))
	}

	// Verify initial historical tasks newest-first.
	var clusterTasksEnv struct {
		Data []clusterTask `json:"data"`
	}
	code, _ = doJSONRequest(t, client, http.MethodGet, srv.URL+"/api2/json/cluster/tasks", authHeader, &clusterTasksEnv)
	if code != http.StatusOK {
		t.Fatalf("cluster/tasks status = %d, want 200", code)
	}
	if len(clusterTasksEnv.Data) != 2 {
		t.Fatalf("len(cluster/tasks) = %d, want 2", len(clusterTasksEnv.Data))
	}
	if clusterTasksEnv.Data[0].Type != "vzdump" || clusterTasksEnv.Data[1].Type != "qmstart" {
		t.Fatalf("unexpected initial cluster/tasks order: %+v", clusterTasksEnv.Data)
	}

	// Reject template power action with 400.
	code, _ = doJSONRequest(t, client, http.MethodPost, srv.URL+"/api2/json/nodes/pve/qemu/102/status/start", authHeader, nil)
	if code != http.StatusBadRequest {
		t.Fatalf("template start status = %d, want 400", code)
	}

	// 4. POST /api2/json/nodes/pve/qemu/101/status/start on stopped qemu/101.
	var upidEnv struct {
		Data string `json:"data"`
	}
	code, _ = doJSONRequest(t, client, http.MethodPost, srv.URL+"/api2/json/nodes/pve/qemu/101/status/start", authHeader, &upidEnv)
	if code != http.StatusOK {
		t.Fatalf("start qemu/101 status = %d, want 200", code)
	}
	upid := upidEnv.Data
	if upid == "" {
		t.Fatal("expected non-empty UPID")
	}

	// 5. Poll task status until stopped + OK (using path-escaped UPID like Proxmox client).
	escapedUPID := url.PathEscape(upid)
	statusURL := srv.URL + "/api2/json/nodes/pve/tasks/" + escapedUPID + "/status"

	var finalTask taskStatus
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		var stEnv struct {
			Data taskStatus `json:"data"`
		}
		code, _ = doJSONRequest(t, client, http.MethodGet, statusURL, authHeader, &stEnv)
		if code != http.StatusOK {
			t.Fatalf("task status code = %d, want 200", code)
		}
		finalTask = stEnv.Data
		if finalTask.Status == "stopped" {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if finalTask.Status != "stopped" || finalTask.ExitStatus != "OK" {
		t.Fatalf("final task status = %+v, want stopped + OK", finalTask)
	}

	// 6. Check task log lines + start/limit slicing.
	logURL := srv.URL + "/api2/json/nodes/pve/tasks/" + escapedUPID + "/log"
	var logEnv struct {
		Data []taskLogEntry `json:"data"`
	}
	code, _ = doJSONRequest(t, client, http.MethodGet, logURL, authHeader, &logEnv)
	if code != http.StatusOK {
		t.Fatalf("task log status = %d, want 200", code)
	}
	if len(logEnv.Data) != 2 || logEnv.Data[0].Text != "starting VM 101" || logEnv.Data[1].Text != "TASK OK" {
		t.Fatalf("task log = %+v", logEnv.Data)
	}

	var slicedLogEnv struct {
		Data []taskLogEntry `json:"data"`
	}
	code, _ = doJSONRequest(t, client, http.MethodGet, logURL+"?start=1&limit=1", authHeader, &slicedLogEnv)
	if code != http.StatusOK {
		t.Fatalf("sliced task log status = %d, want 200", code)
	}
	if len(slicedLogEnv.Data) != 1 || slicedLogEnv.Data[0].LineNumber != 2 || slicedLogEnv.Data[0].Text != "TASK OK" {
		t.Fatalf("sliced task log = %+v", slicedLogEnv.Data)
	}

	// 7. Verify qemu/101 transitioned to running in guest status and cluster/resources.
	var guestEnv struct {
		Data guestStatus `json:"data"`
	}
	code, _ = doJSONRequest(t, client, http.MethodGet, srv.URL+"/api2/json/nodes/pve/qemu/101/status/current", authHeader, &guestEnv)
	if code != http.StatusOK {
		t.Fatalf("guest status code = %d, want 200", code)
	}
	if guestEnv.Data.Status != "running" || guestEnv.Data.PID == 0 {
		t.Fatalf("guest 101 status = %+v, want running with non-zero PID", guestEnv.Data)
	}

	var updatedResEnv struct {
		Data []resourceItem `json:"data"`
	}
	code, _ = doJSONRequest(t, client, http.MethodGet, srv.URL+"/api2/json/cluster/resources", authHeader, &updatedResEnv)
	if code != http.StatusOK {
		t.Fatalf("updated cluster/resources status = %d, want 200", code)
	}
	found101 := false
	for _, r := range updatedResEnv.Data {
		if r.ID == "qemu/101" {
			found101 = true
			if r.Status != "running" {
				t.Fatalf("cluster/resources qemu/101 status = %q, want running", r.Status)
			}
		}
	}
	if !found101 {
		t.Fatal("qemu/101 missing from cluster/resources")
	}

	// Verify cluster/tasks now has 3 tasks with newest first.
	var updatedTasksEnv struct {
		Data []clusterTask `json:"data"`
	}
	code, _ = doJSONRequest(t, client, http.MethodGet, srv.URL+"/api2/json/cluster/tasks", authHeader, &updatedTasksEnv)
	if code != http.StatusOK {
		t.Fatalf("updated cluster/tasks status = %d, want 200", code)
	}
	if len(updatedTasksEnv.Data) != 3 || updatedTasksEnv.Data[0].UPID != upid || updatedTasksEnv.Data[0].Status != "OK" {
		t.Fatalf("updated cluster/tasks[0] = %+v, want UPID %s with OK", updatedTasksEnv.Data[0], upid)
	}
}

func TestMockPVEInvalidTransitionAndReboot(t *testing.T) {
	srv, client, authHeader := setupTestServer(t, 40*time.Millisecond)

	// Starting already-running qemu/100 returns UPID and fails task cleanly.
	var startEnv struct {
		Data string `json:"data"`
	}
	code, _ := doJSONRequest(t, client, http.MethodPost, srv.URL+"/api2/json/nodes/pve/qemu/100/status/start", authHeader, &startEnv)
	if code != http.StatusOK || startEnv.Data == "" {
		t.Fatalf("start already-running code=%d data=%q", code, startEnv.Data)
	}

	statusURL := srv.URL + "/api2/json/nodes/pve/tasks/" + url.PathEscape(startEnv.Data) + "/status"
	var st taskStatus
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		var env struct {
			Data taskStatus `json:"data"`
		}
		code, _ = doJSONRequest(t, client, http.MethodGet, statusURL, authHeader, &env)
		if code != http.StatusOK {
			t.Fatalf("task status code = %d", code)
		}
		st = env.Data
		if st.Status == "stopped" {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if st.Status != "stopped" || st.ExitStatus != "VM 100 already running" {
		t.Fatalf("invalid transition task status = %+v", st)
	}

	// Reboot running lxc/200 transitions back to running with TASK OK.
	var rebootEnv struct {
		Data string `json:"data"`
	}
	code, _ = doJSONRequest(t, client, http.MethodPost, srv.URL+"/api2/json/nodes/pve/lxc/200/status/reboot", authHeader, &rebootEnv)
	if code != http.StatusOK || rebootEnv.Data == "" {
		t.Fatalf("reboot lxc/200 code=%d data=%q", code, rebootEnv.Data)
	}

	rebootStatusURL := srv.URL + "/api2/json/nodes/pve/tasks/" + url.PathEscape(rebootEnv.Data) + "/status"
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		var env struct {
			Data taskStatus `json:"data"`
		}
		code, _ = doJSONRequest(t, client, http.MethodGet, rebootStatusURL, authHeader, &env)
		if code != http.StatusOK {
			t.Fatalf("reboot task status code = %d", code)
		}
		st = env.Data
		if st.Status == "stopped" {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if st.Status != "stopped" || st.ExitStatus != "OK" {
		t.Fatalf("reboot task status = %+v, want stopped + OK", st)
	}

	var lxcEnv struct {
		Data guestStatus `json:"data"`
	}
	code, _ = doJSONRequest(t, client, http.MethodGet, srv.URL+"/api2/json/nodes/pve/lxc/200/status/current", authHeader, &lxcEnv)
	if code != http.StatusOK || lxcEnv.Data.Status != "running" {
		t.Fatalf("lxc/200 after reboot = %+v (code=%d)", lxcEnv.Data, code)
	}
}
