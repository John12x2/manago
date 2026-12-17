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
	"strings"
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

func waitForTaskDone(t *testing.T, client *http.Client, baseURL, authHeader, upid string) taskStatus {
	t.Helper()
	statusURL := baseURL + "/api2/json/nodes/pve/tasks/" + url.PathEscape(upid) + "/status"
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		var env struct {
			Data taskStatus `json:"data"`
		}
		code, _ := doJSONRequest(t, client, http.MethodGet, statusURL, authHeader, &env)
		if code != http.StatusOK {
			t.Fatalf("task status code = %d, want 200", code)
		}
		if env.Data.Status == "stopped" {
			return env.Data
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for task %s", upid)
	return taskStatus{}
}

func TestMockPVEM4EndpointsAuthRequired(t *testing.T) {
	srv, client, _ := setupTestServer(t, 10*time.Millisecond)

	paths := []string{
		"/api2/json/nodes/pve/qemu/100/config",
		"/api2/json/nodes/pve/qemu/100/rrddata?timeframe=hour",
		"/api2/json/nodes/pve/qemu/100/agent/network-get-interfaces",
		"/api2/json/nodes/pve/lxc/200/interfaces",
	}

	for _, path := range paths {
		for _, badAuth := range []string{"", "PVEAPIToken=" + mockPrincipal + "=wrong"} {
			code, body := doJSONRequest(t, client, http.MethodGet, srv.URL+path, badAuth, nil)
			if code != http.StatusUnauthorized {
				t.Fatalf("GET %s auth=%q status = %d, want 401; body=%s", path, badAuth, code, string(body))
			}
			var errEnv apiErrorEnvelope
			if err := json.Unmarshal(body, &errEnv); err != nil {
				t.Fatalf("GET %s unmarshal 401 error: %v", path, err)
			}
			if errEnv.Error == "" {
				t.Fatalf("GET %s expected non-empty error field in 401 response, got %s", path, string(body))
			}
		}
	}
}

func TestMockPVEGuestConfig(t *testing.T) {
	srv, client, authHeader := setupTestServer(t, 10*time.Millisecond)

	// QEMU 100 (ubuntu-app)
	var qemu100Env struct {
		Data map[string]any `json:"data"`
	}
	code, _ := doJSONRequest(t, client, http.MethodGet, srv.URL+"/api2/json/nodes/pve/qemu/100/config", authHeader, &qemu100Env)
	if code != http.StatusOK {
		t.Fatalf("qemu/100 config status = %d, want 200", code)
	}
	for _, key := range []string{"name", "description", "ostype", "bios", "scsi0", "efidisk0", "net0", "agent", "cores", "memory"} {
		if _, ok := qemu100Env.Data[key]; !ok {
			t.Fatalf("qemu/100 config missing key %q: %+v", key, qemu100Env.Data)
		}
	}
	if qemu100Env.Data["name"] != "ubuntu-app" || qemu100Env.Data["bios"] != "ovmf" || qemu100Env.Data["agent"] != "1" {
		t.Fatalf("unexpected qemu/100 config fields: %+v", qemu100Env.Data)
	}

	// QEMU 101 (debian-dev, agent=0)
	var qemu101Env struct {
		Data map[string]any `json:"data"`
	}
	code, _ = doJSONRequest(t, client, http.MethodGet, srv.URL+"/api2/json/nodes/pve/qemu/101/config", authHeader, &qemu101Env)
	if code != http.StatusOK {
		t.Fatalf("qemu/101 config status = %d, want 200", code)
	}
	if qemu101Env.Data["agent"] != "0" || qemu101Env.Data["bios"] != "seabios" {
		t.Fatalf("unexpected qemu/101 config fields: %+v", qemu101Env.Data)
	}

	// LXC 200 (pihole, running, static IP + mp0)
	var lxc200Env struct {
		Data map[string]any `json:"data"`
	}
	code, _ = doJSONRequest(t, client, http.MethodGet, srv.URL+"/api2/json/nodes/pve/lxc/200/config", authHeader, &lxc200Env)
	if code != http.StatusOK {
		t.Fatalf("lxc/200 config status = %d, want 200", code)
	}
	for _, key := range []string{"hostname", "rootfs", "mp0", "net0", "unprivileged", "ostype", "arch", "swap"} {
		if _, ok := lxc200Env.Data[key]; !ok {
			t.Fatalf("lxc/200 config missing key %q: %+v", key, lxc200Env.Data)
		}
	}
	if lxc200Env.Data["hostname"] != "pihole" || lxc200Env.Data["ostype"] != "debian" || lxc200Env.Data["arch"] != "amd64" {
		t.Fatalf("unexpected lxc/200 config fields: %+v", lxc200Env.Data)
	}

	// LXC 201 (caddy-proxy, DHCP) and LXC 202 (backup-worker, stopped, static IP)
	var lxc201Env, lxc202Env struct {
		Data map[string]any `json:"data"`
	}
	code, _ = doJSONRequest(t, client, http.MethodGet, srv.URL+"/api2/json/nodes/pve/lxc/201/config", authHeader, &lxc201Env)
	if code != http.StatusOK {
		t.Fatalf("lxc/201 config status = %d, want 200", code)
	}
	if net0, _ := lxc201Env.Data["net0"].(string); !strings.Contains(net0, "ip=dhcp") {
		t.Fatalf("lxc/201 net0 = %q, want ip=dhcp", net0)
	}

	code, _ = doJSONRequest(t, client, http.MethodGet, srv.URL+"/api2/json/nodes/pve/lxc/202/config", authHeader, &lxc202Env)
	if code != http.StatusOK {
		t.Fatalf("lxc/202 config status = %d, want 200", code)
	}
	if net0, _ := lxc202Env.Data["net0"].(string); !strings.Contains(net0, "ip=10.10.10.202/24") {
		t.Fatalf("lxc/202 net0 = %q, want static IP", net0)
	}

	// 404 on unknown guest and unknown node; 400 on invalid VMID.
	for _, target := range []string{
		"/api2/json/nodes/pve/qemu/999/config",
		"/api2/json/nodes/pve/lxc/999/config",
		"/api2/json/nodes/other/qemu/100/config",
	} {
		code, _ = doJSONRequest(t, client, http.MethodGet, srv.URL+target, authHeader, nil)
		if code != http.StatusNotFound {
			t.Fatalf("GET %s status = %d, want 404", target, code)
		}
	}
	code, _ = doJSONRequest(t, client, http.MethodGet, srv.URL+"/api2/json/nodes/pve/qemu/99/config", authHeader, nil)
	if code != http.StatusBadRequest {
		t.Fatalf("invalid vmid status = %d, want 400", code)
	}
}

func TestMockPVERRDData(t *testing.T) {
	srv, client, authHeader := setupTestServer(t, 10*time.Millisecond)

	// Default timeframe (hour) and explicit hour.
	var hourEnv1, hourEnv2 struct {
		Data []rrdPoint `json:"data"`
	}
	code, _ := doJSONRequest(t, client, http.MethodGet, srv.URL+"/api2/json/nodes/pve/qemu/100/rrddata", authHeader, &hourEnv1)
	if code != http.StatusOK {
		t.Fatalf("default rrddata status = %d, want 200", code)
	}
	code, _ = doJSONRequest(t, client, http.MethodGet, srv.URL+"/api2/json/nodes/pve/qemu/100/rrddata?timeframe=hour", authHeader, &hourEnv2)
	if code != http.StatusOK {
		t.Fatalf("hour rrddata status = %d, want 200", code)
	}
	if len(hourEnv1.Data) != 60 || len(hourEnv2.Data) != 60 {
		t.Fatalf("hour rrddata point counts = %d, %d, want 60", len(hourEnv1.Data), len(hourEnv2.Data))
	}

	nonNullCount := 0
	nullCount := 0
	for i, pt := range hourEnv2.Data {
		if i > 0 && pt.Time-hourEnv2.Data[i-1].Time != 60 {
			t.Fatalf("hour rrddata step at %d = %d, want 60", i, pt.Time-hourEnv2.Data[i-1].Time)
		}
		if pt.CPU == nil {
			nullCount++
			if pt.Mem != nil {
				t.Fatalf("expected nil mem on gap point %d", i)
			}
			continue
		}
		nonNullCount++
		if *pt.CPU < 0 || *pt.CPU > 1 || *pt.Mem < 0 || *pt.NetIn < 0 || *pt.NetOut < 0 || *pt.DiskRead < 0 || *pt.DiskWrite < 0 {
			t.Fatalf("invalid negative/out-of-range metric at %d: %+v", i, pt)
		}
		// Verify deterministic metric calculation between calls.
		if hourEnv1.Data[i].CPU != nil && *pt.CPU != *hourEnv1.Data[i].CPU {
			t.Fatalf("non-deterministic CPU at %d: %v vs %v", i, *pt.CPU, *hourEnv1.Data[i].CPU)
		}
	}
	if nonNullCount == 0 || nullCount == 0 {
		t.Fatalf("expected both non-null and null gap points for hour rrddata; nonNull=%d null=%d", nonNullCount, nullCount)
	}

	// Day timeframe on LXC 200.
	var dayEnv struct {
		Data []rrdPoint `json:"data"`
	}
	code, _ = doJSONRequest(t, client, http.MethodGet, srv.URL+"/api2/json/nodes/pve/lxc/200/rrddata?timeframe=day", authHeader, &dayEnv)
	if code != http.StatusOK {
		t.Fatalf("day rrddata status = %d, want 200", code)
	}
	if len(dayEnv.Data) != 70 {
		t.Fatalf("day rrddata point count = %d, want 70", len(dayEnv.Data))
	}
	for i := 1; i < len(dayEnv.Data); i++ {
		if dayEnv.Data[i].Time-dayEnv.Data[i-1].Time != 1200 {
			t.Fatalf("day rrddata step at %d = %d, want 1200", i, dayEnv.Data[i].Time-dayEnv.Data[i-1].Time)
		}
	}

	// Stopped guest (lxc/202) should have null trailing points.
	var stoppedEnv struct {
		Data []rrdPoint `json:"data"`
	}
	code, _ = doJSONRequest(t, client, http.MethodGet, srv.URL+"/api2/json/nodes/pve/lxc/202/rrddata?timeframe=hour", authHeader, &stoppedEnv)
	if code != http.StatusOK {
		t.Fatalf("stopped rrddata status = %d, want 200", code)
	}
	last := stoppedEnv.Data[len(stoppedEnv.Data)-1]
	if last.CPU != nil || last.Mem != nil {
		t.Fatalf("expected stopped guest trailing rrd point to be null, got %+v", last)
	}

	// Invalid timeframe -> 400.
	code, body := doJSONRequest(t, client, http.MethodGet, srv.URL+"/api2/json/nodes/pve/qemu/100/rrddata?timeframe=week", authHeader, nil)
	if code != http.StatusBadRequest {
		t.Fatalf("invalid timeframe status = %d, want 400; body=%s", code, string(body))
	}

	// Unknown guest -> 404.
	code, _ = doJSONRequest(t, client, http.MethodGet, srv.URL+"/api2/json/nodes/pve/qemu/999/rrddata?timeframe=hour", authHeader, nil)
	if code != http.StatusNotFound {
		t.Fatalf("unknown guest rrddata status = %d, want 404", code)
	}
}

func TestMockPVEQEMUAgentInterfaces(t *testing.T) {
	srv, client, authHeader := setupTestServer(t, 10*time.Millisecond)

	// Running QEMU VM 100 with agent=1 returns lo + eth0 (IPv4 + global IPv6).
	var env struct {
		Data qemuAgentNetworkResult `json:"data"`
	}
	code, _ := doJSONRequest(t, client, http.MethodGet, srv.URL+"/api2/json/nodes/pve/qemu/100/agent/network-get-interfaces", authHeader, &env)
	if code != http.StatusOK {
		t.Fatalf("qemu/100 agent interfaces status = %d, want 200", code)
	}
	if len(env.Data.Result) != 2 {
		t.Fatalf("len(result) = %d, want 2", len(env.Data.Result))
	}
	if env.Data.Result[0].Name != "lo" || env.Data.Result[1].Name != "eth0" {
		t.Fatalf("unexpected interface names: %+v", env.Data.Result)
	}
	var hasIPv4, hasGlobalIPv6 bool
	for _, ip := range env.Data.Result[1].IPAddresses {
		if ip.IPAddressType == "ipv4" && ip.IPAddress == "10.10.10.100" {
			hasIPv4 = true
		}
		if ip.IPAddressType == "ipv6" && ip.IPAddress == "2001:db8:10::100" {
			hasGlobalIPv6 = true
		}
	}
	if !hasIPv4 || !hasGlobalIPv6 {
		t.Fatalf("qemu/100 eth0 missing expected IPv4/global IPv6: %+v", env.Data.Result[1].IPAddresses)
	}

	// Stopped QEMU VM 101 (agent=0) -> 500.
	code, body := doJSONRequest(t, client, http.MethodGet, srv.URL+"/api2/json/nodes/pve/qemu/101/agent/network-get-interfaces", authHeader, nil)
	if code != http.StatusInternalServerError {
		t.Fatalf("stopped qemu/101 agent status = %d, want 500; body=%s", code, string(body))
	}
	var errEnv apiErrorEnvelope
	if err := json.Unmarshal(body, &errEnv); err != nil {
		t.Fatalf("unmarshal 500 error: %v", err)
	}
	if errEnv.Error != "QEMU guest agent is not running" {
		t.Fatalf("error = %q, want %q", errEnv.Error, "QEMU guest agent is not running")
	}

	// Start qemu/101 -> still returns 500 because agent=0.
	var upidEnv struct {
		Data string `json:"data"`
	}
	code, _ = doJSONRequest(t, client, http.MethodPost, srv.URL+"/api2/json/nodes/pve/qemu/101/status/start", authHeader, &upidEnv)
	if code != http.StatusOK {
		t.Fatalf("start qemu/101 status = %d, want 200", code)
	}
	if st := waitForTaskDone(t, client, srv.URL, authHeader, upidEnv.Data); st.ExitStatus != "OK" {
		t.Fatalf("start qemu/101 exitstatus = %q", st.ExitStatus)
	}
	code, _ = doJSONRequest(t, client, http.MethodGet, srv.URL+"/api2/json/nodes/pve/qemu/101/agent/network-get-interfaces", authHeader, nil)
	if code != http.StatusInternalServerError {
		t.Fatalf("running qemu/101 (agent=0) status = %d, want 500", code)
	}

	// Stop qemu/100 (agent=1) -> returns 500 while stopped.
	code, _ = doJSONRequest(t, client, http.MethodPost, srv.URL+"/api2/json/nodes/pve/qemu/100/status/stop", authHeader, &upidEnv)
	if code != http.StatusOK {
		t.Fatalf("stop qemu/100 status = %d, want 200", code)
	}
	if st := waitForTaskDone(t, client, srv.URL, authHeader, upidEnv.Data); st.ExitStatus != "OK" {
		t.Fatalf("stop qemu/100 exitstatus = %q", st.ExitStatus)
	}
	code, _ = doJSONRequest(t, client, http.MethodGet, srv.URL+"/api2/json/nodes/pve/qemu/100/agent/network-get-interfaces", authHeader, nil)
	if code != http.StatusInternalServerError {
		t.Fatalf("stopped qemu/100 (agent=1) status = %d, want 500", code)
	}

	// Unknown VM -> 404.
	code, _ = doJSONRequest(t, client, http.MethodGet, srv.URL+"/api2/json/nodes/pve/qemu/999/agent/network-get-interfaces", authHeader, nil)
	if code != http.StatusNotFound {
		t.Fatalf("unknown qemu/999 agent status = %d, want 404", code)
	}
}

func TestMockPVELXCInterfaces(t *testing.T) {
	srv, client, authHeader := setupTestServer(t, 10*time.Millisecond)

	// Running LXC 200 -> lo + eth0 with hwaddr, inet, inet6, ip-addresses.
	var runEnv struct {
		Data []lxcInterface `json:"data"`
	}
	code, _ := doJSONRequest(t, client, http.MethodGet, srv.URL+"/api2/json/nodes/pve/lxc/200/interfaces", authHeader, &runEnv)
	if code != http.StatusOK {
		t.Fatalf("lxc/200 interfaces status = %d, want 200", code)
	}
	if len(runEnv.Data) != 2 {
		t.Fatalf("len(lxc/200 interfaces) = %d, want 2", len(runEnv.Data))
	}
	eth0 := runEnv.Data[1]
	if eth0.Name != "eth0" || eth0.HWAddr == "" || eth0.Inet != "10.10.10.53/24" || eth0.Inet6 != "2001:db8:10::53/64" || len(eth0.IPAddresses) != 2 {
		t.Fatalf("unexpected lxc/200 eth0: %+v", eth0)
	}

	// Stopped LXC 202 -> empty JSON array [] (not null).
	var stoppedEnv struct {
		Data []lxcInterface `json:"data"`
	}
	code, body := doJSONRequest(t, client, http.MethodGet, srv.URL+"/api2/json/nodes/pve/lxc/202/interfaces", authHeader, &stoppedEnv)
	if code != http.StatusOK {
		t.Fatalf("lxc/202 interfaces status = %d, want 200", code)
	}
	if string(body) != `{"data":[]}` {
		t.Fatalf("lxc/202 interfaces body = %s, want {\"data\":[]}", string(body))
	}
	if len(stoppedEnv.Data) != 0 {
		t.Fatalf("len(lxc/202 interfaces) = %d, want 0", len(stoppedEnv.Data))
	}

	// Unknown LXC -> 404.
	code, _ = doJSONRequest(t, client, http.MethodGet, srv.URL+"/api2/json/nodes/pve/lxc/999/interfaces", authHeader, nil)
	if code != http.StatusNotFound {
		t.Fatalf("unknown lxc/999 interfaces status = %d, want 404", code)
	}
}

func doFormRequest(t *testing.T, client *http.Client, method, targetURL, authHeader string, form url.Values, out any) (int, []byte) {
	t.Helper()

	var bodyReader io.Reader
	if form != nil {
		bodyReader = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequest(method, targetURL, bodyReader)
	if err != nil {
		t.Fatalf("NewRequest(%s %s) error: %v", method, targetURL, err)
	}
	if authHeader != "" {
		req.Header.Set("Authorization", authHeader)
	}
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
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

func TestMockPVEM5EndpointsAuthRequired(t *testing.T) {
	srv, client, _ := setupTestServer(t, 10*time.Millisecond)

	cases := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api2/json/nodes/pve/qemu/100/snapshot"},
		{http.MethodPost, "/api2/json/nodes/pve/qemu/100/snapshot"},
		{http.MethodPost, "/api2/json/nodes/pve/qemu/100/snapshot/baseline/rollback"},
		{http.MethodDelete, "/api2/json/nodes/pve/qemu/100/snapshot/baseline"},
		{http.MethodGet, "/api2/json/nodes/pve/storage"},
		{http.MethodGet, "/api2/json/nodes/pve/storage/local/content"},
		{http.MethodPost, "/api2/json/nodes/pve/vzdump"},
	}

	for _, tc := range cases {
		for _, badAuth := range []string{"", "PVEAPIToken=" + mockPrincipal + "=wrong"} {
			code, body := doJSONRequest(t, client, tc.method, srv.URL+tc.path, badAuth, nil)
			if code != http.StatusUnauthorized {
				t.Fatalf("%s %s auth=%q status = %d, want 401; body=%s", tc.method, tc.path, badAuth, code, string(body))
			}
			var errEnv apiErrorEnvelope
			if err := json.Unmarshal(body, &errEnv); err != nil {
				t.Fatalf("%s %s unmarshal 401 error: %v", tc.method, tc.path, err)
			}
			if errEnv.Error == "" {
				t.Fatalf("%s %s expected non-empty error field in 401 response, got %s", tc.method, tc.path, string(body))
			}
		}
	}
}

func TestMockPVESnapshotsLifecycle(t *testing.T) {
	srv, client, authHeader := setupTestServer(t, 20*time.Millisecond)

	// 1. Seeded snapshots on qemu/100, lxc/200, and empty guest qemu/101.
	var qemu100Snaps struct {
		Data []snapshotItem `json:"data"`
	}
	code, _ := doJSONRequest(t, client, http.MethodGet, srv.URL+"/api2/json/nodes/pve/qemu/100/snapshot", authHeader, &qemu100Snaps)
	if code != http.StatusOK {
		t.Fatalf("qemu/100 snapshot list status = %d, want 200", code)
	}
	if len(qemu100Snaps.Data) != 3 {
		t.Fatalf("len(qemu/100 snapshots) = %d, want 3", len(qemu100Snaps.Data))
	}
	if qemu100Snaps.Data[0].Name != "baseline" || qemu100Snaps.Data[0].Parent != "" ||
		qemu100Snaps.Data[1].Name != "before-upgrade" || qemu100Snaps.Data[1].Parent != "baseline" || qemu100Snaps.Data[1].VMState != 1 ||
		qemu100Snaps.Data[2].Name != "current" || qemu100Snaps.Data[2].Parent != "before-upgrade" || qemu100Snaps.Data[2].Description != "You are here!" {
		t.Fatalf("unexpected qemu/100 seeded snapshots: %+v", qemu100Snaps.Data)
	}

	var lxc200Snaps struct {
		Data []snapshotItem `json:"data"`
	}
	code, _ = doJSONRequest(t, client, http.MethodGet, srv.URL+"/api2/json/nodes/pve/lxc/200/snapshot", authHeader, &lxc200Snaps)
	if code != http.StatusOK {
		t.Fatalf("lxc/200 snapshot list status = %d, want 200", code)
	}
	if len(lxc200Snaps.Data) != 2 || lxc200Snaps.Data[0].Name != "clean-install" || lxc200Snaps.Data[1].Name != "current" || lxc200Snaps.Data[1].Parent != "clean-install" {
		t.Fatalf("unexpected lxc/200 seeded snapshots: %+v", lxc200Snaps.Data)
	}

	var qemu101Snaps struct {
		Data []snapshotItem `json:"data"`
	}
	code, _ = doJSONRequest(t, client, http.MethodGet, srv.URL+"/api2/json/nodes/pve/qemu/101/snapshot", authHeader, &qemu101Snaps)
	if code != http.StatusOK {
		t.Fatalf("qemu/101 snapshot list status = %d, want 200", code)
	}
	if len(qemu101Snaps.Data) != 1 || qemu101Snaps.Data[0].Name != "current" || qemu101Snaps.Data[0].Parent != "" {
		t.Fatalf("unexpected qemu/101 initial snapshots: %+v", qemu101Snaps.Data)
	}

	// Unknown guest/node -> 404, invalid vmid -> 400.
	code, _ = doJSONRequest(t, client, http.MethodGet, srv.URL+"/api2/json/nodes/pve/qemu/999/snapshot", authHeader, nil)
	if code != http.StatusNotFound {
		t.Fatalf("unknown guest snapshot status = %d, want 404", code)
	}
	code, _ = doJSONRequest(t, client, http.MethodGet, srv.URL+"/api2/json/nodes/other/qemu/100/snapshot", authHeader, nil)
	if code != http.StatusNotFound {
		t.Fatalf("unknown node snapshot status = %d, want 404", code)
	}
	code, _ = doJSONRequest(t, client, http.MethodGet, srv.URL+"/api2/json/nodes/pve/qemu/99/snapshot", authHeader, nil)
	if code != http.StatusBadRequest {
		t.Fatalf("invalid vmid snapshot status = %d, want 400", code)
	}

	// 2. Reject invalid create requests with 400.
	badForms := []url.Values{
		{"snapname": {""}},
		{"snapname": {"1starts-with-digit"}},
		{"snapname": {"bad space"}},
		{"snapname": {"current"}},
		{"snapname": {strings.Repeat("a", 41)}},
		{"snapname": {"baseline"}}, // duplicate
		{"snapname": {"valid-name"}, "description": {strings.Repeat("x", 513)}},
		{"snapname": {"valid-name"}, "vmstate": {"maybe"}},
	}
	for _, form := range badForms {
		code, body := doFormRequest(t, client, http.MethodPost, srv.URL+"/api2/json/nodes/pve/qemu/100/snapshot", authHeader, form, nil)
		if code != http.StatusBadRequest {
			t.Fatalf("create snapshot form=%v status = %d, want 400; body=%s", form, code, string(body))
		}
	}
	// Reject template snapshot create/rollback/delete.
	code, _ = doFormRequest(t, client, http.MethodPost, srv.URL+"/api2/json/nodes/pve/qemu/102/snapshot", authHeader, url.Values{"snapname": {"tmpl-snap"}}, nil)
	if code != http.StatusBadRequest {
		t.Fatalf("template create snapshot status = %d, want 400", code)
	}
	code, _ = doJSONRequest(t, client, http.MethodPost, srv.URL+"/api2/json/nodes/pve/qemu/102/snapshot/baseline/rollback", authHeader, nil)
	if code != http.StatusBadRequest {
		t.Fatalf("template rollback snapshot status = %d, want 400", code)
	}
	code, _ = doJSONRequest(t, client, http.MethodDelete, srv.URL+"/api2/json/nodes/pve/qemu/102/snapshot/baseline", authHeader, nil)
	if code != http.StatusBadRequest {
		t.Fatalf("template delete snapshot status = %d, want 400", code)
	}

	// 3. Create snapshot on qemu/100 and wait for task completion.
	var upidEnv struct {
		Data string `json:"data"`
	}
	createForm := url.Values{
		"snapname":    {"after-upgrade"},
		"description": {"Post kernel upgrade"},
		"vmstate":     {"1"},
	}
	code, _ = doFormRequest(t, client, http.MethodPost, srv.URL+"/api2/json/nodes/pve/qemu/100/snapshot", authHeader, createForm, &upidEnv)
	if code != http.StatusOK || upidEnv.Data == "" {
		t.Fatalf("create qemu/100 snapshot code=%d data=%q", code, upidEnv.Data)
	}
	st := waitForTaskDone(t, client, srv.URL, authHeader, upidEnv.Data)
	if st.ExitStatus != "OK" || st.Type != "qmsnapshot" {
		t.Fatalf("create snapshot task = %+v, want OK + qmsnapshot", st)
	}

	code, _ = doJSONRequest(t, client, http.MethodGet, srv.URL+"/api2/json/nodes/pve/qemu/100/snapshot", authHeader, &qemu100Snaps)
	if code != http.StatusOK || len(qemu100Snaps.Data) != 4 {
		t.Fatalf("after create qemu/100 snapshots = %+v (code=%d)", qemu100Snaps.Data, code)
	}
	created := qemu100Snaps.Data[2]
	if created.Name != "after-upgrade" || created.Parent != "before-upgrade" || created.VMState != 1 || created.Description != "Post kernel upgrade" {
		t.Fatalf("created snapshot = %+v", created)
	}
	if qemu100Snaps.Data[3].Name != "current" || qemu100Snaps.Data[3].Parent != "after-upgrade" {
		t.Fatalf("current after create = %+v", qemu100Snaps.Data[3])
	}

	// 4. Reject rollback/delete for "current" (400) and missing snapshot (404).
	code, _ = doJSONRequest(t, client, http.MethodPost, srv.URL+"/api2/json/nodes/pve/qemu/100/snapshot/current/rollback", authHeader, nil)
	if code != http.StatusBadRequest {
		t.Fatalf("rollback current status = %d, want 400", code)
	}
	code, _ = doJSONRequest(t, client, http.MethodDelete, srv.URL+"/api2/json/nodes/pve/qemu/100/snapshot/current", authHeader, nil)
	if code != http.StatusBadRequest {
		t.Fatalf("delete current status = %d, want 400", code)
	}
	code, _ = doJSONRequest(t, client, http.MethodPost, srv.URL+"/api2/json/nodes/pve/qemu/100/snapshot/nonexistent/rollback", authHeader, nil)
	if code != http.StatusNotFound {
		t.Fatalf("rollback missing status = %d, want 404", code)
	}
	code, _ = doJSONRequest(t, client, http.MethodDelete, srv.URL+"/api2/json/nodes/pve/qemu/100/snapshot/nonexistent", authHeader, nil)
	if code != http.StatusNotFound {
		t.Fatalf("delete missing status = %d, want 404", code)
	}

	// 5. Rollback qemu/100 to "baseline" and verify current parent becomes "baseline".
	code, _ = doJSONRequest(t, client, http.MethodPost, srv.URL+"/api2/json/nodes/pve/qemu/100/snapshot/baseline/rollback", authHeader, &upidEnv)
	if code != http.StatusOK || upidEnv.Data == "" {
		t.Fatalf("rollback qemu/100 code=%d data=%q", code, upidEnv.Data)
	}
	st = waitForTaskDone(t, client, srv.URL, authHeader, upidEnv.Data)
	if st.ExitStatus != "OK" || st.Type != "qmrollback" {
		t.Fatalf("rollback task = %+v, want OK + qmrollback", st)
	}
	code, _ = doJSONRequest(t, client, http.MethodGet, srv.URL+"/api2/json/nodes/pve/qemu/100/snapshot", authHeader, &qemu100Snaps)
	if code != http.StatusOK || qemu100Snaps.Data[len(qemu100Snaps.Data)-1].Parent != "baseline" {
		t.Fatalf("current after rollback = %+v", qemu100Snaps.Data)
	}

	// 6. Delete "before-upgrade" -> child "after-upgrade" must reparent to "baseline".
	code, _ = doJSONRequest(t, client, http.MethodDelete, srv.URL+"/api2/json/nodes/pve/qemu/100/snapshot/before-upgrade", authHeader, &upidEnv)
	if code != http.StatusOK || upidEnv.Data == "" {
		t.Fatalf("delete qemu/100 snapshot code=%d data=%q", code, upidEnv.Data)
	}
	st = waitForTaskDone(t, client, srv.URL, authHeader, upidEnv.Data)
	if st.ExitStatus != "OK" || st.Type != "qmdelsnapshot" {
		t.Fatalf("delete snapshot task = %+v, want OK + qmdelsnapshot", st)
	}
	code, _ = doJSONRequest(t, client, http.MethodGet, srv.URL+"/api2/json/nodes/pve/qemu/100/snapshot", authHeader, &qemu100Snaps)
	if code != http.StatusOK || len(qemu100Snaps.Data) != 3 {
		t.Fatalf("after delete qemu/100 snapshots = %+v (code=%d)", qemu100Snaps.Data, code)
	}
	if qemu100Snaps.Data[0].Name != "baseline" || qemu100Snaps.Data[1].Name != "after-upgrade" || qemu100Snaps.Data[1].Parent != "baseline" {
		t.Fatalf("reparented snapshots = %+v", qemu100Snaps.Data)
	}

	// 7. Create + delete on lxc/200 to verify vzsnapshot/vzdelsnapshot and current reparenting.
	code, _ = doFormRequest(t, client, http.MethodPost, srv.URL+"/api2/json/nodes/pve/lxc/200/snapshot", authHeader, url.Values{"snapname": {"pre-dns-change"}}, &upidEnv)
	if code != http.StatusOK {
		t.Fatalf("create lxc/200 snapshot status = %d", code)
	}
	st = waitForTaskDone(t, client, srv.URL, authHeader, upidEnv.Data)
	if st.ExitStatus != "OK" || st.Type != "vzsnapshot" {
		t.Fatalf("lxc create snapshot task = %+v", st)
	}

	code, _ = doJSONRequest(t, client, http.MethodDelete, srv.URL+"/api2/json/nodes/pve/lxc/200/snapshot/pre-dns-change", authHeader, &upidEnv)
	if code != http.StatusOK {
		t.Fatalf("delete lxc/200 snapshot status = %d", code)
	}
	st = waitForTaskDone(t, client, srv.URL, authHeader, upidEnv.Data)
	if st.ExitStatus != "OK" || st.Type != "vzdelsnapshot" {
		t.Fatalf("lxc delete snapshot task = %+v", st)
	}
	code, _ = doJSONRequest(t, client, http.MethodGet, srv.URL+"/api2/json/nodes/pve/lxc/200/snapshot", authHeader, &lxc200Snaps)
	if code != http.StatusOK || len(lxc200Snaps.Data) != 2 || lxc200Snaps.Data[1].Parent != "clean-install" {
		t.Fatalf("lxc/200 snapshots after delete = %+v", lxc200Snaps.Data)
	}
}

func TestMockPVEStoragesAndBackups(t *testing.T) {
	srv, client, authHeader := setupTestServer(t, 20*time.Millisecond)

	// 1. Node storage listing and content filtering.
	var storageEnv struct {
		Data []nodeStorage `json:"data"`
	}
	code, _ := doJSONRequest(t, client, http.MethodGet, srv.URL+"/api2/json/nodes/pve/storage?content=backup", authHeader, &storageEnv)
	if code != http.StatusOK {
		t.Fatalf("storage?content=backup status = %d, want 200", code)
	}
	if len(storageEnv.Data) != 2 {
		t.Fatalf("len(backup storages) = %d, want 2", len(storageEnv.Data))
	}
	if storageEnv.Data[0].Storage != "local" || storageEnv.Data[1].Storage != "nas-backups" {
		t.Fatalf("unexpected backup storages: %+v", storageEnv.Data)
	}
	for _, st := range storageEnv.Data {
		if st.Active != 1 || st.Enabled != 1 || st.Total <= 0 || st.Avail <= 0 {
			t.Fatalf("invalid storage stats: %+v", st)
		}
	}

	code, _ = doJSONRequest(t, client, http.MethodGet, srv.URL+"/api2/json/nodes/pve/storage?content=iso", authHeader, &storageEnv)
	if code != http.StatusOK || len(storageEnv.Data) != 1 || storageEnv.Data[0].Storage != "local" {
		t.Fatalf("storage?content=iso = %+v (code=%d)", storageEnv.Data, code)
	}

	code, _ = doJSONRequest(t, client, http.MethodGet, srv.URL+"/api2/json/nodes/other/storage", authHeader, nil)
	if code != http.StatusNotFound {
		t.Fatalf("unknown node storage status = %d, want 404", code)
	}

	// 2. Storage content listing with content & vmid filtering.
	var contentEnv struct {
		Data []storageContentItem `json:"data"`
	}
	code, _ = doJSONRequest(t, client, http.MethodGet, srv.URL+"/api2/json/nodes/pve/storage/local/content?content=backup&vmid=100", authHeader, &contentEnv)
	if code != http.StatusOK {
		t.Fatalf("local content?content=backup&vmid=100 status = %d", code)
	}
	if len(contentEnv.Data) != 1 || contentEnv.Data[0].VMID != 100 || contentEnv.Data[0].Protected != 1 || contentEnv.Data[0].Notes == "" {
		t.Fatalf("unexpected local content for vmid=100: %+v", contentEnv.Data)
	}

	code, _ = doJSONRequest(t, client, http.MethodGet, srv.URL+"/api2/json/nodes/pve/storage/local/content?content=backup&vmid=200", authHeader, &contentEnv)
	if code != http.StatusOK || len(contentEnv.Data) != 1 || contentEnv.Data[0].VMID != 200 || contentEnv.Data[0].Format != "tar.zst" {
		t.Fatalf("unexpected local content for vmid=200: %+v (code=%d)", contentEnv.Data, code)
	}

	code, _ = doJSONRequest(t, client, http.MethodGet, srv.URL+"/api2/json/nodes/pve/storage/nas-backups/content?content=backup&vmid=100", authHeader, &contentEnv)
	if code != http.StatusOK || len(contentEnv.Data) != 1 || !strings.HasPrefix(contentEnv.Data[0].VolID, "nas-backups:backup/") {
		t.Fatalf("unexpected nas-backups content for vmid=100: %+v (code=%d)", contentEnv.Data, code)
	}

	code, _ = doJSONRequest(t, client, http.MethodGet, srv.URL+"/api2/json/nodes/pve/storage/missing/content", authHeader, nil)
	if code != http.StatusNotFound {
		t.Fatalf("unknown storage content status = %d, want 404", code)
	}
	code, _ = doJSONRequest(t, client, http.MethodGet, srv.URL+"/api2/json/nodes/pve/storage/local/content?vmid=bad", authHeader, nil)
	if code != http.StatusBadRequest {
		t.Fatalf("invalid vmid storage content status = %d, want 400", code)
	}

	// 3. Reject invalid vzdump requests.
	badDumpForms := []struct {
		form     url.Values
		wantCode int
	}{
		{url.Values{"vmid": {"bad"}, "storage": {"local"}, "mode": {"snapshot"}}, http.StatusBadRequest},
		{url.Values{"vmid": {"100"}, "storage": {""}, "mode": {"snapshot"}}, http.StatusBadRequest},
		{url.Values{"vmid": {"100"}, "storage": {"local"}, "mode": {"invalid"}}, http.StatusBadRequest},
		{url.Values{"vmid": {"100"}, "storage": {"local"}, "mode": {"snapshot"}, "compress": {"xz"}}, http.StatusBadRequest},
		{url.Values{"vmid": {"102"}, "storage": {"local"}, "mode": {"snapshot"}}, http.StatusBadRequest},
		{url.Values{"vmid": {"999"}, "storage": {"local"}, "mode": {"snapshot"}}, http.StatusNotFound},
		{url.Values{"vmid": {"100"}, "storage": {"nonexistent"}, "mode": {"snapshot"}}, http.StatusNotFound},
	}
	for _, tc := range badDumpForms {
		code, body := doFormRequest(t, client, http.MethodPost, srv.URL+"/api2/json/nodes/pve/vzdump", authHeader, tc.form, nil)
		if code != tc.wantCode {
			t.Fatalf("vzdump form=%v status = %d, want %d; body=%s", tc.form, code, tc.wantCode, string(body))
		}
	}

	// 4. Trigger valid async vzdump for qemu/100 to nas-backups and verify task + new archive.
	var upidEnv struct {
		Data string `json:"data"`
	}
	dumpForm := url.Values{
		"vmid":     {"100"},
		"storage":  {"nas-backups"},
		"mode":     {"snapshot"},
		"compress": {"zstd"},
	}
	code, _ = doFormRequest(t, client, http.MethodPost, srv.URL+"/api2/json/nodes/pve/vzdump", authHeader, dumpForm, &upidEnv)
	if code != http.StatusOK || upidEnv.Data == "" {
		t.Fatalf("vzdump qemu/100 code=%d data=%q", code, upidEnv.Data)
	}
	st := waitForTaskDone(t, client, srv.URL, authHeader, upidEnv.Data)
	if st.ExitStatus != "OK" || st.Type != "vzdump" {
		t.Fatalf("vzdump task = %+v, want OK + vzdump", st)
	}

	var logEnv struct {
		Data []taskLogEntry `json:"data"`
	}
	logURL := srv.URL + "/api2/json/nodes/pve/tasks/" + url.PathEscape(upidEnv.Data) + "/log"
	code, _ = doJSONRequest(t, client, http.MethodGet, logURL, authHeader, &logEnv)
	if code != http.StatusOK || len(logEnv.Data) < 5 || logEnv.Data[len(logEnv.Data)-1].Text != "TASK OK" {
		t.Fatalf("unexpected vzdump task logs (code=%d): %+v", code, logEnv.Data)
	}

	code, _ = doJSONRequest(t, client, http.MethodGet, srv.URL+"/api2/json/nodes/pve/storage/nas-backups/content?content=backup&vmid=100", authHeader, &contentEnv)
	if code != http.StatusOK || len(contentEnv.Data) != 2 {
		t.Fatalf("nas-backups content after vzdump = %+v (code=%d), want 2 entries", contentEnv.Data, code)
	}

	// 5. Trigger valid async vzdump for lxc/201 to local with gzip compression.
	code, _ = doFormRequest(t, client, http.MethodPost, srv.URL+"/api2/json/nodes/pve/vzdump", authHeader, url.Values{
		"vmid":     {"201"},
		"storage":  {"local"},
		"mode":     {"stop"},
		"compress": {"gzip"},
	}, &upidEnv)
	if code != http.StatusOK {
		t.Fatalf("vzdump lxc/201 status = %d", code)
	}
	st = waitForTaskDone(t, client, srv.URL, authHeader, upidEnv.Data)
	if st.ExitStatus != "OK" {
		t.Fatalf("vzdump lxc/201 task = %+v", st)
	}
	code, _ = doJSONRequest(t, client, http.MethodGet, srv.URL+"/api2/json/nodes/pve/storage/local/content?content=backup&vmid=201", authHeader, &contentEnv)
	if code != http.StatusOK || len(contentEnv.Data) != 1 {
		t.Fatalf("local content for lxc/201 after vzdump = %+v (code=%d)", contentEnv.Data, code)
	}
	if contentEnv.Data[0].Format != "tar.gz" || !strings.HasPrefix(contentEnv.Data[0].VolID, "local:backup/vzdump-lxc-201-") || !strings.HasSuffix(contentEnv.Data[0].VolID, ".tar.gz") {
		t.Fatalf("unexpected lxc/201 backup item: %+v", contentEnv.Data[0])
	}
}
