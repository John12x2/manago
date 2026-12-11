// Command mockpve runs a standalone, ephemeral TLS mock Proxmox VE 9.3.1 API server
// for local LabDeck development and manual testing without touching real guests.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	defaultListenAddr = "127.0.0.1:18006"
	defaultTaskDelay  = 1500 * time.Millisecond
	mockNodeName      = "pve"
	mockPrincipal     = "labdeck@pve!mock"
)

type apiEnvelope struct {
	Data any `json:"data"`
}

type apiErrorEnvelope struct {
	Data  any    `json:"data"`
	Error string `json:"error"`
}

type versionInfo struct {
	Version string `json:"version"`
	Release string `json:"release"`
	RepoID  string `json:"repoid"`
}

type resourceItem struct {
	ID        string  `json:"id"`
	Type      string  `json:"type"`
	Node      string  `json:"node"`
	VMID      int     `json:"vmid,omitempty"`
	Name      string  `json:"name,omitempty"`
	Storage   string  `json:"storage,omitempty"`
	Status    string  `json:"status"`
	CPU       float64 `json:"cpu"`
	MaxCPU    int     `json:"maxcpu"`
	Mem       int64   `json:"mem"`
	MaxMem    int64   `json:"maxmem"`
	Disk      int64   `json:"disk"`
	MaxDisk   int64   `json:"maxdisk"`
	Uptime    int64   `json:"uptime"`
	Tags      string  `json:"tags,omitempty"`
	Template  int     `json:"template,omitempty"`
	Lock      string  `json:"lock,omitempty"`
	NetIn     int64   `json:"netin,omitempty"`
	NetOut    int64   `json:"netout,omitempty"`
	DiskRead  int64   `json:"diskread,omitempty"`
	DiskWrite int64   `json:"diskwrite,omitempty"`
}

type guestStatus struct {
	VMID     int     `json:"vmid"`
	Name     string  `json:"name"`
	Status   string  `json:"status"`
	CPU      float64 `json:"cpu"`
	CPUs     int     `json:"cpus"`
	Mem      int64   `json:"mem"`
	MaxMem   int64   `json:"maxmem"`
	Disk     int64   `json:"disk"`
	MaxDisk  int64   `json:"maxdisk"`
	Uptime   int64   `json:"uptime"`
	PID      int     `json:"pid"`
	Lock     string  `json:"lock,omitempty"`
	Tags     string  `json:"tags,omitempty"`
	Template int     `json:"template,omitempty"`
	Agent    int     `json:"agent,omitempty"`
	NetIn    int64   `json:"netin"`
	NetOut   int64   `json:"netout"`
}

type taskStatus struct {
	UPID       string `json:"upid"`
	Node       string `json:"node"`
	PID        int    `json:"pid"`
	Type       string `json:"type"`
	ID         string `json:"id"`
	User       string `json:"user"`
	Status     string `json:"status"`
	ExitStatus string `json:"exitstatus,omitempty"`
	StartTime  int64  `json:"starttime"`
}

type clusterTask struct {
	UPID      string `json:"upid"`
	Node      string `json:"node"`
	Type      string `json:"type"`
	ID        string `json:"id"`
	User      string `json:"user"`
	Status    string `json:"status"`
	StartTime int64  `json:"starttime"`
	EndTime   int64  `json:"endtime"`
	PID       int    `json:"pid"`
}

type taskLogEntry struct {
	LineNumber int    `json:"n"`
	Text       string `json:"t"`
}

type guestState struct {
	guestType string
	vmid      int
	name      string
	status    string
	tags      string
	template  int
	agent     int
	cpu       float64
	maxCPU    int
	mem       int64
	maxMem    int64
	disk      int64
	maxDisk   int64
	uptime    int64
	pid       int
	netIn     int64
	netOut    int64
	diskRead  int64
	diskWrite int64
	baseCPU   float64
	baseMem   int64
}

type taskState struct {
	upid       string
	node       string
	pid        int
	taskType   string
	id         string
	user       string
	status     string
	exitStatus string
	startTime  int64
	endTime    int64
	logs       []taskLogEntry
}

type mockServer struct {
	mu          sync.Mutex
	delay       time.Duration
	expectedHdr string
	tokenID     string
	node        resourceItem
	storage     resourceItem
	guests      map[string]*guestState
	guestOrder  []string
	tasks       []*taskState
	tasksByUPID map[string]*taskState
	nextPID     int
	wg          sync.WaitGroup
	shutdownCh  chan struct{}
	closeOnce   sync.Once
	logger      *slog.Logger
}

func newMockServer(tokenID, secret string, delay time.Duration, logger *slog.Logger) *mockServer {
	now := time.Now().Unix()

	guests := []*guestState{
		{
			guestType: "qemu",
			vmid:      100,
			name:      "ubuntu-app",
			status:    "running",
			tags:      "prod;web",
			agent:     1,
			cpu:       0.0842,
			maxCPU:    4,
			mem:       3221225472,
			maxMem:    4294967296,
			disk:      12884901888,
			maxDisk:   34359738368,
			uptime:    86400,
			pid:       41235,
			netIn:     104857600,
			netOut:    52428800,
			diskRead:  209715200,
			diskWrite: 104857600,
			baseCPU:   0.0842,
			baseMem:   3221225472,
		},
		{
			guestType: "qemu",
			vmid:      101,
			name:      "debian-dev",
			status:    "stopped",
			tags:      "dev",
			maxCPU:    2,
			maxMem:    2147483648,
			disk:      4294967296,
			maxDisk:   21474836480,
			baseCPU:   0.041,
			baseMem:   1073741824,
		},
		{
			guestType: "qemu",
			vmid:      102,
			name:      "ubuntu-template",
			status:    "stopped",
			tags:      "template",
			template:  1,
			maxCPU:    2,
			maxMem:    2147483648,
			disk:      6442450944,
			maxDisk:   21474836480,
		},
		{
			guestType: "lxc",
			vmid:      200,
			name:      "pihole",
			status:    "running",
			tags:      "dns;infra",
			cpu:       0.015,
			maxCPU:    2,
			mem:       268435456,
			maxMem:    536870912,
			disk:      1610612736,
			maxDisk:   8589934592,
			uptime:    172800,
			pid:       51890,
			netIn:     41943040,
			netOut:    20971520,
			diskRead:  10485760,
			diskWrite: 5242880,
			baseCPU:   0.015,
			baseMem:   268435456,
		},
		{
			guestType: "lxc",
			vmid:      201,
			name:      "caddy-proxy",
			status:    "running",
			tags:      "web;infra",
			cpu:       0.032,
			maxCPU:    2,
			mem:       402653184,
			maxMem:    1073741824,
			disk:      1073741824,
			maxDisk:   8589934592,
			uptime:    259200,
			pid:       52410,
			netIn:     83886080,
			netOut:    62914560,
			diskRead:  8388608,
			diskWrite: 4194304,
			baseCPU:   0.032,
			baseMem:   402653184,
		},
		{
			guestType: "lxc",
			vmid:      202,
			name:      "backup-worker",
			status:    "stopped",
			tags:      "backup",
			maxCPU:    2,
			maxMem:    1073741824,
			disk:      2147483648,
			maxDisk:   17179869184,
			baseCPU:   0.025,
			baseMem:   536870912,
		},
	}

	guestMap := make(map[string]*guestState, len(guests))
	guestOrder := make([]string, 0, len(guests))
	for _, g := range guests {
		key := guestKey(g.guestType, g.vmid)
		guestMap[key] = g
		guestOrder = append(guestOrder, key)
	}

	hist1 := &taskState{
		upid:       "UPID:pve:00001A2B:0012C4D0:67F00A00:qmstart:100:root@pam:",
		node:       mockNodeName,
		pid:        6699,
		taskType:   "qmstart",
		id:         "100",
		user:       "root@pam",
		status:     "stopped",
		exitStatus: "OK",
		startTime:  now - 7200,
		endTime:    now - 7197,
		logs: []taskLogEntry{
			{LineNumber: 1, Text: "starting VM 100"},
			{LineNumber: 2, Text: "TASK OK"},
		},
	}
	hist2 := &taskState{
		upid:       "UPID:pve:00001B3C:0013D5E0:67F01000:vzdump:200:root@pam:",
		node:       mockNodeName,
		pid:        6972,
		taskType:   "vzdump",
		id:         "200",
		user:       "root@pam",
		status:     "stopped",
		exitStatus: "OK",
		startTime:  now - 3600,
		endTime:    now - 3540,
		logs: []taskLogEntry{
			{LineNumber: 1, Text: "INFO: starting new backup job: vzdump 200 --mode snapshot"},
			{LineNumber: 2, Text: "INFO: Finished Backup of VM 200 (00:01:00)"},
			{LineNumber: 3, Text: "TASK OK"},
		},
	}

	tasks := []*taskState{hist1, hist2}
	tasksByUPID := map[string]*taskState{
		hist1.upid: hist1,
		hist2.upid: hist2,
	}

	return &mockServer{
		delay:       delay,
		expectedHdr: "PVEAPIToken=" + tokenID + "=" + secret,
		tokenID:     tokenID,
		node: resourceItem{
			ID:      "node/pve",
			Type:    "node",
			Node:    mockNodeName,
			Status:  "online",
			CPU:     0.14,
			MaxCPU:  8,
			Mem:     17179869184,
			MaxMem:  68719476736,
			Disk:    32212254720,
			MaxDisk: 107374182400,
			Uptime:  432100,
		},
		storage: resourceItem{
			ID:      "storage/pve/local-lvm",
			Type:    "storage",
			Node:    mockNodeName,
			Name:    "local-lvm",
			Storage: "local-lvm",
			Status:  "available",
			Disk:    42949672960,
			MaxDisk: 214748364800,
		},
		guests:      guestMap,
		guestOrder:  guestOrder,
		tasks:       tasks,
		tasksByUPID: tasksByUPID,
		nextPID:     60000,
		shutdownCh:  make(chan struct{}),
		logger:      logger,
	}
}

func (s *mockServer) Close() {
	s.closeOnce.Do(func() {
		close(s.shutdownCh)
	})
	s.wg.Wait()
}

func (s *mockServer) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api2/json/version", s.handleVersion)
	mux.HandleFunc("GET /api2/json/cluster/resources", s.handleClusterResources)
	mux.HandleFunc("GET /api2/json/cluster/tasks", s.handleClusterTasks)
	mux.HandleFunc("GET /api2/json/nodes/{node}/{type}/{vmid}/status/current", s.handleGuestStatus)
	mux.HandleFunc("POST /api2/json/nodes/{node}/{type}/{vmid}/status/{action}", s.handlePowerAction)
	mux.HandleFunc("GET /api2/json/nodes/{node}/tasks/{upid}/status", s.handleTaskStatus)
	mux.HandleFunc("GET /api2/json/nodes/{node}/tasks/{upid}/log", s.handleTaskLog)
	mux.HandleFunc("/api2/json/", s.handleNotFound)

	return s.requireAuth(mux)
}

func (s *mockServer) requireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/api2/json/") {
			writeJSONError(w, http.StatusNotFound, "endpoint not found")
			return
		}
		got := r.Header.Get("Authorization")
		if subtle.ConstantTimeCompare([]byte(got), []byte(s.expectedHdr)) != 1 {
			writeJSONError(w, http.StatusUnauthorized, "authentication failed")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *mockServer) handleNotFound(w http.ResponseWriter, _ *http.Request) {
	writeJSONError(w, http.StatusNotFound, "endpoint not found")
}

func (s *mockServer) handleVersion(w http.ResponseWriter, _ *http.Request) {
	writeJSONData(w, http.StatusOK, versionInfo{
		Version: "9.3.1",
		Release: "9.3",
		RepoID:  "mockpve",
	})
}

func (s *mockServer) handleClusterResources(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	items := make([]resourceItem, 0, len(s.guestOrder)+2)
	items = append(items, s.node)
	for _, key := range s.guestOrder {
		g := s.guests[key]
		items = append(items, resourceItem{
			ID:        key,
			Type:      g.guestType,
			Node:      mockNodeName,
			VMID:      g.vmid,
			Name:      g.name,
			Status:    g.status,
			CPU:       g.cpu,
			MaxCPU:    g.maxCPU,
			Mem:       g.mem,
			MaxMem:    g.maxMem,
			Disk:      g.disk,
			MaxDisk:   g.maxDisk,
			Uptime:    g.uptime,
			Tags:      g.tags,
			Template:  g.template,
			NetIn:     g.netIn,
			NetOut:    g.netOut,
			DiskRead:  g.diskRead,
			DiskWrite: g.diskWrite,
		})
	}
	items = append(items, s.storage)
	s.mu.Unlock()

	writeJSONData(w, http.StatusOK, items)
}

func (s *mockServer) handleClusterTasks(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	out := make([]clusterTask, 0, len(s.tasks))
	for i := len(s.tasks) - 1; i >= 0; i-- {
		t := s.tasks[i]
		status := ""
		if t.status == "stopped" {
			status = t.exitStatus
		}
		out = append(out, clusterTask{
			UPID:      t.upid,
			Node:      t.node,
			Type:      t.taskType,
			ID:        t.id,
			User:      t.user,
			Status:    status,
			StartTime: t.startTime,
			EndTime:   t.endTime,
			PID:       t.pid,
		})
	}
	s.mu.Unlock()

	writeJSONData(w, http.StatusOK, out)
}

func (s *mockServer) handleGuestStatus(w http.ResponseWriter, r *http.Request) {
	node := r.PathValue("node")
	guestType := r.PathValue("type")
	vmid, err := parsePositiveVMID(r.PathValue("vmid"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if node != mockNodeName || (guestType != "qemu" && guestType != "lxc") {
		writeJSONError(w, http.StatusNotFound, "guest not found")
		return
	}

	s.mu.Lock()
	g, ok := s.guests[guestKey(guestType, vmid)]
	if !ok {
		s.mu.Unlock()
		writeJSONError(w, http.StatusNotFound, "guest not found")
		return
	}
	st := guestStatus{
		VMID:     g.vmid,
		Name:     g.name,
		Status:   g.status,
		CPU:      g.cpu,
		CPUs:     g.maxCPU,
		Mem:      g.mem,
		MaxMem:   g.maxMem,
		Disk:     g.disk,
		MaxDisk:  g.maxDisk,
		Uptime:   g.uptime,
		PID:      g.pid,
		Tags:     g.tags,
		Template: g.template,
		Agent:    g.agent,
		NetIn:    g.netIn,
		NetOut:   g.netOut,
	}
	s.mu.Unlock()

	writeJSONData(w, http.StatusOK, st)
}

func (s *mockServer) handlePowerAction(w http.ResponseWriter, r *http.Request) {
	node := r.PathValue("node")
	guestType := r.PathValue("type")
	action := r.PathValue("action")
	vmid, err := parsePositiveVMID(r.PathValue("vmid"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if node != mockNodeName || (guestType != "qemu" && guestType != "lxc") {
		writeJSONError(w, http.StatusNotFound, "guest not found")
		return
	}
	switch action {
	case "start", "shutdown", "stop", "reboot":
	default:
		writeJSONError(w, http.StatusBadRequest, "unsupported power action")
		return
	}

	key := guestKey(guestType, vmid)

	s.mu.Lock()
	g, ok := s.guests[key]
	if !ok {
		s.mu.Unlock()
		writeJSONError(w, http.StatusNotFound, "guest not found")
		return
	}
	if g.template == 1 {
		s.mu.Unlock()
		writeJSONError(w, http.StatusBadRequest, "cannot perform power action on template")
		return
	}

	taskType := actionTaskType(guestType, action)
	now := time.Now().Unix()
	s.nextPID++
	pid := s.nextPID
	upid := fmt.Sprintf("UPID:%s:%08X:%08X:%08X:%s:%d:%s:",
		mockNodeName, pid, pid*17, now, taskType, vmid, s.tokenID)

	label := guestLabel(guestType, vmid)
	t := &taskState{
		upid:      upid,
		node:      mockNodeName,
		pid:       pid,
		taskType:  taskType,
		id:        strconv.Itoa(vmid),
		user:      s.tokenID,
		status:    "running",
		startTime: now,
		logs: []taskLogEntry{
			{LineNumber: 1, Text: actionStartMessage(action, label)},
		},
	}
	s.tasks = append(s.tasks, t)
	s.tasksByUPID[upid] = t
	delay := s.delay
	s.mu.Unlock()

	if s.logger != nil {
		s.logger.Info("accepted power action",
			slog.String("guest", key),
			slog.String("action", action),
			slog.String("upid", upid),
		)
	}

	s.wg.Add(1)
	go s.runPowerTask(key, label, action, t, delay)

	writeJSONData(w, http.StatusOK, upid)
}

func (s *mockServer) runPowerTask(key, label, action string, t *taskState, delay time.Duration) {
	defer s.wg.Done()

	if action == "reboot" && delay > 0 {
		if !s.waitOrShutdown(delay / 2) {
			return
		}
		s.mu.Lock()
		if g, ok := s.guests[key]; ok && g.status == "running" {
			setGuestStopped(g)
			t.logs = append(t.logs, taskLogEntry{
				LineNumber: len(t.logs) + 1,
				Text:       "stopped " + label + " for reboot",
			})
		}
		s.mu.Unlock()
		if !s.waitOrShutdown(delay - delay/2) {
			return
		}
	} else if !s.waitOrShutdown(delay) {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	g, ok := s.guests[key]
	if !ok {
		finishTaskError(t, label+" not found")
		return
	}

	switch action {
	case "start":
		if g.status == "running" {
			finishTaskError(t, label+" already running")
			return
		}
		s.nextPID++
		setGuestRunning(g, s.nextPID)
		finishTaskOK(t)
	case "shutdown", "stop":
		if g.status == "stopped" {
			finishTaskError(t, label+" not running")
			return
		}
		setGuestStopped(g)
		finishTaskOK(t)
	case "reboot":
		if g.status != "running" && len(t.logs) < 2 {
			finishTaskError(t, label+" not running")
			return
		}
		s.nextPID++
		setGuestRunning(g, s.nextPID)
		t.logs = append(t.logs, taskLogEntry{
			LineNumber: len(t.logs) + 1,
			Text:       "starting " + label,
		})
		finishTaskOK(t)
	}
}

func (s *mockServer) waitOrShutdown(d time.Duration) bool {
	if d <= 0 {
		select {
		case <-s.shutdownCh:
			return false
		default:
			return true
		}
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-s.shutdownCh:
		return false
	case <-timer.C:
		return true
	}
}

func (s *mockServer) handleTaskStatus(w http.ResponseWriter, r *http.Request) {
	node := r.PathValue("node")
	upid := r.PathValue("upid")

	s.mu.Lock()
	t, ok := s.tasksByUPID[upid]
	if !ok || t.node != node {
		s.mu.Unlock()
		writeJSONError(w, http.StatusNotFound, "task not found")
		return
	}
	st := taskStatus{
		UPID:       t.upid,
		Node:       t.node,
		PID:        t.pid,
		Type:       t.taskType,
		ID:         t.id,
		User:       t.user,
		Status:     t.status,
		ExitStatus: t.exitStatus,
		StartTime:  t.startTime,
	}
	s.mu.Unlock()

	writeJSONData(w, http.StatusOK, st)
}

func (s *mockServer) handleTaskLog(w http.ResponseWriter, r *http.Request) {
	node := r.PathValue("node")
	upid := r.PathValue("upid")

	q := r.URL.Query()
	start := 0
	if raw := q.Get("start"); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 0 {
			writeJSONError(w, http.StatusBadRequest, "invalid start parameter")
			return
		}
		start = v
	}
	limit := 0
	if raw := q.Get("limit"); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 0 {
			writeJSONError(w, http.StatusBadRequest, "invalid limit parameter")
			return
		}
		limit = v
	}

	s.mu.Lock()
	t, ok := s.tasksByUPID[upid]
	if !ok || t.node != node {
		s.mu.Unlock()
		writeJSONError(w, http.StatusNotFound, "task not found")
		return
	}
	lines := make([]taskLogEntry, 0)
	if start < len(t.logs) {
		end := len(t.logs)
		if limit > 0 && start+limit < end {
			end = start + limit
		}
		lines = append(lines, t.logs[start:end]...)
	}
	s.mu.Unlock()

	writeJSONData(w, http.StatusOK, lines)
}

func setGuestRunning(g *guestState, pid int) {
	g.status = "running"
	g.pid = pid
	g.uptime = 1
	if g.baseCPU > 0 {
		g.cpu = g.baseCPU
	} else {
		g.cpu = 0.03
	}
	if g.baseMem > 0 {
		g.mem = g.baseMem
	} else {
		g.mem = g.maxMem / 2
	}
}

func setGuestStopped(g *guestState) {
	g.status = "stopped"
	g.pid = 0
	g.uptime = 0
	g.cpu = 0
	g.mem = 0
	g.netIn = 0
	g.netOut = 0
}

func finishTaskOK(t *taskState) {
	t.status = "stopped"
	t.exitStatus = "OK"
	t.endTime = time.Now().Unix()
	t.logs = append(t.logs, taskLogEntry{
		LineNumber: len(t.logs) + 1,
		Text:       "TASK OK",
	})
}

func finishTaskError(t *taskState, reason string) {
	t.status = "stopped"
	t.exitStatus = reason
	t.endTime = time.Now().Unix()
	t.logs = append(t.logs, taskLogEntry{
		LineNumber: len(t.logs) + 1,
		Text:       "TASK ERROR: " + reason,
	})
}

func guestKey(guestType string, vmid int) string {
	return guestType + "/" + strconv.Itoa(vmid)
}

func guestLabel(guestType string, vmid int) string {
	if guestType == "lxc" {
		return "CT " + strconv.Itoa(vmid)
	}
	return "VM " + strconv.Itoa(vmid)
}

func actionTaskType(guestType, action string) string {
	prefix := "qm"
	if guestType == "lxc" {
		prefix = "vz"
	}
	return prefix + action
}

func actionStartMessage(action, label string) string {
	switch action {
	case "start":
		return "starting " + label
	case "shutdown":
		return "shutting down " + label
	case "stop":
		return "stopping " + label
	case "reboot":
		return "rebooting " + label
	default:
		return action + " " + label
	}
}

func parsePositiveVMID(raw string) (int, error) {
	vmid, err := strconv.Atoi(raw)
	if err != nil || vmid < 100 || vmid > 999999999 {
		return 0, errors.New("invalid vmid")
	}
	return vmid, nil
}

func writeJSONData(w http.ResponseWriter, statusCode int, data any) {
	writeJSON(w, statusCode, apiEnvelope{Data: data})
}

func writeJSONError(w http.ResponseWriter, statusCode int, msg string) {
	writeJSON(w, statusCode, apiErrorEnvelope{Data: nil, Error: msg})
}

func writeJSON(w http.ResponseWriter, statusCode int, payload any) {
	body, err := json.Marshal(payload)
	if err != nil {
		http.Error(w, `{"data":null,"error":"internal encoding error"}`, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(statusCode)
	_, _ = w.Write(body)
}

func generateRandomHex(numBytes int) (string, error) {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("read random bytes: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

func generateSelfSignedCert() (tls.Certificate, string, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, "", fmt.Errorf("generate ECDSA key: %w", err)
	}

	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return tls.Certificate{}, "", fmt.Errorf("generate serial: %w", err)
	}

	now := time.Now()
	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "mockpve",
			Organization: []string{"LabDeck Dev"},
		},
		NotBefore:             now.Add(-1 * time.Minute),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:              []string{"localhost"},
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, "", fmt.Errorf("create certificate: %w", err)
	}

	keyBytes, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return tls.Certificate{}, "", fmt.Errorf("marshal EC private key: %w", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyBytes})

	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, "", fmt.Errorf("parse key pair: %w", err)
	}

	leaf, err := x509.ParseCertificate(derBytes)
	if err != nil {
		return tls.Certificate{}, "", fmt.Errorf("parse leaf certificate: %w", err)
	}
	tlsCert.Leaf = leaf

	sum := sha256.Sum256(derBytes)
	return tlsCert, hex.EncodeToString(sum[:]), nil
}

func printStartupInstructions(addr, tokenID, secret, fingerprint string) {
	baseURL := "https://" + addr
	fmt.Printf("mockpve listening on %s (Proxmox VE 9.3.1 mock)\n\n", baseURL)
	fmt.Println("PowerShell:")
	fmt.Printf("  $env:LABDECK_PROXMOX_URL=%q\n", baseURL)
	fmt.Printf("  $env:LABDECK_PROXMOX_TOKEN_ID=%q\n", tokenID)
	fmt.Printf("  $env:LABDECK_PROXMOX_TOKEN_SECRET=%q\n", secret)
	fmt.Printf("  $env:LABDECK_PROXMOX_TLS_CERT_FINGERPRINT=%q\n", fingerprint)
	fmt.Println(`  $env:LABDECK_PROXMOX_READ_ONLY="false"`)
	fmt.Println(`  $env:LABDECK_PROXMOX_POLL_INTERVAL="2s"`)
	fmt.Println(`  .\labdeck.exe`)
	fmt.Println()
	fmt.Println("Bash:")
	fmt.Printf("  export LABDECK_PROXMOX_URL=%q\n", baseURL)
	fmt.Printf("  export LABDECK_PROXMOX_TOKEN_ID=%q\n", tokenID)
	fmt.Printf("  export LABDECK_PROXMOX_TOKEN_SECRET=%q\n", secret)
	fmt.Printf("  export LABDECK_PROXMOX_TLS_CERT_FINGERPRINT=%q\n", fingerprint)
	fmt.Println(`  export LABDECK_PROXMOX_READ_ONLY="false"`)
	fmt.Println(`  export LABDECK_PROXMOX_POLL_INTERVAL="2s"`)
	fmt.Println(`  ./labdeck`)
	fmt.Println()
}

func main() {
	listenAddr := flag.String("listen", defaultListenAddr, "TCP address to listen on")
	taskDelay := flag.Duration("delay", defaultTaskDelay, "simulated async task duration")
	flag.Parse()

	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

	secret, err := generateRandomHex(16)
	if err != nil {
		logger.Error("failed to generate token secret", slog.Any("error", err))
		os.Exit(1)
	}

	cert, fingerprint, err := generateSelfSignedCert()
	if err != nil {
		logger.Error("failed to generate self-signed TLS certificate", slog.Any("error", err))
		os.Exit(1)
	}

	ms := newMockServer(mockPrincipal, secret, *taskDelay, logger)
	defer ms.Close()

	ln, err := net.Listen("tcp", *listenAddr)
	if err != nil {
		logger.Error("failed to bind listener", slog.String("listen", *listenAddr), slog.Any("error", err))
		os.Exit(1)
	}
	tlsLn := tls.NewListener(ln, &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
	})

	srv := &http.Server{
		Handler:           ms.handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	printStartupInstructions(ln.Addr().String(), mockPrincipal, secret, fingerprint)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	serveErrCh := make(chan error, 1)
	go func() {
		serveErrCh <- srv.Serve(tlsLn)
	}()

	select {
	case <-ctx.Done():
		logger.Info("shutting down mockpve")
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if err := srv.Shutdown(shutCtx); err != nil {
			logger.Warn("server shutdown error", slog.Any("error", err))
		}
		cancel()
		if err := <-serveErrCh; err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("server exited with error", slog.Any("error", err))
			os.Exit(1)
		}
	case err := <-serveErrCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("server exited with error", slog.Any("error", err))
			os.Exit(1)
		}
	}
}
