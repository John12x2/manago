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
	"math"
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
	maxFormBodyBytes  = 64 * 1024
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

type rrdPoint struct {
	Time      int64    `json:"time"`
	CPU       *float64 `json:"cpu"`
	MaxCPU    *float64 `json:"maxcpu"`
	Mem       *float64 `json:"mem"`
	MaxMem    *float64 `json:"maxmem"`
	Disk      *float64 `json:"disk"`
	MaxDisk   *float64 `json:"maxdisk"`
	NetIn     *float64 `json:"netin"`
	NetOut    *float64 `json:"netout"`
	DiskRead  *float64 `json:"diskread"`
	DiskWrite *float64 `json:"diskwrite"`
}

type qemuAgentIPAddress struct {
	IPAddress     string `json:"ip-address"`
	IPAddressType string `json:"ip-address-type"`
	Prefix        int    `json:"prefix"`
}

type qemuAgentInterface struct {
	Name            string               `json:"name"`
	HardwareAddress string               `json:"hardware-address"`
	IPAddresses     []qemuAgentIPAddress `json:"ip-addresses"`
}

type qemuAgentNetworkResult struct {
	Result []qemuAgentInterface `json:"result"`
}

type lxcIPAddress struct {
	IPAddress     string `json:"ip-address"`
	IPAddressType string `json:"ip-address-type"`
	Prefix        int    `json:"prefix"`
}

type lxcInterface struct {
	Name        string         `json:"name"`
	HWAddr      string         `json:"hwaddr"`
	Inet        string         `json:"inet,omitempty"`
	Inet6       string         `json:"inet6,omitempty"`
	IPAddresses []lxcIPAddress `json:"ip-addresses"`
}

type guestConfig struct {
	description  string
	ostype       string
	arch         string
	bios         string
	machine      string
	cpuModel     string
	cores        int
	sockets      int
	memoryMiB    int
	swapMiB      int
	scsihw       string
	scsi0        string
	efidisk0     string
	rootfs       string
	mp0          string
	net0         string
	boot         string
	onboot       int
	unprivileged int
	features     string
}

type snapshotItem struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	SnapTime    int64  `json:"snaptime,omitempty"`
	Parent      string `json:"parent,omitempty"`
	VMState     int    `json:"vmstate,omitempty"`
}

type nodeStorage struct {
	Storage      string  `json:"storage"`
	Type         string  `json:"type"`
	Content      string  `json:"content"`
	Active       int     `json:"active"`
	Enabled      int     `json:"enabled"`
	Shared       int     `json:"shared,omitempty"`
	Avail        int64   `json:"avail"`
	Used         int64   `json:"used"`
	Total        int64   `json:"total"`
	UsedFraction float64 `json:"used_fraction,omitempty"`
}

type storageContentItem struct {
	VolID     string `json:"volid"`
	Content   string `json:"content"`
	Format    string `json:"format"`
	Size      int64  `json:"size"`
	CTime     int64  `json:"ctime"`
	VMID      int    `json:"vmid,omitempty"`
	Notes     string `json:"notes"`
	Protected int    `json:"protected"`
	Subtype   string `json:"subtype,omitempty"`
}

type guestState struct {
	guestType     string
	vmid          int
	name          string
	status        string
	tags          string
	template      int
	agent         int
	cpu           float64
	maxCPU        int
	mem           int64
	maxMem        int64
	disk          int64
	maxDisk       int64
	uptime        int64
	pid           int
	netIn         int64
	netOut        int64
	diskRead      int64
	diskWrite     int64
	baseCPU       float64
	baseMem       int64
	config        guestConfig
	agentIfaces   []qemuAgentInterface
	lxcIfaces     []lxcInterface
	snapshots     []snapshotItem
	currentParent string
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
	mu             sync.Mutex
	delay          time.Duration
	expectedHdr    string
	tokenID        string
	node           resourceItem
	storage        resourceItem
	storages       map[string]nodeStorage
	storageOrder   []string
	storageContent map[string][]storageContentItem
	guests         map[string]*guestState
	guestOrder     []string
	tasks          []*taskState
	tasksByUPID    map[string]*taskState
	nextPID        int
	wg             sync.WaitGroup
	shutdownCh     chan struct{}
	closeOnce      sync.Once
	logger         *slog.Logger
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
			config: guestConfig{
				description: "Primary Ubuntu 24.04 application server",
				ostype:      "l26",
				bios:        "ovmf",
				machine:     "q35",
				cpuModel:    "x86-64-v2-AES",
				cores:       4,
				sockets:     1,
				memoryMiB:   4096,
				scsihw:      "virtio-scsi-single",
				scsi0:       "local-lvm:vm-100-disk-0,iothread=1,size=32G",
				efidisk0:    "local-lvm:vm-100-disk-1,efitype=4m,pre-enrolled-keys=1,size=4M",
				net0:        "virtio=BC:24:11:10:00:01,bridge=vmbr0,firewall=1",
				boot:        "order=scsi0;net0",
				onboot:      1,
			},
			agentIfaces: []qemuAgentInterface{
				{
					Name:            "lo",
					HardwareAddress: "00:00:00:00:00:00",
					IPAddresses: []qemuAgentIPAddress{
						{IPAddress: "127.0.0.1", IPAddressType: "ipv4", Prefix: 8},
						{IPAddress: "::1", IPAddressType: "ipv6", Prefix: 128},
					},
				},
				{
					Name:            "eth0",
					HardwareAddress: "bc:24:11:10:00:01",
					IPAddresses: []qemuAgentIPAddress{
						{IPAddress: "10.10.10.100", IPAddressType: "ipv4", Prefix: 24},
						{IPAddress: "2001:db8:10::100", IPAddressType: "ipv6", Prefix: 64},
						{IPAddress: "fe80::be24:11ff:fe10:1", IPAddressType: "ipv6", Prefix: 64},
					},
				},
			},
			snapshots: []snapshotItem{
				{
					Name:        "baseline",
					Description: "Initial Ubuntu 24.04 setup",
					SnapTime:    now - 3*86400,
					Parent:      "",
				},
				{
					Name:        "before-upgrade",
					Description: "Pre-kernel upgrade checkpoint",
					SnapTime:    now - 6*3600,
					Parent:      "baseline",
					VMState:     1,
				},
			},
			currentParent: "before-upgrade",
		},
		{
			guestType: "qemu",
			vmid:      101,
			name:      "debian-dev",
			status:    "stopped",
			tags:      "dev",
			agent:     0,
			maxCPU:    2,
			maxMem:    2147483648,
			disk:      4294967296,
			maxDisk:   21474836480,
			baseCPU:   0.041,
			baseMem:   1073741824,
			config: guestConfig{
				description: "Debian 12 development sandbox (QEMU Guest Agent disabled)",
				ostype:      "l26",
				bios:        "seabios",
				machine:     "pc",
				cpuModel:    "x86-64-v2-AES",
				cores:       2,
				sockets:     1,
				memoryMiB:   2048,
				scsihw:      "virtio-scsi-pci",
				scsi0:       "local-lvm:vm-101-disk-0,size=20G",
				net0:        "virtio=BC:24:11:10:01:01,bridge=vmbr0,firewall=1",
				boot:        "order=scsi0",
				onboot:      0,
			},
		},
		{
			guestType: "qemu",
			vmid:      102,
			name:      "ubuntu-template",
			status:    "stopped",
			tags:      "template",
			template:  1,
			agent:     0,
			maxCPU:    2,
			maxMem:    2147483648,
			disk:      6442450944,
			maxDisk:   21474836480,
			config: guestConfig{
				description: "Ubuntu 24.04 cloud-init base template",
				ostype:      "l26",
				bios:        "ovmf",
				machine:     "q35",
				cpuModel:    "x86-64-v2-AES",
				cores:       2,
				sockets:     1,
				memoryMiB:   2048,
				scsihw:      "virtio-scsi-single",
				scsi0:       "local-lvm:base-102-disk-0,size=20G",
				efidisk0:    "local-lvm:base-102-disk-1,efitype=4m,size=4M",
				net0:        "virtio=BC:24:11:10:02:01,bridge=vmbr0",
				boot:        "order=scsi0",
				onboot:      0,
			},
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
			config: guestConfig{
				description:  "Network-wide DNS sinkhole",
				ostype:       "debian",
				arch:         "amd64",
				cores:        2,
				memoryMiB:    512,
				swapMiB:      512,
				unprivileged: 1,
				features:     "nesting=1",
				rootfs:       "local-lvm:vm-200-disk-0,size=8G",
				mp0:          "local-lvm:vm-200-disk-1,mp=/etc/pihole,size=2G",
				net0:         "name=eth0,bridge=vmbr0,firewall=1,hwaddr=BC:24:11:20:00:01,ip=10.10.10.53/24,gw=10.10.10.1,ip6=2001:db8:10::53/64,type=veth",
				onboot:       1,
			},
			lxcIfaces: newLXCInterfaces("bc:24:11:20:00:01", "10.10.10.53", 24, "2001:db8:10::53", 64),
			snapshots: []snapshotItem{
				{
					Name:        "clean-install",
					Description: "Fresh Pi-hole installation",
					SnapTime:    now - 5*86400,
					Parent:      "",
				},
			},
			currentParent: "clean-install",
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
			config: guestConfig{
				description:  "Reverse proxy and automatic TLS termination",
				ostype:       "alpine",
				arch:         "amd64",
				cores:        2,
				memoryMiB:    1024,
				swapMiB:      512,
				unprivileged: 1,
				features:     "nesting=1",
				rootfs:       "local-lvm:vm-201-disk-0,size=8G",
				mp0:          "local-lvm:vm-201-disk-1,mp=/var/lib/caddy,size=2G",
				net0:         "name=eth0,bridge=vmbr0,firewall=1,hwaddr=BC:24:11:20:01:01,ip=dhcp,ip6=auto,type=veth",
				onboot:       1,
			},
			lxcIfaces: newLXCInterfaces("bc:24:11:20:01:01", "10.10.10.54", 24, "2001:db8:10::54", 64),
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
			config: guestConfig{
				description:  "Scheduled Proxmox backup worker",
				ostype:       "debian",
				arch:         "amd64",
				cores:        2,
				memoryMiB:    1024,
				swapMiB:      1024,
				unprivileged: 1,
				features:     "nesting=1",
				rootfs:       "local-lvm:vm-202-disk-0,size=16G",
				mp0:          "local-lvm:vm-202-disk-1,mp=/mnt/backups,size=8G",
				net0:         "name=eth0,bridge=vmbr0,firewall=1,hwaddr=BC:24:11:20:02:01,ip=10.10.10.202/24,gw=10.10.10.1,type=veth",
				onboot:       0,
			},
			lxcIfaces: newLXCInterfaces("bc:24:11:20:02:01", "10.10.10.202", 24, "", 0),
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

	storages := map[string]nodeStorage{
		"local": {
			Storage:      "local",
			Type:         "dir",
			Content:      "backup,iso,vztmpl",
			Active:       1,
			Enabled:      1,
			Shared:       0,
			Avail:        75161927680,
			Used:         32212254720,
			Total:        107374182400,
			UsedFraction: 0.3,
		},
		"nas-backups": {
			Storage:      "nas-backups",
			Type:         "nfs",
			Content:      "backup",
			Active:       1,
			Enabled:      1,
			Shared:       1,
			Avail:        1649267441664,
			Used:         549755813888,
			Total:        2199023255552,
			UsedFraction: 0.25,
		},
	}
	storageOrder := []string{"local", "nas-backups"}
	storageContent := map[string][]storageContentItem{
		"local": {
			{
				VolID:     "local:backup/vzdump-qemu-100-2026_12_15-02_00_00.vma.zst",
				Content:   "backup",
				Format:    "vma.zst",
				Size:      4294967296,
				CTime:     now - 2*86400,
				VMID:      100,
				Notes:     "ubuntu-app pre-upgrade backup",
				Protected: 1,
				Subtype:   "qemu",
			},
			{
				VolID:     "local:backup/vzdump-lxc-200-2026_12_16-03_00_00.tar.zst",
				Content:   "backup",
				Format:    "tar.zst",
				Size:      536870912,
				CTime:     now - 86400,
				VMID:      200,
				Notes:     "pihole nightly backup",
				Protected: 0,
				Subtype:   "lxc",
			},
		},
		"nas-backups": {
			{
				VolID:     "nas-backups:backup/vzdump-qemu-100-2026_12_10-02_00_00.vma.zst",
				Content:   "backup",
				Format:    "vma.zst",
				Size:      4160749568,
				CTime:     now - 7*86400,
				VMID:      100,
				Notes:     "ubuntu-app weekly offsite backup",
				Protected: 0,
				Subtype:   "qemu",
			},
		},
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
		storages:       storages,
		storageOrder:   storageOrder,
		storageContent: storageContent,
		guests:         guestMap,
		guestOrder:     guestOrder,
		tasks:          tasks,
		tasksByUPID:    tasksByUPID,
		nextPID:        60000,
		shutdownCh:     make(chan struct{}),
		logger:         logger,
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
	mux.HandleFunc("GET /api2/json/nodes/{node}/{type}/{vmid}/config", s.handleGuestConfig)
	mux.HandleFunc("GET /api2/json/nodes/{node}/{type}/{vmid}/rrddata", s.handleGuestRRDData)
	mux.HandleFunc("GET /api2/json/nodes/{node}/qemu/{vmid}/agent/network-get-interfaces", s.handleQEMUAgentInterfaces)
	mux.HandleFunc("GET /api2/json/nodes/{node}/lxc/{vmid}/interfaces", s.handleLXCInterfaces)
	mux.HandleFunc("POST /api2/json/nodes/{node}/{type}/{vmid}/status/{action}", s.handlePowerAction)
	mux.HandleFunc("GET /api2/json/nodes/{node}/{type}/{vmid}/snapshot", s.handleSnapshotList)
	mux.HandleFunc("POST /api2/json/nodes/{node}/{type}/{vmid}/snapshot", s.handleSnapshotCreate)
	mux.HandleFunc("POST /api2/json/nodes/{node}/{type}/{vmid}/snapshot/{snapname}/rollback", s.handleSnapshotRollback)
	mux.HandleFunc("DELETE /api2/json/nodes/{node}/{type}/{vmid}/snapshot/{snapname}", s.handleSnapshotDelete)
	mux.HandleFunc("GET /api2/json/nodes/{node}/storage", s.handleNodeStorage)
	mux.HandleFunc("GET /api2/json/nodes/{node}/storage/{storage}/content", s.handleStorageContent)
	mux.HandleFunc("POST /api2/json/nodes/{node}/vzdump", s.handleVZDump)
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

func (s *mockServer) parseGuestTarget(w http.ResponseWriter, node, guestType, rawVMID string) (string, bool) {
	vmid, err := parsePositiveVMID(rawVMID)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return "", false
	}
	if node != mockNodeName || (guestType != "qemu" && guestType != "lxc") {
		writeJSONError(w, http.StatusNotFound, "guest not found")
		return "", false
	}
	return guestKey(guestType, vmid), true
}

func (s *mockServer) handleGuestStatus(w http.ResponseWriter, r *http.Request) {
	key, ok := s.parseGuestTarget(w, r.PathValue("node"), r.PathValue("type"), r.PathValue("vmid"))
	if !ok {
		return
	}

	s.mu.Lock()
	g, exists := s.guests[key]
	if !exists {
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

func (s *mockServer) handleGuestConfig(w http.ResponseWriter, r *http.Request) {
	key, ok := s.parseGuestTarget(w, r.PathValue("node"), r.PathValue("type"), r.PathValue("vmid"))
	if !ok {
		return
	}

	s.mu.Lock()
	g, exists := s.guests[key]
	if !exists {
		s.mu.Unlock()
		writeJSONError(w, http.StatusNotFound, "guest not found")
		return
	}
	cfg := buildGuestConfigMap(g)
	s.mu.Unlock()

	writeJSONData(w, http.StatusOK, cfg)
}

func (s *mockServer) handleGuestRRDData(w http.ResponseWriter, r *http.Request) {
	key, ok := s.parseGuestTarget(w, r.PathValue("node"), r.PathValue("type"), r.PathValue("vmid"))
	if !ok {
		return
	}

	timeframe := r.URL.Query().Get("timeframe")
	if timeframe == "" {
		timeframe = "hour"
	}
	if timeframe != "hour" && timeframe != "day" {
		writeJSONError(w, http.StatusBadRequest, "invalid timeframe parameter")
		return
	}

	s.mu.Lock()
	g, exists := s.guests[key]
	if !exists {
		s.mu.Unlock()
		writeJSONError(w, http.StatusNotFound, "guest not found")
		return
	}
	points := buildRRDData(g, timeframe, time.Now().Unix())
	s.mu.Unlock()

	writeJSONData(w, http.StatusOK, points)
}

func (s *mockServer) handleQEMUAgentInterfaces(w http.ResponseWriter, r *http.Request) {
	key, ok := s.parseGuestTarget(w, r.PathValue("node"), "qemu", r.PathValue("vmid"))
	if !ok {
		return
	}

	s.mu.Lock()
	g, exists := s.guests[key]
	if !exists {
		s.mu.Unlock()
		writeJSONError(w, http.StatusNotFound, "guest not found")
		return
	}
	if g.status != "running" || g.agent != 1 {
		s.mu.Unlock()
		writeJSONError(w, http.StatusInternalServerError, "QEMU guest agent is not running")
		return
	}
	ifaces := cloneQEMUAgentInterfaces(g.agentIfaces)
	s.mu.Unlock()

	writeJSONData(w, http.StatusOK, qemuAgentNetworkResult{Result: ifaces})
}

func (s *mockServer) handleLXCInterfaces(w http.ResponseWriter, r *http.Request) {
	key, ok := s.parseGuestTarget(w, r.PathValue("node"), "lxc", r.PathValue("vmid"))
	if !ok {
		return
	}

	s.mu.Lock()
	g, exists := s.guests[key]
	if !exists {
		s.mu.Unlock()
		writeJSONError(w, http.StatusNotFound, "guest not found")
		return
	}
	ifaces := make([]lxcInterface, 0)
	if g.status == "running" {
		ifaces = cloneLXCInterfaces(g.lxcIfaces)
	}
	s.mu.Unlock()

	writeJSONData(w, http.StatusOK, ifaces)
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
	label := guestLabel(guestType, vmid)
	t, delay := s.createTaskLocked(taskType, strconv.Itoa(vmid), actionStartMessage(action, label))
	upid := t.upid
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

func (s *mockServer) createTaskLocked(taskType, id, initialLog string) (*taskState, time.Duration) {
	now := time.Now().Unix()
	s.nextPID++
	pid := s.nextPID
	upid := fmt.Sprintf("UPID:%s:%08X:%08X:%08X:%s:%s:%s:",
		mockNodeName, pid, pid*17, now, taskType, id, s.tokenID)

	t := &taskState{
		upid:      upid,
		node:      mockNodeName,
		pid:       pid,
		taskType:  taskType,
		id:        id,
		user:      s.tokenID,
		status:    "running",
		startTime: now,
		logs: []taskLogEntry{
			{LineNumber: 1, Text: initialLog},
		},
	}
	s.tasks = append(s.tasks, t)
	s.tasksByUPID[upid] = t
	return t, s.delay
}

func (s *mockServer) handleSnapshotList(w http.ResponseWriter, r *http.Request) {
	key, ok := s.parseGuestTarget(w, r.PathValue("node"), r.PathValue("type"), r.PathValue("vmid"))
	if !ok {
		return
	}

	s.mu.Lock()
	g, exists := s.guests[key]
	if !exists {
		s.mu.Unlock()
		writeJSONError(w, http.StatusNotFound, "guest not found")
		return
	}
	out := make([]snapshotItem, 0, len(g.snapshots)+1)
	out = append(out, g.snapshots...)
	out = append(out, snapshotItem{
		Name:        "current",
		Description: "You are here!",
		Parent:      g.currentParent,
	})
	s.mu.Unlock()

	writeJSONData(w, http.StatusOK, out)
}

func (s *mockServer) handleSnapshotCreate(w http.ResponseWriter, r *http.Request) {
	guestType := r.PathValue("type")
	key, ok := s.parseGuestTarget(w, r.PathValue("node"), guestType, r.PathValue("vmid"))
	if !ok {
		return
	}

	if r.Body != nil {
		r.Body = http.MaxBytesReader(w, r.Body, maxFormBodyBytes)
	}
	if err := r.ParseForm(); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid form data")
		return
	}

	snapname := r.FormValue("snapname")
	if err := validateSnapshotName(snapname); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	description := r.FormValue("description")
	if len(description) > 512 {
		writeJSONError(w, http.StatusBadRequest, "snapshot description exceeds 512 characters")
		return
	}
	vmstateRaw := strings.TrimSpace(r.FormValue("vmstate"))
	vmstate := 0
	switch vmstateRaw {
	case "", "0", "false":
	case "1", "true":
		if guestType == "qemu" {
			vmstate = 1
		}
	default:
		writeJSONError(w, http.StatusBadRequest, "invalid vmstate parameter")
		return
	}

	s.mu.Lock()
	g, exists := s.guests[key]
	if !exists {
		s.mu.Unlock()
		writeJSONError(w, http.StatusNotFound, "guest not found")
		return
	}
	if g.template == 1 {
		s.mu.Unlock()
		writeJSONError(w, http.StatusBadRequest, "cannot snapshot template")
		return
	}
	if findSnapshotIndex(g.snapshots, snapname) >= 0 {
		s.mu.Unlock()
		writeJSONError(w, http.StatusBadRequest, "snapshot already exists")
		return
	}

	label := guestLabel(guestType, g.vmid)
	taskType := actionTaskType(guestType, "snapshot")
	t, delay := s.createTaskLocked(taskType, strconv.Itoa(g.vmid), fmt.Sprintf("creating snapshot %q for %s", snapname, label))
	s.mu.Unlock()

	s.wg.Add(1)
	go s.runSnapshotCreateTask(key, label, snapname, description, vmstate, t, delay)

	writeJSONData(w, http.StatusOK, t.upid)
}

func (s *mockServer) runSnapshotCreateTask(key, label, snapname, description string, vmstate int, t *taskState, delay time.Duration) {
	defer s.wg.Done()
	if !s.waitOrShutdown(delay) {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	g, ok := s.guests[key]
	if !ok {
		finishTaskError(t, label+" not found")
		return
	}
	if findSnapshotIndex(g.snapshots, snapname) >= 0 {
		finishTaskError(t, fmt.Sprintf("snapshot %q already exists", snapname))
		return
	}
	g.snapshots = append(g.snapshots, snapshotItem{
		Name:        snapname,
		Description: description,
		SnapTime:    time.Now().Unix(),
		Parent:      g.currentParent,
		VMState:     vmstate,
	})
	g.currentParent = snapname
	t.logs = append(t.logs, taskLogEntry{
		LineNumber: len(t.logs) + 1,
		Text:       fmt.Sprintf("snapshot %q created", snapname),
	})
	finishTaskOK(t)
}

func (s *mockServer) handleSnapshotRollback(w http.ResponseWriter, r *http.Request) {
	guestType := r.PathValue("type")
	key, ok := s.parseGuestTarget(w, r.PathValue("node"), guestType, r.PathValue("vmid"))
	if !ok {
		return
	}
	snapname := r.PathValue("snapname")
	if err := validateSnapshotName(snapname); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	s.mu.Lock()
	g, exists := s.guests[key]
	if !exists {
		s.mu.Unlock()
		writeJSONError(w, http.StatusNotFound, "guest not found")
		return
	}
	if g.template == 1 {
		s.mu.Unlock()
		writeJSONError(w, http.StatusBadRequest, "cannot rollback template")
		return
	}
	if findSnapshotIndex(g.snapshots, snapname) < 0 {
		s.mu.Unlock()
		writeJSONError(w, http.StatusNotFound, "snapshot not found")
		return
	}

	label := guestLabel(guestType, g.vmid)
	taskType := actionTaskType(guestType, "rollback")
	t, delay := s.createTaskLocked(taskType, strconv.Itoa(g.vmid), fmt.Sprintf("rolling back %s to snapshot %q", label, snapname))
	s.mu.Unlock()

	s.wg.Add(1)
	go s.runSnapshotRollbackTask(key, label, snapname, t, delay)

	writeJSONData(w, http.StatusOK, t.upid)
}

func (s *mockServer) runSnapshotRollbackTask(key, label, snapname string, t *taskState, delay time.Duration) {
	defer s.wg.Done()
	if !s.waitOrShutdown(delay) {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	g, ok := s.guests[key]
	if !ok {
		finishTaskError(t, label+" not found")
		return
	}
	if findSnapshotIndex(g.snapshots, snapname) < 0 {
		finishTaskError(t, fmt.Sprintf("snapshot %q does not exist", snapname))
		return
	}
	g.currentParent = snapname
	t.logs = append(t.logs, taskLogEntry{
		LineNumber: len(t.logs) + 1,
		Text:       fmt.Sprintf("rollback to %q complete", snapname),
	})
	finishTaskOK(t)
}

func (s *mockServer) handleSnapshotDelete(w http.ResponseWriter, r *http.Request) {
	guestType := r.PathValue("type")
	key, ok := s.parseGuestTarget(w, r.PathValue("node"), guestType, r.PathValue("vmid"))
	if !ok {
		return
	}
	snapname := r.PathValue("snapname")
	if err := validateSnapshotName(snapname); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	s.mu.Lock()
	g, exists := s.guests[key]
	if !exists {
		s.mu.Unlock()
		writeJSONError(w, http.StatusNotFound, "guest not found")
		return
	}
	if g.template == 1 {
		s.mu.Unlock()
		writeJSONError(w, http.StatusBadRequest, "cannot delete snapshot on template")
		return
	}
	if findSnapshotIndex(g.snapshots, snapname) < 0 {
		s.mu.Unlock()
		writeJSONError(w, http.StatusNotFound, "snapshot not found")
		return
	}

	label := guestLabel(guestType, g.vmid)
	taskType := actionTaskType(guestType, "delsnapshot")
	t, delay := s.createTaskLocked(taskType, strconv.Itoa(g.vmid), fmt.Sprintf("deleting snapshot %q on %s", snapname, label))
	s.mu.Unlock()

	s.wg.Add(1)
	go s.runSnapshotDeleteTask(key, label, snapname, t, delay)

	writeJSONData(w, http.StatusOK, t.upid)
}

func (s *mockServer) runSnapshotDeleteTask(key, label, snapname string, t *taskState, delay time.Duration) {
	defer s.wg.Done()
	if !s.waitOrShutdown(delay) {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	g, ok := s.guests[key]
	if !ok {
		finishTaskError(t, label+" not found")
		return
	}
	idx := findSnapshotIndex(g.snapshots, snapname)
	if idx < 0 {
		finishTaskError(t, fmt.Sprintf("snapshot %q does not exist", snapname))
		return
	}
	deletedParent := g.snapshots[idx].Parent
	g.snapshots = append(g.snapshots[:idx], g.snapshots[idx+1:]...)
	for i := range g.snapshots {
		if g.snapshots[i].Parent == snapname {
			g.snapshots[i].Parent = deletedParent
		}
	}
	if g.currentParent == snapname {
		g.currentParent = deletedParent
	}
	t.logs = append(t.logs, taskLogEntry{
		LineNumber: len(t.logs) + 1,
		Text:       fmt.Sprintf("snapshot %q deleted", snapname),
	})
	finishTaskOK(t)
}

func (s *mockServer) handleNodeStorage(w http.ResponseWriter, r *http.Request) {
	node := r.PathValue("node")
	if node != mockNodeName {
		writeJSONError(w, http.StatusNotFound, "node not found")
		return
	}
	contentFilter := strings.TrimSpace(r.URL.Query().Get("content"))

	s.mu.Lock()
	out := make([]nodeStorage, 0, len(s.storageOrder))
	for _, name := range s.storageOrder {
		st := s.storages[name]
		if contentFilter != "" && !storageSupportsContent(st.Content, contentFilter) {
			continue
		}
		out = append(out, st)
	}
	s.mu.Unlock()

	writeJSONData(w, http.StatusOK, out)
}

func (s *mockServer) handleStorageContent(w http.ResponseWriter, r *http.Request) {
	node := r.PathValue("node")
	storageName := r.PathValue("storage")
	if node != mockNodeName {
		writeJSONError(w, http.StatusNotFound, "node not found")
		return
	}
	contentFilter := strings.TrimSpace(r.URL.Query().Get("content"))
	rawVMID := strings.TrimSpace(r.URL.Query().Get("vmid"))
	var filterVMID int
	if rawVMID != "" {
		vmid, err := parsePositiveVMID(rawVMID)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		filterVMID = vmid
	}

	s.mu.Lock()
	if _, exists := s.storages[storageName]; !exists {
		s.mu.Unlock()
		writeJSONError(w, http.StatusNotFound, "storage not found")
		return
	}
	items := s.storageContent[storageName]
	out := make([]storageContentItem, 0, len(items))
	for _, item := range items {
		if contentFilter != "" && item.Content != contentFilter {
			continue
		}
		if filterVMID != 0 && item.VMID != filterVMID {
			continue
		}
		out = append(out, item)
	}
	s.mu.Unlock()

	writeJSONData(w, http.StatusOK, out)
}

func (s *mockServer) handleVZDump(w http.ResponseWriter, r *http.Request) {
	node := r.PathValue("node")
	if node != mockNodeName {
		writeJSONError(w, http.StatusNotFound, "node not found")
		return
	}

	if r.Body != nil {
		r.Body = http.MaxBytesReader(w, r.Body, maxFormBodyBytes)
	}
	if err := r.ParseForm(); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid form data")
		return
	}

	vmid, err := parsePositiveVMID(strings.TrimSpace(r.FormValue("vmid")))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	storageName := strings.TrimSpace(r.FormValue("storage"))
	if storageName == "" {
		writeJSONError(w, http.StatusBadRequest, "storage is required")
		return
	}
	mode := strings.TrimSpace(r.FormValue("mode"))
	switch mode {
	case "snapshot", "suspend", "stop":
	default:
		writeJSONError(w, http.StatusBadRequest, "invalid backup mode")
		return
	}
	compress := strings.TrimSpace(r.FormValue("compress"))
	switch compress {
	case "", "zstd", "gzip", "lzo", "0":
	default:
		writeJSONError(w, http.StatusBadRequest, "invalid compress parameter")
		return
	}
	effCompress := compress
	if effCompress == "" {
		effCompress = "zstd"
	}

	s.mu.Lock()
	st, stExists := s.storages[storageName]
	if !stExists {
		s.mu.Unlock()
		writeJSONError(w, http.StatusNotFound, "storage not found")
		return
	}
	if !storageSupportsContent(st.Content, "backup") {
		s.mu.Unlock()
		writeJSONError(w, http.StatusBadRequest, "storage does not support backup content")
		return
	}
	g, gExists := s.findGuestByVMIDLocked(vmid)
	if !gExists {
		s.mu.Unlock()
		writeJSONError(w, http.StatusNotFound, "guest not found")
		return
	}
	if g.template == 1 {
		s.mu.Unlock()
		writeJSONError(w, http.StatusBadRequest, "cannot back up template")
		return
	}

	key := guestKey(g.guestType, g.vmid)
	label := guestLabel(g.guestType, g.vmid)
	initialLog := fmt.Sprintf("INFO: starting new backup job: vzdump %d --storage %s --mode %s --compress %s",
		vmid, storageName, mode, effCompress)
	t, delay := s.createTaskLocked("vzdump", strconv.Itoa(vmid), initialLog)
	s.mu.Unlock()

	s.wg.Add(1)
	go s.runVZDumpTask(key, label, storageName, mode, effCompress, t, delay)

	writeJSONData(w, http.StatusOK, t.upid)
}

func (s *mockServer) runVZDumpTask(key, label, storageName, mode, compress string, t *taskState, delay time.Duration) {
	defer s.wg.Done()

	if delay > 0 {
		if !s.waitOrShutdown(delay / 2) {
			return
		}
		s.mu.Lock()
		if g, ok := s.guests[key]; ok {
			t.logs = append(t.logs,
				taskLogEntry{LineNumber: len(t.logs) + 1, Text: fmt.Sprintf("INFO: Starting Backup of %s (%s)", label, g.guestType)},
				taskLogEntry{LineNumber: len(t.logs) + 2, Text: "INFO: status = " + g.status},
				taskLogEntry{LineNumber: len(t.logs) + 3, Text: "INFO: backup mode: " + mode},
			)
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
	if _, stOK := s.storages[storageName]; !stOK {
		finishTaskError(t, "storage "+storageName+" not found")
		return
	}

	if len(t.logs) == 1 {
		t.logs = append(t.logs,
			taskLogEntry{LineNumber: len(t.logs) + 1, Text: fmt.Sprintf("INFO: Starting Backup of %s (%s)", label, g.guestType)},
			taskLogEntry{LineNumber: len(t.logs) + 2, Text: "INFO: status = " + g.status},
			taskLogEntry{LineNumber: len(t.logs) + 3, Text: "INFO: backup mode: " + mode},
		)
	}

	format := backupFormat(g.guestType, compress)
	ctime := time.Now().Unix()
	filename, volid := s.uniqueBackupVolIDLocked(storageName, g.guestType, g.vmid, format, ctime)
	size := g.disk / 4
	if size < 134217728 {
		size = 134217728
	}

	s.storageContent[storageName] = append(s.storageContent[storageName], storageContentItem{
		VolID:     volid,
		Content:   "backup",
		Format:    format,
		Size:      size,
		CTime:     ctime,
		VMID:      g.vmid,
		Notes:     "",
		Protected: 0,
		Subtype:   g.guestType,
	})

	t.logs = append(t.logs,
		taskLogEntry{LineNumber: len(t.logs) + 1, Text: fmt.Sprintf("INFO: creating vzdump archive '/var/lib/vz/dump/%s'", filename)},
		taskLogEntry{LineNumber: len(t.logs) + 2, Text: fmt.Sprintf("INFO: archive file size: %.2fGB", float64(size)/(1024*1024*1024))},
		taskLogEntry{LineNumber: len(t.logs) + 3, Text: fmt.Sprintf("INFO: Finished Backup of %s (00:00:01)", label)},
		taskLogEntry{LineNumber: len(t.logs) + 4, Text: "INFO: Backup job finished successfully"},
	)
	finishTaskOK(t)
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

func newLXCInterfaces(hwaddr, ipv4 string, ipv4Prefix int, ipv6 string, ipv6Prefix int) []lxcInterface {
	eth0Addrs := make([]lxcIPAddress, 0, 2)
	eth0 := lxcInterface{
		Name:   "eth0",
		HWAddr: hwaddr,
	}
	if ipv4 != "" {
		eth0.Inet = fmt.Sprintf("%s/%d", ipv4, ipv4Prefix)
		eth0Addrs = append(eth0Addrs, lxcIPAddress{
			IPAddress:     ipv4,
			IPAddressType: "ipv4",
			Prefix:        ipv4Prefix,
		})
	}
	if ipv6 != "" {
		eth0.Inet6 = fmt.Sprintf("%s/%d", ipv6, ipv6Prefix)
		eth0Addrs = append(eth0Addrs, lxcIPAddress{
			IPAddress:     ipv6,
			IPAddressType: "ipv6",
			Prefix:        ipv6Prefix,
		})
	}
	eth0.IPAddresses = eth0Addrs

	return []lxcInterface{
		{
			Name:   "lo",
			HWAddr: "00:00:00:00:00:00",
			Inet:   "127.0.0.1/8",
			Inet6:  "::1/128",
			IPAddresses: []lxcIPAddress{
				{IPAddress: "127.0.0.1", IPAddressType: "ipv4", Prefix: 8},
				{IPAddress: "::1", IPAddressType: "ipv6", Prefix: 128},
			},
		},
		eth0,
	}
}

func cloneQEMUAgentInterfaces(src []qemuAgentInterface) []qemuAgentInterface {
	out := make([]qemuAgentInterface, len(src))
	for i, iface := range src {
		ips := make([]qemuAgentIPAddress, len(iface.IPAddresses))
		copy(ips, iface.IPAddresses)
		out[i] = qemuAgentInterface{
			Name:            iface.Name,
			HardwareAddress: iface.HardwareAddress,
			IPAddresses:     ips,
		}
	}
	return out
}

func cloneLXCInterfaces(src []lxcInterface) []lxcInterface {
	out := make([]lxcInterface, len(src))
	for i, iface := range src {
		ips := make([]lxcIPAddress, len(iface.IPAddresses))
		copy(ips, iface.IPAddresses)
		out[i] = lxcInterface{
			Name:        iface.Name,
			HWAddr:      iface.HWAddr,
			Inet:        iface.Inet,
			Inet6:       iface.Inet6,
			IPAddresses: ips,
		}
	}
	return out
}

func buildGuestConfigMap(g *guestState) map[string]any {
	cfg := map[string]any{
		"cores":  g.config.cores,
		"memory": g.config.memoryMiB,
		"onboot": g.config.onboot,
	}
	if g.config.description != "" {
		cfg["description"] = g.config.description
	}
	if g.config.ostype != "" {
		cfg["ostype"] = g.config.ostype
	}
	if g.config.net0 != "" {
		cfg["net0"] = g.config.net0
	}
	if g.tags != "" {
		cfg["tags"] = g.tags
	}
	if g.template == 1 {
		cfg["template"] = 1
	}

	if g.guestType == "qemu" {
		cfg["name"] = g.name
		cfg["sockets"] = g.config.sockets
		cfg["agent"] = strconv.Itoa(g.agent)
		if g.config.bios != "" {
			cfg["bios"] = g.config.bios
		}
		if g.config.machine != "" {
			cfg["machine"] = g.config.machine
		}
		if g.config.cpuModel != "" {
			cfg["cpu"] = g.config.cpuModel
		}
		if g.config.scsihw != "" {
			cfg["scsihw"] = g.config.scsihw
		}
		if g.config.scsi0 != "" {
			cfg["scsi0"] = g.config.scsi0
		}
		if g.config.efidisk0 != "" {
			cfg["efidisk0"] = g.config.efidisk0
		}
		if g.config.boot != "" {
			cfg["boot"] = g.config.boot
		}
		return cfg
	}

	cfg["hostname"] = g.name
	cfg["arch"] = g.config.arch
	cfg["swap"] = g.config.swapMiB
	cfg["unprivileged"] = g.config.unprivileged
	if g.config.features != "" {
		cfg["features"] = g.config.features
	}
	if g.config.rootfs != "" {
		cfg["rootfs"] = g.config.rootfs
	}
	if g.config.mp0 != "" {
		cfg["mp0"] = g.config.mp0
	}
	return cfg
}

func floatPtr(v float64) *float64 {
	return &v
}

func buildRRDData(g *guestState, timeframe string, now int64) []rrdPoint {
	count := 60
	step := int64(60)
	if timeframe == "day" {
		count = 70
		step = 1200
	}

	end := (now / step) * step
	start := end - int64(count-1)*step

	baseCPU := g.baseCPU
	if baseCPU <= 0 {
		baseCPU = 0.03
	}
	baseMem := float64(g.baseMem)
	if baseMem <= 0 {
		baseMem = float64(g.maxMem) / 2
	}

	points := make([]rrdPoint, count)
	for i := 0; i < count; i++ {
		ts := start + int64(i)*step
		isGap := false
		switch {
		case g.template == 1:
			isGap = true
		case g.status == "stopped":
			isGap = i >= count/3
		default:
			isGap = i >= 6 && i < 10
		}

		if isGap {
			points[i] = rrdPoint{Time: ts}
			continue
		}

		phase := float64(i)
		seed := float64(g.vmid)
		cpuWave := 1.0 + 0.35*math.Sin(phase*0.45+seed*0.7) + 0.15*math.Cos(phase*0.9)
		cpuVal := math.Round(math.Max(0.001, math.Min(1.0, baseCPU*cpuWave))*10000) / 10000

		memWave := 1.0 + 0.08*math.Sin(phase*0.25+seed*0.3)
		memVal := math.Round(math.Max(0, math.Min(float64(g.maxMem), baseMem*memWave)))

		netInVal := math.Round(math.Max(0, 12000*(1.0+0.5*math.Sin(phase*0.5+seed))))
		netOutVal := math.Round(math.Max(0, 6500*(1.0+0.4*math.Cos(phase*0.4+seed))))
		diskReadVal := math.Round(math.Max(0, 4096*(1.0+0.6*math.Sin(phase*0.3+1.0))))
		diskWriteVal := math.Round(math.Max(0, 2048*(1.0+0.5*math.Cos(phase*0.35+0.5))))

		points[i] = rrdPoint{
			Time:      ts,
			CPU:       floatPtr(cpuVal),
			MaxCPU:    floatPtr(float64(g.maxCPU)),
			Mem:       floatPtr(memVal),
			MaxMem:    floatPtr(float64(g.maxMem)),
			Disk:      floatPtr(float64(g.disk)),
			MaxDisk:   floatPtr(float64(g.maxDisk)),
			NetIn:     floatPtr(netInVal),
			NetOut:    floatPtr(netOutVal),
			DiskRead:  floatPtr(diskReadVal),
			DiskWrite: floatPtr(diskWriteVal),
		}
	}
	return points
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

func isASCIILetter(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func isASCIIDigit(b byte) bool {
	return b >= '0' && b <= '9'
}

func validateSnapshotName(name string) error {
	if len(name) == 0 || len(name) > 40 {
		return errors.New("invalid snapshot name")
	}
	if name == "current" {
		return errors.New("snapshot name cannot be \"current\"")
	}
	if !isASCIILetter(name[0]) {
		return errors.New("invalid snapshot name")
	}
	for i := 1; i < len(name); i++ {
		b := name[i]
		if !isASCIILetter(b) && !isASCIIDigit(b) && b != '_' && b != '-' {
			return errors.New("invalid snapshot name")
		}
	}
	return nil
}

func findSnapshotIndex(snaps []snapshotItem, name string) int {
	for i := range snaps {
		if snaps[i].Name == name {
			return i
		}
	}
	return -1
}

func storageSupportsContent(storageContent, requested string) bool {
	supported := make(map[string]struct{})
	for _, tok := range strings.Split(storageContent, ",") {
		if trimmed := strings.TrimSpace(tok); trimmed != "" {
			supported[trimmed] = struct{}{}
		}
	}
	for _, req := range strings.Split(requested, ",") {
		if trimmed := strings.TrimSpace(req); trimmed != "" {
			if _, ok := supported[trimmed]; ok {
				return true
			}
		}
	}
	return false
}

func (s *mockServer) findGuestByVMIDLocked(vmid int) (*guestState, bool) {
	if g, ok := s.guests[guestKey("qemu", vmid)]; ok {
		return g, true
	}
	if g, ok := s.guests[guestKey("lxc", vmid)]; ok {
		return g, true
	}
	return nil, false
}

func backupFormat(guestType, compress string) string {
	base := "vma"
	if guestType == "lxc" {
		base = "tar"
	}
	switch compress {
	case "", "zstd":
		return base + ".zst"
	case "gzip":
		return base + ".gz"
	case "lzo":
		return base + ".lzo"
	case "0":
		return base
	default:
		return base + ".zst"
	}
}

func (s *mockServer) uniqueBackupVolIDLocked(storageName, guestType string, vmid int, format string, ctime int64) (string, string) {
	existing := s.storageContent[storageName]
	for offset := int64(0); ; offset++ {
		tsStr := time.Unix(ctime+offset, 0).UTC().Format("2006_01_02-15_04_05")
		filename := fmt.Sprintf("vzdump-%s-%d-%s.%s", guestType, vmid, tsStr, format)
		volid := storageName + ":backup/" + filename
		dup := false
		for _, item := range existing {
			if item.VolID == volid {
				dup = true
				break
			}
		}
		if !dup {
			return filename, volid
		}
	}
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
