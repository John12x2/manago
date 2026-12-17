package proxmox

import (
	"cmp"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
)

type apiEnvelope[T any] struct {
	Data T `json:"data"`
}

// VersionInfo holds the Proxmox VE version metadata returned by GET /api2/json/version.
type VersionInfo struct {
	Version string `json:"version"`
	Release string `json:"release"`
	RepoID  string `json:"repoid"`
}

// Resource represents an entry returned by GET /api2/json/cluster/resources.
type Resource struct {
	ID        string  `json:"id"`
	Type      string  `json:"type"`
	Node      string  `json:"node"`
	VMID      int     `json:"vmid"`
	Name      string  `json:"name"`
	Status    string  `json:"status"`
	CPU       float64 `json:"cpu"`
	MaxCPU    int     `json:"maxcpu"`
	Mem       int64   `json:"mem"`
	MaxMem    int64   `json:"maxmem"`
	Disk      int64   `json:"disk"`
	MaxDisk   int64   `json:"maxdisk"`
	Uptime    int64   `json:"uptime"`
	Tags      string  `json:"tags"`
	Template  int     `json:"template"`
	Lock      string  `json:"lock"`
	NetIn     int64   `json:"netin"`
	NetOut    int64   `json:"netout"`
	DiskRead  int64   `json:"diskread"`
	DiskWrite int64   `json:"diskwrite"`
}

// IsGuest reports whether the resource is a QEMU virtual machine or LXC container.
func (r Resource) IsGuest() bool {
	return r.Type == string(GuestQEMU) || r.Type == string(GuestLXC)
}

// TagList returns the resource's semicolon-separated tags with whitespace trimmed and empty entries omitted.
func (r Resource) TagList() []string {
	if r.Tags == "" {
		return nil
	}
	parts := strings.Split(r.Tags, ";")
	var tags []string
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			tags = append(tags, trimmed)
		}
	}
	return tags
}

// GuestStatus holds the current status details returned by GET /nodes/{node}/{type}/{vmid}/status/current.
type GuestStatus struct {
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
	Lock     string  `json:"lock"`
	Tags     string  `json:"tags"`
	Template int     `json:"template"`
	Agent    int     `json:"agent"`
	NetIn    int64   `json:"netin"`
	NetOut   int64   `json:"netout"`
}

// TaskStatus represents the status of an asynchronous Proxmox task returned by GET /nodes/{node}/tasks/{upid}/status.
type TaskStatus struct {
	UPID       string `json:"upid"`
	Node       string `json:"node"`
	PID        int    `json:"pid"`
	Type       string `json:"type"`
	ID         string `json:"id"`
	User       string `json:"user"`
	Status     string `json:"status"`
	ExitStatus string `json:"exitstatus"`
	StartTime  int64  `json:"starttime"`
}

// IsRunning reports whether the task is currently running.
func (t TaskStatus) IsRunning() bool {
	return t.Status == "running"
}

// IsOK reports whether the task has stopped and exited with status "OK".
func (t TaskStatus) IsOK() bool {
	return t.Status == "stopped" && t.ExitStatus == "OK"
}

// TaskLogEntry represents a single line from GET /nodes/{node}/tasks/{upid}/log.
type TaskLogEntry struct {
	LineNumber int    `json:"n"`
	Text       string `json:"t"`
}

// ClusterTask represents an entry returned by GET /api2/json/cluster/tasks.
type ClusterTask struct {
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

// DiskSpec represents a parsed guest disk or mountpoint configuration entry.
type DiskSpec struct {
	ID         string `json:"id"`
	Spec       string `json:"spec"`
	Storage    string `json:"storage"`
	Size       string `json:"size"`
	MountPoint string `json:"mount_point"`
	Raw        string `json:"raw"`
}

// NICSpec represents a parsed guest network interface configuration entry.
type NICSpec struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Bridge   string `json:"bridge"`
	Model    string `json:"model"`
	MAC      string `json:"mac"`
	IP       string `json:"ip"`
	IP6      string `json:"ip6"`
	VLAN     string `json:"vlan"`
	Firewall bool   `json:"firewall"`
	Raw      string `json:"raw"`
}

// GuestConfig represents the sanitized, display-safe configuration for a QEMU VM or LXC container.
type GuestConfig struct {
	Name         string     `json:"name"`
	Cores        int        `json:"cores"`
	Sockets      int        `json:"sockets"`
	CPUType      string     `json:"cpu_type"`
	MemoryMB     int64      `json:"memory_mb"`
	SwapMB       int64      `json:"swap_mb"`
	BalloonMB    int64      `json:"balloon_mb"`
	OSType       string     `json:"os_type"`
	Arch         string     `json:"arch"`
	BIOS         string     `json:"bios"`
	Machine      string     `json:"machine"`
	BootOrder    string     `json:"boot_order"`
	OnBoot       bool       `json:"on_boot"`
	AgentEnabled bool       `json:"agent_enabled"`
	Unprivileged bool       `json:"unprivileged"`
	Features     string     `json:"features"`
	Description  string     `json:"description"`
	Tags         []string   `json:"tags"`
	Template     bool       `json:"template"`
	Disks        []DiskSpec `json:"disks"`
	NICs         []NICSpec  `json:"nics"`
}

// RRDPoint represents a single time-series point from GET /nodes/{node}/{type}/{vmid}/rrddata.
// Pointer fields preserve Proxmox null gaps when metrics are unavailable.
type RRDPoint struct {
	Time      int64    `json:"time"`
	CPU       *float64 `json:"cpu"`
	MaxCPU    *float64 `json:"maxcpu"`
	Mem       *float64 `json:"mem"`
	MaxMem    *float64 `json:"maxmem"`
	NetIn     *float64 `json:"netin"`
	NetOut    *float64 `json:"netout"`
	DiskRead  *float64 `json:"diskread"`
	DiskWrite *float64 `json:"diskwrite"`
}

// IPAddress represents a normalized IP address reported on a guest network interface.
type IPAddress struct {
	Address   string `json:"address"`
	Family    string `json:"family"`
	Prefix    int    `json:"prefix"`
	LinkLocal bool   `json:"link_local"`
}

// NetworkInterface represents a non-loopback network interface reported for a guest.
type NetworkInterface struct {
	Name string      `json:"name"`
	MAC  string      `json:"mac"`
	IPs  []IPAddress `json:"ips"`
}

// SnapshotInfo represents a snapshot entry returned by GET /nodes/{node}/{type}/{vmid}/snapshot.
type SnapshotInfo struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Parent      string `json:"parent"`
	SnapTime    int64  `json:"snaptime"`
	VMState     int    `json:"vmstate"`
}

// CreateSnapshotParams holds validated inputs for creating a guest snapshot.
type CreateSnapshotParams struct {
	Name        string
	Description string
	VMState     bool
}

// StorageInfo represents a storage entry returned by GET /nodes/{node}/storage.
type StorageInfo struct {
	Storage string `json:"storage"`
	Type    string `json:"type"`
	Content string `json:"content"`
	Avail   int64  `json:"avail"`
	Used    int64  `json:"used"`
	Total   int64  `json:"total"`
	Active  int    `json:"active"`
	Enabled int    `json:"enabled"`
}

// BackupContent represents a backup archive returned by GET /nodes/{node}/storage/{storage}/content.
type BackupContent struct {
	VolID     string `json:"volid"`
	Content   string `json:"content"`
	Format    string `json:"format"`
	Size      int64  `json:"size"`
	CTime     int64  `json:"ctime"`
	VMID      int    `json:"vmid"`
	Notes     string `json:"notes"`
	Protected int    `json:"protected"`
}

// BackupParams holds validated inputs for triggering a vzdump guest backup.
type BackupParams struct {
	VMID     int
	Storage  string
	Mode     BackupMode
	Compress BackupCompress
}

type parsedDiskEntry struct {
	rank  int
	index int
	spec  DiskSpec
}

type parsedNICEntry struct {
	index int
	spec  NICSpec
}

// ParseGuestConfig extracts only allowlisted, display-safe fields from a raw Proxmox
// guest /config map, stripping sensitive keys such as cipassword and sshkeys.
func ParseGuestConfig(guestType GuestType, raw map[string]any) GuestConfig {
	cfg := GuestConfig{
		Tags:  []string{},
		Disks: []DiskSpec{},
		NICs:  []NICSpec{},
	}
	if len(raw) == 0 {
		return cfg
	}

	if guestType == GuestLXC {
		cfg.Name = parseConfigString(raw["hostname"])
		if cfg.Name == "" {
			cfg.Name = parseConfigString(raw["name"])
		}
	} else {
		cfg.Name = parseConfigString(raw["name"])
		if cfg.Name == "" {
			cfg.Name = parseConfigString(raw["hostname"])
		}
	}

	cfg.Cores = parseConfigInt(raw["cores"])
	cfg.Sockets = parseConfigInt(raw["sockets"])
	cfg.CPUType = parseConfigString(raw["cpu"])
	cfg.MemoryMB = parseConfigInt64(raw["memory"])
	cfg.SwapMB = parseConfigInt64(raw["swap"])
	cfg.BalloonMB = parseConfigInt64(raw["balloon"])
	cfg.OSType = parseConfigString(raw["ostype"])
	cfg.Arch = parseConfigString(raw["arch"])
	cfg.BIOS = parseConfigString(raw["bios"])
	cfg.Machine = parseConfigString(raw["machine"])
	cfg.BootOrder = parseConfigString(raw["boot"])
	cfg.OnBoot = parseConfigBool(raw["onboot"])
	cfg.AgentEnabled = parseAgentEnabled(raw["agent"])
	cfg.Unprivileged = parseConfigBool(raw["unprivileged"])
	cfg.Features = parseConfigString(raw["features"])
	cfg.Description = parseConfigString(raw["description"])
	cfg.Tags = parseTagList(parseConfigString(raw["tags"]))
	cfg.Template = parseConfigBool(raw["template"])

	var disks []parsedDiskEntry
	var nics []parsedNICEntry

	for key, val := range raw {
		if rank, idx, ok := parseDiskKey(key); ok {
			if rawStr := parseConfigString(val); rawStr != "" {
				disks = append(disks, parsedDiskEntry{
					rank:  rank,
					index: idx,
					spec:  parseDiskSpec(key, rawStr),
				})
			}
			continue
		}
		if idx, ok := parseNICKey(key); ok {
			if rawStr := parseConfigString(val); rawStr != "" {
				nics = append(nics, parsedNICEntry{
					index: idx,
					spec:  parseNICSpec(key, rawStr),
				})
			}
		}
	}

	slices.SortFunc(disks, func(a, b parsedDiskEntry) int {
		if c := cmp.Compare(a.rank, b.rank); c != 0 {
			return c
		}
		if c := cmp.Compare(a.index, b.index); c != 0 {
			return c
		}
		return cmp.Compare(a.spec.ID, b.spec.ID)
	})
	for _, d := range disks {
		cfg.Disks = append(cfg.Disks, d.spec)
	}

	slices.SortFunc(nics, func(a, b parsedNICEntry) int {
		if c := cmp.Compare(a.index, b.index); c != 0 {
			return c
		}
		return cmp.Compare(a.spec.ID, b.spec.ID)
	})
	for _, n := range nics {
		cfg.NICs = append(cfg.NICs, n.spec)
	}

	return cfg
}

func parseConfigString(v any) string {
	s, ok := v.(string)
	if !ok {
		return ""
	}
	return strings.TrimSpace(s)
}

func parseConfigInt(v any) int {
	return int(parseConfigInt64(v))
}

func parseConfigInt64(v any) int64 {
	switch val := v.(type) {
	case int:
		return int64(val)
	case int64:
		return val
	case float64:
		return int64(val)
	case json.Number:
		if n, err := val.Int64(); err == nil {
			return n
		}
		if f, err := val.Float64(); err == nil {
			return int64(f)
		}
	case string:
		trimmed := strings.TrimSpace(val)
		if trimmed == "" {
			return 0
		}
		if n, err := strconv.ParseInt(trimmed, 10, 64); err == nil {
			return n
		}
		if f, err := strconv.ParseFloat(trimmed, 64); err == nil {
			return int64(f)
		}
	}
	return 0
}

func parseConfigBool(v any) bool {
	switch val := v.(type) {
	case bool:
		return val
	case int:
		return val != 0
	case int64:
		return val != 0
	case float64:
		return val != 0
	case json.Number:
		if n, err := val.Int64(); err == nil {
			return n != 0
		}
		if f, err := val.Float64(); err == nil {
			return f != 0
		}
	case string:
		switch strings.ToLower(strings.TrimSpace(val)) {
		case "1", "true", "yes", "on":
			return true
		}
	}
	return false
}

func parseAgentEnabled(v any) bool {
	if s, ok := v.(string); ok {
		parts := strings.Split(s, ",")
		for i, part := range parts {
			trimmed := strings.TrimSpace(part)
			if trimmed == "" {
				continue
			}
			if k, val, hasEq := strings.Cut(trimmed, "="); hasEq {
				if strings.EqualFold(strings.TrimSpace(k), "enabled") {
					return parseConfigBool(val)
				}
				continue
			}
			if i == 0 {
				return parseConfigBool(trimmed)
			}
		}
		return false
	}
	return parseConfigBool(v)
}

func parseTagList(raw string) []string {
	if raw == "" {
		return []string{}
	}
	parts := strings.Split(raw, ";")
	tags := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			tags = append(tags, trimmed)
		}
	}
	return tags
}

var diskKeyPrefixes = []struct {
	prefix string
	rank   int
}{
	{prefix: "efidisk", rank: 1},
	{prefix: "tpmstate", rank: 2},
	{prefix: "scsi", rank: 3},
	{prefix: "virtio", rank: 4},
	{prefix: "sata", rank: 5},
	{prefix: "ide", rank: 6},
	{prefix: "mp", rank: 7},
}

func parseDiskKey(key string) (rank int, index int, ok bool) {
	if key == "rootfs" {
		return 0, 0, true
	}
	for _, p := range diskKeyPrefixes {
		if strings.HasPrefix(key, p.prefix) {
			suffix := key[len(p.prefix):]
			if idx, valid := parseAllDigits(suffix); valid {
				return p.rank, idx, true
			}
			return 0, 0, false
		}
	}
	return 0, 0, false
}

func parseNICKey(key string) (int, bool) {
	if !strings.HasPrefix(key, "net") {
		return 0, false
	}
	return parseAllDigits(key[len("net"):])
}

func parseAllDigits(s string) (int, bool) {
	if len(s) == 0 {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if !isASCIIDigit(s[i]) {
			return 0, false
		}
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return 0, false
	}
	return n, true
}

func parseDiskSpec(id, raw string) DiskSpec {
	disk := DiskSpec{
		ID:  id,
		Raw: raw,
	}

	parts := strings.Split(raw, ",")
	for i, part := range parts {
		trimmed := strings.TrimSpace(part)
		if trimmed == "" {
			continue
		}
		k, v, hasEq := strings.Cut(trimmed, "=")
		if !hasEq {
			if i == 0 && disk.Spec == "" {
				disk.Spec = trimmed
			}
			continue
		}
		key := strings.ToLower(strings.TrimSpace(k))
		val := strings.TrimSpace(v)
		switch key {
		case "file", "volume":
			if disk.Spec == "" {
				disk.Spec = val
			}
		case "size":
			disk.Size = val
		case "mp":
			disk.MountPoint = val
		}
	}

	if disk.Spec != "" && !strings.HasPrefix(disk.Spec, "/") {
		if storage, _, hasColon := strings.Cut(disk.Spec, ":"); hasColon {
			disk.Storage = storage
		}
	}
	if id == "rootfs" && disk.MountPoint == "" {
		disk.MountPoint = "/"
	}

	return disk
}

func parseNICSpec(id, raw string) NICSpec {
	nic := NICSpec{
		ID:  id,
		Raw: raw,
	}

	for _, part := range strings.Split(raw, ",") {
		trimmed := strings.TrimSpace(part)
		if trimmed == "" {
			continue
		}
		k, v, hasEq := strings.Cut(trimmed, "=")
		if !hasEq {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(k))
		val := strings.TrimSpace(v)
		switch key {
		case "name":
			nic.Name = val
		case "bridge":
			nic.Bridge = val
		case "hwaddr", "macaddr":
			nic.MAC = val
		case "ip":
			nic.IP = val
		case "ip6":
			nic.IP6 = val
		case "tag":
			nic.VLAN = val
		case "firewall":
			nic.Firewall = parseConfigBool(val)
		case "model":
			nic.Model = val
		case "type":
			if nic.Model == "" {
				nic.Model = val
			}
		case "virtio", "e1000", "e1000e", "rtl8139", "vmxnet3", "ne2k_pci":
			nic.Model = key
			if nic.MAC == "" && val != "" {
				nic.MAC = val
			}
		default:
			if nic.Model == "" && looksLikeMAC(val) {
				nic.Model = key
				nic.MAC = val
			}
		}
	}

	return nic
}

func looksLikeMAC(s string) bool {
	if len(s) != 17 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if i%3 == 2 {
			if s[i] != ':' && s[i] != '-' {
				return false
			}
			continue
		}
		c := s[i]
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
		if !isHex {
			return false
		}
	}
	return true
}
