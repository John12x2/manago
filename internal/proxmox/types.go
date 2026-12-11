package proxmox

import "strings"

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
