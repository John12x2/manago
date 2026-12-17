package proxmox

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"labdeck/internal/config"
)

const (
	defaultRequestTimeout   = 15 * time.Second
	defaultTaskPollInterval = 1 * time.Second
	maxResponseBytes        = 10 * 1024 * 1024
)

// Option configures optional settings on a Proxmox API Client.
type Option func(*clientConfig)

type clientConfig struct {
	timeout          time.Duration
	maxResponseBytes int64
	logger           *slog.Logger
}

// WithTimeout overrides the per-request HTTP timeout.
func WithTimeout(d time.Duration) Option {
	return func(c *clientConfig) {
		if d > 0 {
			c.timeout = d
		}
	}
}

// WithMaxResponseBytes overrides the maximum allowed upstream response body size in bytes.
func WithMaxResponseBytes(n int64) Option {
	return func(c *clientConfig) {
		if n > 0 {
			c.maxResponseBytes = n
		}
	}
}

// WithLogger sets the structured logger used by the Proxmox client.
func WithLogger(l *slog.Logger) Option {
	return func(c *clientConfig) {
		c.logger = l
	}
}

// Client communicates with the Proxmox VE REST API using token authentication.
type Client struct {
	baseURL          string
	tokenID          string
	tokenSecret      config.Secret
	readOnly         bool
	httpClient       *http.Client
	logger           *slog.Logger
	maxResponseBytes int64
}

// NewClient validates cfg and constructs a configured Proxmox VE API client.
func NewClient(cfg config.ProxmoxConfig, opts ...Option) (*Client, error) {
	rawURL := strings.TrimSpace(cfg.URL)
	if rawURL == "" {
		return nil, fmt.Errorf("%w: proxmox url must not be empty", ErrInvalidInput)
	}
	parsedURL, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid proxmox url: %v", ErrInvalidInput, err)
	}
	if (parsedURL.Scheme != "http" && parsedURL.Scheme != "https") || parsedURL.Host == "" {
		return nil, fmt.Errorf("%w: proxmox url must use http or https scheme with a non-empty host", ErrInvalidInput)
	}

	if strings.TrimSpace(cfg.TokenID) == "" {
		return nil, fmt.Errorf("%w: proxmox token_id must not be empty", ErrInvalidInput)
	}
	if strings.ContainsAny(cfg.TokenID, "\r\n") {
		return nil, fmt.Errorf("%w: proxmox token_id must not contain CR or LF", ErrInvalidInput)
	}

	secretRaw := cfg.TokenSecret.Raw()
	if strings.TrimSpace(secretRaw) == "" {
		return nil, fmt.Errorf("%w: proxmox token_secret must not be empty", ErrInvalidInput)
	}
	if strings.ContainsAny(secretRaw, "\r\n") {
		return nil, fmt.Errorf("%w: proxmox token_secret must not contain CR or LF", ErrInvalidInput)
	}

	cc := clientConfig{
		timeout:          defaultRequestTimeout,
		maxResponseBytes: maxResponseBytes,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cc)
		}
	}

	tlsCfg, err := buildTLSConfig(cfg.TLS, cc.logger)
	if err != nil {
		return nil, err
	}

	var tr *http.Transport
	if dt, ok := http.DefaultTransport.(*http.Transport); ok {
		tr = dt.Clone()
	} else {
		tr = &http.Transport{}
	}
	tr.TLSClientConfig = tlsCfg
	tr.ResponseHeaderTimeout = cc.timeout
	tr.IdleConnTimeout = 60 * time.Second

	httpClient := &http.Client{
		Timeout:   cc.timeout,
		Transport: tr,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return errors.New("redirects are disabled for proxmox API requests")
		},
	}

	return &Client{
		baseURL:          strings.TrimRight(rawURL, "/"),
		tokenID:          cfg.TokenID,
		tokenSecret:      cfg.TokenSecret,
		readOnly:         cfg.ReadOnly,
		httpClient:       httpClient,
		logger:           cc.logger,
		maxResponseBytes: cc.maxResponseBytes,
	}, nil
}

// BaseURL returns the sanitized Proxmox origin URL (scheme://host) without credentials, path, query, or fragment.
func (c *Client) BaseURL() string {
	if c == nil {
		return ""
	}
	return SanitizeOriginURL(c.baseURL)
}

// LogValue implements slog.LogValuer without exposing credentials.
func (c *Client) LogValue() slog.Value {
	if c == nil {
		return slog.Value{}
	}
	return slog.GroupValue(
		slog.String("base_url", c.baseURL),
		slog.Bool("read_only", c.readOnly),
	)
}

func (c *Client) doRead(ctx context.Context, endpointPath string, query url.Values, out any) error {
	return c.do(ctx, http.MethodGet, endpointPath, query, nil, out)
}

func (c *Client) doWrite(ctx context.Context, method, endpointPath string, form url.Values, out any) error {
	if c.readOnly {
		return ErrReadOnly
	}
	return c.do(ctx, method, endpointPath, nil, form, out)
}

func (c *Client) do(ctx context.Context, method, endpointPath string, query, form url.Values, out any) error {
	secret := c.tokenSecret.Raw()

	fullURL := c.baseURL + endpointPath
	if len(query) > 0 {
		fullURL += "?" + query.Encode()
	}

	var bodyReader io.Reader
	if form != nil {
		bodyReader = strings.NewReader(form.Encode())
	}

	req, err := http.NewRequestWithContext(ctx, method, fullURL, bodyReader)
	if err != nil {
		return sanitizeError(fmt.Errorf("%w: build request: %v", ErrInvalidInput, err), secret)
	}

	req.Header.Set("Authorization", "PVEAPIToken="+c.tokenID+"="+secret)
	req.Header.Set("Accept", "application/json")
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		if errors.Is(err, ErrTLS) || isTLSError(err) {
			return sanitizeError(fmt.Errorf("%w: %v", ErrTLS, err), secret)
		}
		if ctx.Err() != nil {
			return sanitizeError(err, secret)
		}
		return sanitizeError(fmt.Errorf("%w: %v", ErrUnreachable, err), secret)
	}
	defer func() {
		_ = resp.Body.Close()
	}()

	body, err := io.ReadAll(io.LimitReader(resp.Body, c.maxResponseBytes+1))
	if err != nil {
		return sanitizeError(fmt.Errorf("%w: read response body: %v", ErrUpstream, err), secret)
	}
	if int64(len(body)) > c.maxResponseBytes {
		return fmt.Errorf("%w: response exceeds max size", ErrUpstream)
	}

	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		switch resp.StatusCode {
		case http.StatusUnauthorized:
			return APIError{StatusCode: http.StatusUnauthorized, Sentinel: ErrUnauthorized, Message: "authentication failed"}
		case http.StatusForbidden:
			return APIError{StatusCode: http.StatusForbidden, Sentinel: ErrForbidden, Message: "insufficient permissions"}
		case http.StatusNotFound:
			return APIError{StatusCode: http.StatusNotFound, Sentinel: ErrNotFound, Message: "resource not found"}
		default:
			return APIError{
				StatusCode: resp.StatusCode,
				Sentinel:   ErrUpstream,
				Message:    fmt.Sprintf("proxmox API returned HTTP %d", resp.StatusCode),
			}
		}
	}

	if out != nil {
		if err := json.Unmarshal(body, out); err != nil {
			return sanitizeError(fmt.Errorf("%w: decode response: %v", ErrUpstream, err), secret)
		}
	}

	return nil
}

func isTLSError(err error) bool {
	var unknownAuth x509.UnknownAuthorityError
	var certInvalid x509.CertificateInvalidError
	var hostErr x509.HostnameError
	var recordErr tls.RecordHeaderError
	return errors.As(err, &unknownAuth) ||
		errors.As(err, &certInvalid) ||
		errors.As(err, &hostErr) ||
		errors.As(err, &recordErr)
}

// Version queries GET /api2/json/version for Proxmox VE version metadata.
func (c *Client) Version(ctx context.Context) (VersionInfo, error) {
	var env apiEnvelope[VersionInfo]
	if err := c.doRead(ctx, buildPath("version"), nil, &env); err != nil {
		return VersionInfo{}, err
	}
	return env.Data, nil
}

// ClusterResources queries GET /api2/json/cluster/resources for nodes, guests, and storage.
func (c *Client) ClusterResources(ctx context.Context) ([]Resource, error) {
	var env apiEnvelope[[]Resource]
	if err := c.doRead(ctx, buildPath("cluster", "resources"), nil, &env); err != nil {
		return nil, err
	}
	return env.Data, nil
}

// ClusterTasks queries GET /api2/json/cluster/tasks for recent and running cluster tasks.
func (c *Client) ClusterTasks(ctx context.Context) ([]ClusterTask, error) {
	var env apiEnvelope[[]ClusterTask]
	if err := c.doRead(ctx, buildPath("cluster", "tasks"), nil, &env); err != nil {
		return nil, err
	}
	return env.Data, nil
}

// GuestStatus queries GET /api2/json/nodes/{node}/{type}/{vmid}/status/current for a guest's status.
func (c *Client) GuestStatus(ctx context.Context, node string, guestType GuestType, vmid int) (GuestStatus, error) {
	if err := ValidateNode(node); err != nil {
		return GuestStatus{}, err
	}
	if err := ValidateGuestType(guestType); err != nil {
		return GuestStatus{}, err
	}
	if err := ValidateVMID(vmid); err != nil {
		return GuestStatus{}, err
	}

	path := buildPath("nodes", node, string(guestType), strconv.Itoa(vmid), "status", "current")
	var env apiEnvelope[GuestStatus]
	if err := c.doRead(ctx, path, nil, &env); err != nil {
		return GuestStatus{}, err
	}
	return env.Data, nil
}

// GuestConfig queries GET /api2/json/nodes/{node}/{type}/{vmid}/config and returns
// an allowlisted, display-safe GuestConfig with sensitive fields stripped.
func (c *Client) GuestConfig(ctx context.Context, node string, guestType GuestType, vmid int) (GuestConfig, error) {
	if err := ValidateNode(node); err != nil {
		return GuestConfig{}, err
	}
	if err := ValidateGuestType(guestType); err != nil {
		return GuestConfig{}, err
	}
	if err := ValidateVMID(vmid); err != nil {
		return GuestConfig{}, err
	}

	path := buildPath("nodes", node, string(guestType), strconv.Itoa(vmid), "config")
	var env apiEnvelope[map[string]any]
	if err := c.doRead(ctx, path, nil, &env); err != nil {
		return GuestConfig{}, err
	}
	return ParseGuestConfig(guestType, env.Data), nil
}

// GuestRRDData queries GET /api2/json/nodes/{node}/{type}/{vmid}/rrddata for guest
// performance time-series data over the validated timeframe.
func (c *Client) GuestRRDData(ctx context.Context, node string, guestType GuestType, vmid int, timeframe RRDTimeframe) ([]RRDPoint, error) {
	if err := ValidateNode(node); err != nil {
		return nil, err
	}
	if err := ValidateGuestType(guestType); err != nil {
		return nil, err
	}
	if err := ValidateVMID(vmid); err != nil {
		return nil, err
	}
	if err := ValidateRRDTimeframe(timeframe); err != nil {
		return nil, err
	}

	query := url.Values{}
	query.Set("timeframe", string(timeframe))
	query.Set("cf", "AVERAGE")

	path := buildPath("nodes", node, string(guestType), strconv.Itoa(vmid), "rrddata")
	var env apiEnvelope[[]RRDPoint]
	if err := c.doRead(ctx, path, query, &env); err != nil {
		return nil, err
	}
	if env.Data == nil {
		return []RRDPoint{}, nil
	}
	return env.Data, nil
}

type rawAgentInterfacesResult struct {
	Result []rawAgentInterface `json:"result"`
}

type rawAgentIPAddress struct {
	IPAddress     string `json:"ip-address"`
	IPAddressType string `json:"ip-address-type"`
	Prefix        int    `json:"prefix"`
}

type rawAgentInterface struct {
	Name            string              `json:"name"`
	HardwareAddress string              `json:"hardware-address"`
	IPAddresses     []rawAgentIPAddress `json:"ip-addresses"`
}

type rawLXCInterface struct {
	Name        string              `json:"name"`
	HWAddr      string              `json:"hwaddr"`
	Inet        string              `json:"inet"`
	Inet6       string              `json:"inet6"`
	IPAddresses []rawAgentIPAddress `json:"ip-addresses"`
}

// QEMUAgentInterfaces queries GET /api2/json/nodes/{node}/qemu/{vmid}/agent/network-get-interfaces
// and returns non-loopback interfaces with normalized IP metadata.
func (c *Client) QEMUAgentInterfaces(ctx context.Context, node string, vmid int) ([]NetworkInterface, error) {
	if err := ValidateNode(node); err != nil {
		return nil, err
	}
	if err := ValidateVMID(vmid); err != nil {
		return nil, err
	}

	path := buildPath("nodes", node, string(GuestQEMU), strconv.Itoa(vmid), "agent", "network-get-interfaces")
	var env apiEnvelope[rawAgentInterfacesResult]
	if err := c.doRead(ctx, path, nil, &env); err != nil {
		return nil, err
	}

	out := make([]NetworkInterface, 0, len(env.Data.Result))
	for _, rawIface := range env.Data.Result {
		name := strings.TrimSpace(rawIface.Name)
		if strings.EqualFold(name, "lo") {
			continue
		}
		iface := NetworkInterface{
			Name: name,
			MAC:  strings.TrimSpace(rawIface.HardwareAddress),
			IPs:  []IPAddress{},
		}
		seen := make(map[string]struct{})
		for _, rawIP := range rawIface.IPAddresses {
			addNormalizedIP(&iface.IPs, seen, rawIP.IPAddress, rawIP.IPAddressType, rawIP.Prefix)
		}
		out = append(out, iface)
	}
	return out, nil
}

// LXCInterfaces queries GET /api2/json/nodes/{node}/lxc/{vmid}/interfaces and returns
// non-loopback interfaces combining ip-addresses and inet/inet6 CIDR fields without duplicates.
func (c *Client) LXCInterfaces(ctx context.Context, node string, vmid int) ([]NetworkInterface, error) {
	if err := ValidateNode(node); err != nil {
		return nil, err
	}
	if err := ValidateVMID(vmid); err != nil {
		return nil, err
	}

	path := buildPath("nodes", node, string(GuestLXC), strconv.Itoa(vmid), "interfaces")
	var env apiEnvelope[[]rawLXCInterface]
	if err := c.doRead(ctx, path, nil, &env); err != nil {
		return nil, err
	}

	out := make([]NetworkInterface, 0, len(env.Data))
	for _, rawIface := range env.Data {
		name := strings.TrimSpace(rawIface.Name)
		if strings.EqualFold(name, "lo") {
			continue
		}
		iface := NetworkInterface{
			Name: name,
			MAC:  strings.TrimSpace(rawIface.HWAddr),
			IPs:  []IPAddress{},
		}
		seen := make(map[string]struct{})
		for _, rawIP := range rawIface.IPAddresses {
			addNormalizedIP(&iface.IPs, seen, rawIP.IPAddress, rawIP.IPAddressType, rawIP.Prefix)
		}
		addNormalizedCIDR(&iface.IPs, seen, rawIface.Inet)
		addNormalizedCIDR(&iface.IPs, seen, rawIface.Inet6)
		out = append(out, iface)
	}
	return out, nil
}

func addNormalizedCIDR(dst *[]IPAddress, seen map[string]struct{}, rawCIDR string) {
	trimmed := strings.TrimSpace(rawCIDR)
	if trimmed == "" {
		return
	}
	if pfx, err := netip.ParsePrefix(trimmed); err == nil {
		addr := pfx.Addr()
		if addr.IsLoopback() {
			return
		}
		family := "ipv4"
		if addr.Is6() {
			family = "ipv6"
		}
		addNormalizedIP(dst, seen, addr.String(), family, pfx.Bits())
		return
	}
	if addr, err := netip.ParseAddr(trimmed); err == nil {
		if addr.IsLoopback() {
			return
		}
		family := "ipv4"
		if addr.Is6() {
			family = "ipv6"
		}
		addNormalizedIP(dst, seen, addr.String(), family, addr.BitLen())
	}
}

func addNormalizedIP(dst *[]IPAddress, seen map[string]struct{}, rawIP, rawFamily string, prefix int) {
	trimmed := strings.TrimSpace(rawIP)
	if trimmed == "" {
		return
	}

	var (
		addrStr   string
		family    string
		linkLocal bool
	)

	if addr, err := netip.ParseAddr(trimmed); err == nil {
		if addr.IsLoopback() {
			return
		}
		addrStr = addr.String()
		if addr.Is4() {
			family = "ipv4"
		} else {
			family = "ipv6"
		}
		linkLocal = addr.IsLinkLocalUnicast() || strings.HasPrefix(strings.ToLower(addrStr), "fe80:")
	} else {
		if strings.HasPrefix(trimmed, "127.") || trimmed == "::1" {
			return
		}
		addrStr = trimmed
		family = strings.ToLower(strings.TrimSpace(rawFamily))
		if family != "ipv4" && family != "ipv6" {
			if strings.Contains(trimmed, ":") {
				family = "ipv6"
			} else {
				family = "ipv4"
			}
		}
		linkLocal = strings.HasPrefix(strings.ToLower(addrStr), "fe80:")
	}

	dedupKey := addrStr + "/" + strconv.Itoa(prefix)
	if _, exists := seen[dedupKey]; exists {
		return
	}
	seen[dedupKey] = struct{}{}

	*dst = append(*dst, IPAddress{
		Address:   addrStr,
		Family:    family,
		Prefix:    prefix,
		LinkLocal: linkLocal,
	})
}

// PowerAction triggers a guest power state transition via POST /api2/json/nodes/{node}/{type}/{vmid}/status/{action}
// and returns the upstream task UPID.
func (c *Client) PowerAction(ctx context.Context, node string, guestType GuestType, vmid int, action PowerAction) (string, error) {
	if err := ValidateNode(node); err != nil {
		return "", err
	}
	if err := ValidateGuestType(guestType); err != nil {
		return "", err
	}
	if err := ValidateVMID(vmid); err != nil {
		return "", err
	}
	if err := ValidatePowerAction(action); err != nil {
		return "", err
	}

	path := buildPath("nodes", node, string(guestType), strconv.Itoa(vmid), "status", string(action))
	var env apiEnvelope[string]
	if err := c.doWrite(ctx, http.MethodPost, path, nil, &env); err != nil {
		return "", err
	}
	return env.Data, nil
}

// TaskStatus queries GET /api2/json/nodes/{node}/tasks/{upid}/status for a task's current state.
func (c *Client) TaskStatus(ctx context.Context, node, upid string) (TaskStatus, error) {
	if err := ValidateNode(node); err != nil {
		return TaskStatus{}, err
	}
	if err := ValidateUPID(upid); err != nil {
		return TaskStatus{}, err
	}

	path := buildPath("nodes", node, "tasks", upid, "status")
	var env apiEnvelope[TaskStatus]
	if err := c.doRead(ctx, path, nil, &env); err != nil {
		return TaskStatus{}, err
	}
	return env.Data, nil
}

// TaskLog queries GET /api2/json/nodes/{node}/tasks/{upid}/log for task log lines.
func (c *Client) TaskLog(ctx context.Context, node, upid string, start, limit int) ([]TaskLogEntry, error) {
	if err := ValidateNode(node); err != nil {
		return nil, err
	}
	if err := ValidateUPID(upid); err != nil {
		return nil, err
	}
	if start < 0 {
		return nil, fmt.Errorf("%w: start must be >= 0", ErrInvalidInput)
	}
	if limit < 0 {
		return nil, fmt.Errorf("%w: limit must be >= 0", ErrInvalidInput)
	}

	query := url.Values{}
	if start > 0 {
		query.Set("start", strconv.Itoa(start))
	}
	if limit > 0 {
		query.Set("limit", strconv.Itoa(limit))
	}

	path := buildPath("nodes", node, "tasks", upid, "log")
	var env apiEnvelope[[]TaskLogEntry]
	if err := c.doRead(ctx, path, query, &env); err != nil {
		return nil, err
	}
	return env.Data, nil
}

// WaitTask polls TaskStatus until the task stops or ctx is canceled, returning ErrTaskFailed
// if the stopped task's exit status is not "OK".
func (c *Client) WaitTask(ctx context.Context, node, upid string, pollInterval time.Duration) (TaskStatus, error) {
	if err := ValidateNode(node); err != nil {
		return TaskStatus{}, err
	}
	if err := ValidateUPID(upid); err != nil {
		return TaskStatus{}, err
	}
	if pollInterval <= 0 {
		pollInterval = defaultTaskPollInterval
	}

	for {
		st, err := c.TaskStatus(ctx, node, upid)
		if err != nil {
			return TaskStatus{}, err
		}
		if st.Status == "stopped" {
			if st.ExitStatus != "OK" {
				return st, sanitizeError(fmt.Errorf("%w: %s", ErrTaskFailed, st.ExitStatus), c.tokenSecret.Raw())
			}
			return st, nil
		}
		if err := ctx.Err(); err != nil {
			return TaskStatus{}, err
		}

		timer := time.NewTimer(pollInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return TaskStatus{}, ctx.Err()
		case <-timer.C:
		}
	}
}

func validateGuestTarget(node string, guestType GuestType, vmid int) error {
	if err := ValidateNode(node); err != nil {
		return err
	}
	if err := ValidateGuestType(guestType); err != nil {
		return err
	}
	return ValidateVMID(vmid)
}

// Snapshots queries GET /api2/json/nodes/{node}/{type}/{vmid}/snapshot for a guest's snapshots.
func (c *Client) Snapshots(ctx context.Context, node string, guestType GuestType, vmid int) ([]SnapshotInfo, error) {
	if err := validateGuestTarget(node, guestType, vmid); err != nil {
		return nil, err
	}

	path := buildPath("nodes", node, string(guestType), strconv.Itoa(vmid), "snapshot")
	var env apiEnvelope[[]SnapshotInfo]
	if err := c.doRead(ctx, path, nil, &env); err != nil {
		return nil, err
	}
	if env.Data == nil {
		return []SnapshotInfo{}, nil
	}
	return env.Data, nil
}

// CreateSnapshot triggers snapshot creation via POST /api2/json/nodes/{node}/{type}/{vmid}/snapshot
// and returns the upstream task UPID.
func (c *Client) CreateSnapshot(ctx context.Context, node string, guestType GuestType, vmid int, params CreateSnapshotParams) (string, error) {
	if err := validateGuestTarget(node, guestType, vmid); err != nil {
		return "", err
	}
	if err := ValidateSnapshotName(params.Name); err != nil {
		return "", err
	}
	if err := ValidateSnapshotDescription(params.Description); err != nil {
		return "", err
	}

	form := url.Values{}
	form.Set("snapname", params.Name)
	if desc := strings.TrimSpace(params.Description); desc != "" {
		form.Set("description", desc)
	}
	if guestType == GuestQEMU && params.VMState {
		form.Set("vmstate", "1")
	}

	path := buildPath("nodes", node, string(guestType), strconv.Itoa(vmid), "snapshot")
	var env apiEnvelope[string]
	if err := c.doWrite(ctx, http.MethodPost, path, form, &env); err != nil {
		return "", err
	}
	return env.Data, nil
}

// RollbackSnapshot rolls back a guest to snapname via POST /api2/json/nodes/{node}/{type}/{vmid}/snapshot/{snapname}/rollback
// and returns the upstream task UPID.
func (c *Client) RollbackSnapshot(ctx context.Context, node string, guestType GuestType, vmid int, snapname string) (string, error) {
	if err := validateGuestTarget(node, guestType, vmid); err != nil {
		return "", err
	}
	if err := ValidateSnapshotName(snapname); err != nil {
		return "", err
	}

	path := buildPath("nodes", node, string(guestType), strconv.Itoa(vmid), "snapshot", snapname, "rollback")
	var env apiEnvelope[string]
	if err := c.doWrite(ctx, http.MethodPost, path, nil, &env); err != nil {
		return "", err
	}
	return env.Data, nil
}

// DeleteSnapshot deletes snapname via DELETE /api2/json/nodes/{node}/{type}/{vmid}/snapshot/{snapname}
// and returns the upstream task UPID.
func (c *Client) DeleteSnapshot(ctx context.Context, node string, guestType GuestType, vmid int, snapname string) (string, error) {
	if err := validateGuestTarget(node, guestType, vmid); err != nil {
		return "", err
	}
	if err := ValidateSnapshotName(snapname); err != nil {
		return "", err
	}

	path := buildPath("nodes", node, string(guestType), strconv.Itoa(vmid), "snapshot", snapname)
	var env apiEnvelope[string]
	if err := c.doWrite(ctx, http.MethodDelete, path, nil, &env); err != nil {
		return "", err
	}
	return env.Data, nil
}

// NodeBackupStorages queries GET /api2/json/nodes/{node}/storage?content=backup for backup-capable storages.
func (c *Client) NodeBackupStorages(ctx context.Context, node string) ([]StorageInfo, error) {
	if err := ValidateNode(node); err != nil {
		return nil, err
	}

	query := url.Values{}
	query.Set("content", "backup")

	path := buildPath("nodes", node, "storage")
	var env apiEnvelope[[]StorageInfo]
	if err := c.doRead(ctx, path, query, &env); err != nil {
		return nil, err
	}
	if env.Data == nil {
		return []StorageInfo{}, nil
	}
	return env.Data, nil
}

// StorageBackups queries GET /api2/json/nodes/{node}/storage/{storage}/content?content=backup&vmid={vmid}
// for backup archives belonging to vmid.
func (c *Client) StorageBackups(ctx context.Context, node, storage string, vmid int) ([]BackupContent, error) {
	if err := ValidateNode(node); err != nil {
		return nil, err
	}
	if err := ValidateStorageName(storage); err != nil {
		return nil, err
	}
	if err := ValidateVMID(vmid); err != nil {
		return nil, err
	}

	query := url.Values{}
	query.Set("content", "backup")
	query.Set("vmid", strconv.Itoa(vmid))

	path := buildPath("nodes", node, "storage", storage, "content")
	var env apiEnvelope[[]BackupContent]
	if err := c.doRead(ctx, path, query, &env); err != nil {
		return nil, err
	}
	if env.Data == nil {
		return []BackupContent{}, nil
	}
	return env.Data, nil
}

// CreateBackup triggers a vzdump backup via POST /api2/json/nodes/{node}/vzdump
// and returns the upstream task UPID.
func (c *Client) CreateBackup(ctx context.Context, node string, params BackupParams) (string, error) {
	if err := ValidateNode(node); err != nil {
		return "", err
	}
	if err := ValidateVMID(params.VMID); err != nil {
		return "", err
	}
	if err := ValidateStorageName(params.Storage); err != nil {
		return "", err
	}
	if err := ValidateBackupMode(params.Mode); err != nil {
		return "", err
	}
	if err := ValidateBackupCompress(params.Compress); err != nil {
		return "", err
	}

	compress := params.Compress
	if compress == "" {
		compress = BackupCompressZstd
	}

	form := url.Values{}
	form.Set("vmid", strconv.Itoa(params.VMID))
	form.Set("storage", params.Storage)
	form.Set("mode", string(params.Mode))
	form.Set("compress", string(compress))

	path := buildPath("nodes", node, "vzdump")
	var env apiEnvelope[string]
	if err := c.doWrite(ctx, http.MethodPost, path, form, &env); err != nil {
		return "", err
	}
	return env.Data, nil
}
