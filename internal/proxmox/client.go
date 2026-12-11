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
