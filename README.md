<div align="center">
  <img src="web/public/logo.png" alt="Manago logo" width="96" height="96" />
  <h1>Manago</h1>
  <p><strong>Lightweight, single-binary Proxmox VE web manager for VMs and LXC containers.</strong></p>
</div>

Manago talks directly to the official Proxmox VE REST API from a compact Go backend (`net/http`, `chi/v5`, `yaml.v3`), fans out live cluster updates via Server-Sent Events (SSE), and embeds a fast Svelte 5 SPA into one binary with `go:embed`—with **no external database**.

---

## Features & Architecture

```text
Browser (Svelte SPA) <---HTTPS / SSE---> Manago (Single Go Binary) <---HTTPS / API Token---> Proxmox VE (:8006)
```

- **At-a-glance Dashboard:** Node CPU, RAM, and rootfs summary strip paired with searchable, filterable, sortable VM and LXC views (cards & table) updating live over `/api/events`.
- **Instant Power Control & Bulk Actions:** Start, graceful shutdown, reboot, and force stop on single or multi-selected guests with confirmation prompts on disruptive actions, optimistic UI state, and a global `proxmox.read_only` safety guard.
- **Guest Detail View (`/guests/{node}/{type}/{vmid}`):** Live status, QEMU Guest Agent / LXC IP addresses, SVG resource graphs (`hour` / `day`), hardware summary, snapshots (`create`, `rollback`, `delete`), backups (`vzdump` + archive list), and recent task logs.
- **Command Palette & Keyboard Navigation:** `Ctrl+K` / `Cmd+K` to jump to any guest or trigger actions (like `restart pihole` or `backups 100`), `/` to search, `g d` / `g s` / `g t` quick navigation, and `?` for shortcuts help.
- **Built-in Security:** Single-admin Argon2id authentication, `HttpOnly` + `SameSite=Strict` session cookies, `X-CSRF-Token` + `Origin` protection, IP-based login rate limiting with exponential backoff, audit logs, and zero Proxmox token exposure to the browser.
- **Zero-dependency Deployment:** One ~9.3 MB static binary, ~82 KB gzipped frontend assets, ~11 MB idle RAM, and ~30 MB peak RAM across 5 concurrent SSE clients.

---

## Security & Network Notice

> **Important:** Manago is designed for **LAN or VPN access only** (such as WireGuard or Tailscale). It is **not** intended for direct exposure to the public internet.
>
> - If accessed outside a trusted LAN, deploy Manago behind a TLS-terminating reverse proxy ([Caddy / Nginx templates](#reverse-proxy-setup)) or configure `server.tls_cert` and `server.tls_key`.
> - Never commit `config.yaml`, `.env`, or `.env.*` (all ignored in `.gitignore`). Keep `config.yaml` file permissions at `0600`.
> - Start with `proxmox.read_only: true` and a `PVEAuditor` Proxmox API token while verifying connectivity and read permissions.

---

## Proxmox VE Setup

### 1. Create a Dedicated User & API Token

In the Proxmox VE web UI (**Datacenter → Permissions**) or on the PVE shell via `pveum`:

```sh
# 1. Create a dedicated user
pveum user add labdeck@pve --comment "Manago API user"

# 2. Create an API token with Privilege Separation enabled (privsep=1)
pveum user token add labdeck@pve manago --privsep 1
```

Save the returned token secret immediately—Proxmox VE displays it once.

### 2. Assign Least-Privilege Roles

Because Privilege Separation enforces the intersection of user and token permissions, grant the role on `/` (or specific pools/guests) to **both** the user and the token:

| Mode | Recommended Roles | Capabilities |
| --- | --- | --- |
| **Read-only monitoring** (`proxmox.read_only: true`) | `PVEAuditor` | View nodes, guests, RRD graphs, snapshots, backups, and task logs. (For VM guest-agent IPs, ensure `VM.Audit` / `VM.Monitor` are included.) |
| **Full management** (`proxmox.read_only: false`) | `PVEVMUser` + `PVEVMAdmin` | Read-only monitoring plus power actions (`start`, `shutdown`, `stop`, `reboot`), snapshots, and backups. |

Example (`PVEAuditor` for read-only):

```sh
pveum aclmod / -user labdeck@pve -role PVEAuditor
pveum aclmod / -token 'labdeck@pve!manago' -role PVEAuditor
```

### 3. Pin the Proxmox SHA-256 TLS Fingerprint

For Proxmox VE's default self-signed certificate, retrieve and pin its SHA-256 fingerprint in `proxmox.tls.cert_fingerprint`:

```sh
openssl s_client -connect <proxmox-host>:8006 </dev/null 2>/dev/null \
  | openssl x509 -noout -fingerprint -sha256
```

Alternatively, supply a custom CA PEM bundle via `proxmox.tls.ca_cert_path`.

---

## Installation & Quick Start

### Option A: Linux / LXC with `systemd` (`deploy/install.sh`)

```sh
# 1. Build the static binary (Go 1.27+ / GOTOOLCHAIN=auto, Node.js 22+, pnpm 12+)
pnpm --dir web install --frozen-lockfile
pnpm --dir web run build
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o manago ./cmd/labdeck

# 2. Install system user, binary, hardened systemd unit, and 0600 config template
sudo ./deploy/install.sh --binary ./manago

# 3. Generate your admin Argon2id password hash
/usr/local/bin/labdeck hash-password

# 4. Edit /etc/labdeck/config.yaml with proxmox.url, token_id, token_secret,
#    cert_fingerprint (or ca_cert_path), and auth.password_hash

# 5. Run the read-only Proxmox connection smoke test
sudo -u labdeck /usr/local/bin/labdeck -config /etc/labdeck/config.yaml -smoke-test

# 6. Enable and start the service
sudo systemctl enable --now labdeck
sudo systemctl status labdeck
```

### Option B: Docker (`deploy/Dockerfile`)

```sh
# Build the multi-stage distroless non-root image
docker build -f deploy/Dockerfile -t manago:latest .

# Generate an Argon2id password hash
docker run --rm -i manago:latest hash-password

# Run with a read-only config.yaml mount (127.0.0.1 bind recommended behind a reverse proxy)
docker run -d \
  --name manago \
  --restart unless-stopped \
  -p 127.0.0.1:8080:8080 \
  -v /path/to/config.yaml:/etc/labdeck/config.yaml:ro \
  manago:latest -config /etc/labdeck/config.yaml
```

> **Tip:** Argon2id hashes begin with `$argon2id$...`. When passing `LABDECK_AUTH_PASSWORD_HASH` via shell or Compose, single-quote it (or double `$$` in Compose) so `$argon2id` is not expanded.

### Option C: Build from Source & Local Safe Testing (`cmd/mockpve`)

You can test every Manago feature locally—including power controls, snapshots, backups, login rate limiting, and connection diagnostics—against the built-in mock Proxmox VE 9.3.1 server (`cmd/mockpve`) without touching a live cluster:

```sh
# Terminal 1: start ephemeral TLS mock Proxmox VE on 127.0.0.1:18006
go run ./cmd/mockpve

# Terminal 2: build Manago, set a throwaway test password hash, and export the mockpve env vars printed in Terminal 1
pnpm --dir web install --frozen-lockfile
pnpm --dir web run build
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o manago ./cmd/labdeck

export LABDECK_AUTH_PASSWORD_HASH="$(printf '%s\n' '<your-local-test-password>' | ./manago hash-password)"
./manago
```

*(Note: on Windows, build `manago.exe` via `go build -trimpath -ldflags="-s -w" -o manago.exe ./cmd/labdeck` or run `.\scripts\check-budget.ps1`.)*

---

## Configuration Reference

Manago resolves settings in order of precedence:
1. Built-in safe defaults (`insecure_skip_verify: false`)
2. YAML file from `-config <path>`, `LABDECK_CONFIG`, or `./config.yaml` (if present)
3. `LABDECK_*` environment variable overrides

### Annotated `config.yaml` ([config.example.yaml](config.example.yaml))

```yaml
server:
  listen: ":8080"             # Bind address ("127.0.0.1:8080" behind a reverse proxy)
  tls_cert: ""                # Optional server TLS certificate PEM path
  tls_key: ""                 # Optional server TLS private key PEM path

proxmox:
  url: "https://pve.local:8006"
  token_id: "labdeck@pve!manago"
  # Keep config.yaml permissions at 0600, or set LABDECK_PROXMOX_TOKEN_SECRET.
  token_secret: ""
  read_only: true             # Blocks all write actions (403 + client guard) when true
  poll_interval: "5s"         # Upstream Proxmox polling interval (minimum: 2s)
  tls:
    insecure_skip_verify: false  # Explicit opt-in only; logs a warning when enabled
    cert_fingerprint: ""         # SHA-256 leaf fingerprint (recommended for self-signed PVE)
    ca_cert_path: ""             # Optional custom CA PEM bundle (max 1 MiB)

log:
  level: "info"               # debug | info | warn | error

auth:
  username: "admin"           # Local web UI username (max 64 chars, no whitespace)
  # Generate with `manago hash-password` (or set LABDECK_AUTH_PASSWORD_HASH).
  password_hash: ""           # Required to start the HTTP server
  session_idle_timeout: "24h" # Minimum: 1m
  session_max_lifetime: "168h" # Maximum: 720h (30d); must be >= session_idle_timeout
  # Automatically enabled when server.tls_cert and server.tls_key are configured.
  secure_cookie: false        # Set true when terminating TLS at a reverse proxy
  trust_proxy: false          # Set true only behind a trusted reverse proxy
```

### Environment Variables

| Variable | Config Field | Default | Notes |
| --- | --- | --- | --- |
| `LABDECK_CONFIG` | `-config` fallback | `config.yaml` | Explicit path to YAML config (fails if missing). |
| `LABDECK_LISTEN` | `server.listen` | `:8080` | HTTP/HTTPS listen address. |
| `LABDECK_TLS_CERT` | `server.tls_cert` | `""` | Must be paired with `LABDECK_TLS_KEY`. |
| `LABDECK_TLS_KEY` | `server.tls_key` | `""` | Must be paired with `LABDECK_TLS_CERT`. |
| `LABDECK_PROXMOX_URL` | `proxmox.url` | `""` | `http` or `https` base URL. |
| `LABDECK_PROXMOX_TOKEN_ID` | `proxmox.token_id` | `""` | Format: `user@realm!tokenname`. |
| `LABDECK_PROXMOX_TOKEN_SECRET` | `proxmox.token_secret` | `""` | Never logged or returned by API. |
| `LABDECK_PROXMOX_READ_ONLY` | `proxmox.read_only` | `false` (`true` in example) | Boolean (`true`/`false`). |
| `LABDECK_PROXMOX_POLL_INTERVAL` | `proxmox.poll_interval` | `5s` | Go duration; minimum `2s`. |
| `LABDECK_PROXMOX_TLS_INSECURE_SKIP_VERIFY` | `proxmox.tls.insecure_skip_verify` | `false` | Cannot combine with `cert_fingerprint`. |
| `LABDECK_PROXMOX_TLS_CERT_FINGERPRINT` | `proxmox.tls.cert_fingerprint` | `""` | SHA-256 hex (colons/spaces allowed). |
| `LABDECK_PROXMOX_TLS_CA_CERT_PATH` | `proxmox.tls.ca_cert_path` | `""` | Path to PEM CA bundle. |
| `LABDECK_AUTH_USERNAME` | `auth.username` | `admin` | Local admin username. |
| `LABDECK_AUTH_PASSWORD_HASH` | `auth.password_hash` | `""` | Argon2id PHC hash; required to start server. |
| `LABDECK_AUTH_SESSION_IDLE_TIMEOUT` | `auth.session_idle_timeout` | `24h` | Minimum `1m`. |
| `LABDECK_AUTH_SESSION_MAX_LIFETIME` | `auth.session_max_lifetime` | `168h` | Max `720h`, `>= session_idle_timeout`. |
| `LABDECK_AUTH_SECURE_COOKIE` | `auth.secure_cookie` | `false` | Forced `true` when direct TLS is enabled. |
| `LABDECK_AUTH_TRUST_PROXY` | `auth.trust_proxy` | `false` | Honors `X-Real-IP`, `X-Forwarded-For`, and `X-Forwarded-Host`. |
| `LABDECK_LOG_LEVEL` | `log.level` | `info` | `debug`, `info`, `warn`, or `error`. |

### CLI Flags & Subcommands

- `-config <path>` — Load YAML configuration from `<path>`
- `-version` — Print version and exit
- `-smoke-test` — Connect read-only to Proxmox, print version + node/guest table, and exit
- `hash-password` — Prompt securely (or read one line from piped stdin) for a 10–128 byte password and print an Argon2id PHC hash

---

## Reverse Proxy Setup

Ready-to-use templates live in [`deploy/Caddyfile.example`](deploy/Caddyfile.example) and [`deploy/nginx.conf.example`](deploy/nginx.conf.example):

1. Set `server.listen: "127.0.0.1:8080"`.
2. Set `auth.trust_proxy: true` and `auth.secure_cookie: true`.
3. Disable response buffering so Server-Sent Events (`/api/events`) stream in real time:
   - **Caddy:** `flush_interval -1`
   - **Nginx:** `proxy_http_version 1.1;`, `proxy_set_header Connection "";`, `proxy_buffering off;`, `proxy_cache off;`, and `proxy_read_timeout 3600s;`

---

## Keyboard Shortcuts

| Shortcut | Action |
| --- | --- |
| `Ctrl+K` / `Cmd+K` | Open Command Palette (jump to guests, trigger power actions, switch views/themes) |
| `/` | Focus guest search on Dashboard |
| `g` then `d` | Go to Dashboard |
| `g` then `s` | Go to Settings & Connection Diagnostics |
| `g` then `t` | Open Recent Tasks drawer |
| `?` | Show Keyboard Shortcuts dialog |
| `Esc` | Close active dialog, palette, menu, drawer, or clear chart focus |
| `ArrowLeft` / `ArrowRight`, `Home` / `End` | Step through RRD telemetry samples when a chart is focused |

---

## Troubleshooting

- **`authentication password_hash is not configured` at startup:** Run `hash-password` and place the generated `$argon2id$...` hash in `config.yaml` (`auth.password_hash`) or `LABDECK_AUTH_PASSWORD_HASH`.
- **`unreachable` in Settings → Test connection:** Verify `proxmox.url` uses `https://<host>:8006`, port `8006` is reachable from the Manago host, and `-smoke-test` succeeds.
- **`tls_error`:** Update `proxmox.tls.cert_fingerprint` to match your node's SHA-256 certificate fingerprint (or configure `ca_cert_path`).
- **`bad_token` / `insufficient_permission`:** With API token Privilege Separation enabled, assign roles (`PVEAuditor` or `PVEVMUser` + `PVEVMAdmin`) to **both** the Proxmox user and the API token.
- **Missing VM IP addresses:** Install and enable `qemu-guest-agent` inside the VM and grant `VM.Audit` / `VM.Monitor`.
- **`403 CSRF validation failed` or stalled SSE behind a reverse proxy:** Confirm proxy buffering is disabled, `Host` / `X-Forwarded-*` headers are forwarded, and `auth.trust_proxy: true` is enabled.

---

## Development & Contributing

```sh
# Frontend unit tests, Svelte/TS check, and build
pnpm --dir web run test
pnpm --dir web run check
pnpm --dir web run build

# Backend tests (with race detector) and vet
go vet ./...
go test -race -count=1 ./...
```

Pull requests that preserve the single-binary, zero-database architecture and pass CI security/budget checks (`golangci-lint`, `gosec`, `gitleaks`, `govulncheck`, and PRD resource limits) are welcome.
