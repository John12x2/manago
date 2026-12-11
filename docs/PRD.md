# PRD: Lightweight Proxmox Web Manager (working title: LabDeck)

**Version:** 0.1 (draft) | **Owner:** Home lab admin | **Build tool:** Antigravity (agent-driven development)

## 1. Summary

LabDeck is a small, fast web app for managing the VMs and LXC containers on a home lab Proxmox VE host. It talks to the official Proxmox VE REST API and presents a clean, opinionated interface for the 90% of daily tasks (see what is running, start/stop/reboot, snapshot, back up, check resource usage), without the density of the built-in Proxmox GUI. It must run comfortably inside a tiny LXC or directly on the host using **well under 1 GB of RAM** (target: under 64 MB idle).

LabDeck does **not** replace the Proxmox GUI. Deep configuration (storage, networking, firewall, clustering) stays there, and LabDeck links out to it when needed.

## 2. Problem and Goals

### Problem

The built-in Proxmox GUI is powerful but dense. For everyday home lab tasks it takes too many clicks, is hard to use on a phone, and gives no at-a-glance overview.

### Goals

1. **Simple:** common actions reachable in 1 to 2 clicks from the dashboard.
2. **Lightweight:** single small binary, no database server, minimal RAM and CPU.
3. **Good UX:** responsive, fast, dark/light themes, keyboard friendly, mobile usable.
4. **Safe:** least-privilege Proxmox credentials, confirmation on destructive actions, no secrets in the browser.
5. **Easy to deploy:** one binary plus one config file, installable in under 5 minutes.

### Non-goals (v1)

- Replacing the Proxmox GUI for storage, network, firewall, HA, or cluster administration.
- Multi-user RBAC, multi-tenant use, or public internet exposure.
- Creating VMs from scratch with full hardware configuration (LXC quick-create may come in v2).
- Managing Proxmox Backup Server.

## 3. Target User

A single home lab owner running one Proxmox VE node (possibly a small cluster later), comfortable with Linux, who wants a pleasant daily-driver dashboard on desktop and phone.

## 4. User Stories

- As a user, I open the dashboard and instantly see which guests are running, stopped, or unhealthy, plus node CPU/RAM/disk usage.
- As a user, I search or filter guests by name, VMID, type (VM/LXC), status, or tag.
- As a user, I start, shut down, reboot, or force stop a guest with one click and see the result as a live task status.
- As a user, I select several guests and start/stop them together.
- As a user, I open a guest and see its IP addresses, uptime, resource graphs, and recent tasks.
- As a user, I create, roll back, and delete snapshots.
- As a user, I trigger a backup now and see its progress and result.
- As a user, I get a clear error message if Proxmox is unreachable or my token lacks permission.
- As a user, I can jump to the native Proxmox GUI page for any guest with one click.

## 5. Scope

### MVP (v1.0)

| Area | Features |
| --- | --- |
| Dashboard | Node summary (CPU, RAM, disk, uptime); guest list with status, type, CPU, RAM, uptime, IP; card and table views |
| Search and filter | Text search, filter by type, status, tag; sort by name, VMID, CPU, RAM |
| Power actions | Start, shutdown (graceful), reboot, stop (force), with confirm on stop/reset |
| Bulk actions | Multi-select start, shutdown, reboot |
| Guest detail | Config summary (cores, RAM, disks, NICs, OS type), live stats, resource graphs (1h/day), IPs |
| Snapshots | List, create (name + description), rollback, delete |
| Backups | Trigger vzdump now to a selected storage; list existing backups per guest |
| Tasks | Live task tracking with status and log viewer; global recent-tasks drawer |
| App auth | Local login for LabDeck itself (see Section 8) |
| Settings | Proxmox host URL, API token, TLS handling, refresh interval, theme |
| Deep links | "Open in Proxmox" button on every guest |

### v1.1

- Browser console: noVNC for VMs and xterm.js for LXC (via vncproxy/termproxy WebSockets).
- Tag editing, guest notes.
- Notifications (browser push or webhook) when a guest goes down unexpectedly.

### v2

- LXC quick-create from a template with sensible defaults.
- VM clone from template.
- Multi-node and cluster support, login via Proxmox credentials (per-user permissions).
- Scheduled actions (for example, nightly snapshot or start/stop windows).

## 6. UX Requirements

### Principles

1. **Glanceable:** status is visible without clicking. Color is never the only status indicator (also use icon and label).
2. **Few clicks:** primary actions live on the card/row; secondary actions in a kebab menu.
3. **Forgiving:** confirm destructive actions; show undo-style feedback where possible.
4. **Fast:** UI updates optimistically and reconciles with real state.
5. **Calm:** minimal chrome, generous spacing, one accent color.

### Specific requirements

- Responsive layout: usable at 360 px width and up; actions are touch-sized (44 px minimum).
- Dark and light themes, following the system setting by default.
- Command palette (Ctrl/Cmd + K): jump to a guest, run an action ("restart pihole").
- Keyboard shortcuts: `/` focus search, `g d` dashboard, `?` shortcut help.
- Toasts for action results with a link to the task log; inline error states with a retry button.
- Skeleton loaders instead of spinners on first load; empty states with guidance.
- Destructive actions (force stop, delete snapshot, rollback) require a confirmation dialog naming the guest and action.
- Accessibility: WCAG AA contrast, visible focus rings, ARIA labels on icon buttons, screen-reader friendly status text.
- Status model: `running`, `stopped`, `paused`, `unknown`, plus a transient `starting`/`stopping` state while a task is in flight.

### Screens

1. **Login**
2. **Dashboard:** node summary strip, filter bar, guest grid/table, bulk action bar
3. **Guest detail:** header (name, VMID, status, primary actions), tabs for Overview, Snapshots, Backups, Tasks
4. **Tasks drawer:** global recent activity with live status
5. **Settings:** connection test, appearance, refresh rate

## 7. Technical Requirements

### 7.1 Recommended stack

Chosen for minimal memory footprint and a single-file deployment.

- **Backend:** Go (standard library `net/http`, plus a small router such as `chi`). Compiles to one static binary; typical idle RSS is 15 to 40 MB.
- **Frontend:** Svelte (via Vite, static build) or Preact. Compile to static assets and embed them in the Go binary using `go:embed`. Target under 150 KB gzipped JS. Plain CSS or a tiny utility layer; avoid heavy UI frameworks.
- **Storage:** none beyond a config file (`config.yaml`) and optional in-memory cache. No external database.
- **Realtime:** the backend polls Proxmox on an interval and pushes updates to browsers via **Server-Sent Events (SSE)**. One upstream poll serves all connected clients.
- **Packaging:** static binary + systemd unit. Optional tiny Docker image (`scratch` or distroless base).

Node/Express or Python would also work but cost noticeably more RAM; they are acceptable fallbacks only if the Go path blocks development.

### 7.2 Architecture

```
Browser (SPA) <--HTTPS/SSE--> LabDeck backend <--HTTPS (API token)--> Proxmox VE API (:8006)
```

- The browser never talks to Proxmox directly and never sees the Proxmox token.
- The backend exposes a small JSON API (`/api/...`) and an SSE stream (`/api/events`).
- Backend responsibilities: authenticate the user, proxy and normalize Proxmox calls, cache the resource list, track tasks, and enforce CSRF/session rules.

### 7.3 Proxmox API mapping

Authentication header: `Authorization: PVEAPIToken=USER@REALM!TOKENID=SECRET`

| Need | Proxmox endpoint |
| --- | --- |
| Guests + node stats (one call) | `GET /api2/json/cluster/resources` |
| Guest status | `GET /nodes/{node}/{qemu\|lxc}/{vmid}/status/current` |
| Guest config | `GET /nodes/{node}/{qemu\|lxc}/{vmid}/config` |
| Power actions | `POST /nodes/{node}/{qemu\|lxc}/{vmid}/status/{start\|shutdown\|stop\|reboot}` |
| Graph data | `GET /nodes/{node}/{type}/{vmid}/rrddata?timeframe=hour` |
| Snapshots | `GET/POST /nodes/{node}/{type}/{vmid}/snapshot`, `POST .../snapshot/{name}/rollback`, `DELETE .../snapshot/{name}` |
| Backup now | `POST /nodes/{node}/vzdump` (params: `vmid`, `storage`, `mode`) |
| Backup list | `GET /nodes/{node}/storage/{storage}/content?content=backup&vmid={vmid}` |
| IP addresses | VM: `.../qemu/{vmid}/agent/network-get-interfaces` (needs guest agent); LXC: `.../lxc/{vmid}/interfaces` |
| Task status and log | `GET /nodes/{node}/tasks/{upid}/status`, `GET .../tasks/{upid}/log` |
| Console (v1.1) | `POST .../vncproxy` / `termproxy`, then WebSocket `vncwebsocket` |

The agent should confirm exact parameters against the Proxmox VE API viewer (`https://<host>:8006/pve-docs/api-viewer/`) rather than rely on this table alone, since endpoint details vary by PVE version.

### 7.4 Resource budget

| Metric | Target | Hard limit |
| --- | --- | --- |
| Idle RAM (RSS) | under 50 MB | under 128 MB |
| Peak RAM (5 clients) | under 100 MB | under 256 MB |
| Binary size | under 20 MB | under 40 MB |
| Frontend bundle (gzip) | under 150 KB | under 300 KB |
| Cold start | under 1 s | under 3 s |
| Idle CPU | under 1% | under 3% |
| Dashboard first paint (LAN) | under 1 s | under 2 s |
| Upstream polling | 1 call per interval, default 5 s | configurable, min 2 s |

### 7.5 Deployment

- Primary: run as a systemd service inside a small unprivileged LXC (for example 1 vCPU, 128 to 256 MB RAM), or directly on the PVE host.
- Config via `config.yaml` and environment variable overrides.
- Listens on a configurable port (default 8080), HTTP by default for LAN, optional TLS cert/key paths, and documented reverse-proxy setup (Caddy/Nginx).
- Provide an install script or documented steps, plus an example systemd unit and a Dockerfile.

## 8. Security Requirements

1. **Least privilege:** document creating a dedicated Proxmox user and API token with privilege separation, granted only the roles needed (for example `PVEVMUser` plus `PVEVMAdmin` on required paths, and `PVEAuditor` for read-only mode). Provide a **read-only mode** setting that disables all write endpoints.
2. **Secret handling:** Proxmox token lives only in the server config (file mode `600`), is never logged, and is never sent to the browser.
3. **App authentication (MVP):** single admin account with an Argon2id (or bcrypt) password hash in config; HttpOnly, SameSite=Strict session cookie; login rate limiting; CSRF protection on all state-changing requests.
4. **TLS to Proxmox:** support a pinned certificate fingerprint (recommended) or a CA bundle; "skip verify" allowed only as an explicit opt-in with a visible warning.
5. **Not for public exposure:** README must state that LabDeck is intended for LAN or VPN access (for example WireGuard/Tailscale) and should sit behind a reverse proxy with TLS if exposed beyond the LAN.
6. **Input validation:** validate VMIDs, node names, and snapshot names server-side; never pass raw user strings into upstream paths.
7. **Audit log:** log who triggered which action and when (to stdout, journald-friendly).

## 9. Functional Requirements and Acceptance Criteria

**FR-1 Dashboard**

- Lists all VMs and LXCs from the Proxmox node(s) with name, VMID, type, status, CPU %, memory used/total, uptime.
- *Accept:* with 30 guests, the dashboard renders under 1 s on LAN and updates statuses within one polling interval of a change.

**FR-2 Search/filter/sort**

- *Accept:* typing filters results client-side with no network call; filters combine; state persists in the URL query string.

**FR-3 Power actions**

- *Accept:* clicking Start on a stopped guest shows a transient "starting" state, a toast with the task link, and the final status within the next poll after the task completes. Failures show the Proxmox error message.

**FR-4 Bulk actions**

- *Accept:* selecting N guests and choosing an action runs tasks, reports per-guest success or failure, and never blocks the UI.

**FR-5 Guest detail**

- *Accept:* shows config summary and graphs; IPs appear for LXC always and for VMs when the guest agent is available, otherwise a hint explains how to enable it.

**FR-6 Snapshots**

- *Accept:* create, rollback (with confirm), and delete work for VMs and LXCs; the list refreshes after task completion.

**FR-7 Backups**

- *Accept:* "Back up now" lets the user choose storage and mode (snapshot/suspend/stop), shows task progress, and the new backup appears in the list.

**FR-8 Tasks**

- *Accept:* any action started from LabDeck is trackable until completion, with a viewable log; tasks started elsewhere in Proxmox also appear in the recent list.

**FR-9 Auth and settings**

- *Accept:* unauthenticated requests to `/api/*` return 401; the settings page can test the Proxmox connection and report specific errors (unreachable, bad token, TLS failure, insufficient permission).

**FR-10 Error handling**

- *Accept:* if Proxmox is unreachable, the UI shows a persistent banner with the last successful update time and keeps the last known data visible.

## 10. Non-Functional Requirements

- **Performance:** meet the resource budget in 7.4. No client-side polling loops; use the SSE stream.
- **Reliability:** backend recovers automatically from Proxmox restarts and network drops with exponential backoff.
- **Compatibility:** Proxmox VE 8.x and 9.x; latest two versions of Chrome, Firefox, Safari, and Edge; iOS and Android browsers.
- **Maintainability:** clear module boundaries (`proxmox` client, `api` handlers, `auth`, `events`, `web`), unit tests for the Proxmox client with recorded fixtures, and a CI workflow that builds and tests.
- **Observability:** structured logs, a `/healthz` endpoint, optional `/metrics` (off by default).
- **Documentation:** README with install, Proxmox token setup, config reference, and troubleshooting.

## 11. Suggested Project Structure

```
labdeck/
  cmd/labdeck/main.go
  internal/
    proxmox/      # API client, types, task polling
    api/          # HTTP handlers, middleware, SSE
    auth/         # sessions, password hashing, CSRF
    config/       # config loading and validation
  web/            # Svelte/Preact app (built to web/dist, embedded)
  deploy/         # systemd unit, Dockerfile, install script
  docs/
  AGENTS.md       # rules and context for the coding agent
  README.md
```

## 12. Milestones (build order for Antigravity)

Each milestone should be a separate agent task with its own plan, implementation, and verification.

| # | Milestone | Deliverables | Done when |
| --- | --- | --- | --- |
| M0 | Scaffold | Repo, Go module, frontend app, `go:embed` wiring, config loader, `/healthz`, CI | Single binary serves a placeholder page |
| M1 | Proxmox client | Token auth, TLS options, `cluster/resources`, status, power actions, task polling, fixtures + tests | Tests pass; CLI smoke test lists guests from a real node |
| M2 | Dashboard (read-only) | SSE stream, dashboard UI, search/filter/sort, node summary, themes | FR-1, FR-2 met |
| M3 | Power control + tasks | Single and bulk actions, confirmations, toasts, tasks drawer + logs | FR-3, FR-4, FR-8 met |
| M4 | Guest detail | Config, IPs, graphs, deep links | FR-5 met |
| M5 | Snapshots + backups | Full snapshot and backup flows | FR-6, FR-7 met |
| M6 | Auth + security hardening | Login, sessions, CSRF, rate limit, read-only mode, audit log | FR-9 met; security checklist passed |
| M7 | Polish + release | Command palette, shortcuts, accessibility pass, mobile pass, docs, install script, Docker image | Resource budget verified; README complete |

## 13. Testing and Verification

- **Unit:** Proxmox client against recorded JSON fixtures; auth and validation logic.
- **Integration:** optional test run against a real or nested PVE instance, gated by env vars (never run in CI by default).
- **UI:** component tests plus a small Playwright suite for login, dashboard, and a power action against a mock Proxmox server.
- **Performance:** a script that records idle and peak RSS and bundle size, failing the build if hard limits are exceeded.
- **Accessibility:** automated axe checks plus manual keyboard-only walkthrough.

## 14. Risks and Open Questions

| Risk / Question | Mitigation or default decision |
| --- | --- |
| Guest agent not installed, so no VM IPs | Show a helper hint; IPs optional |
| Proxmox API changes between versions | Test against 8.x and 9.x; keep client thin and fixture-driven |
| Console proxying is complex | Deferred to v1.1; MVP links to native console |
| Self-signed Proxmox cert | Fingerprint pinning as the recommended path |
| Single-user app auth vs. Proxmox-native login | MVP uses local login with one API token; v2 adds Proxmox-ticket login for per-user permissions |
| Single node vs. cluster | MVP supports one host URL, but data model keys guests by node + VMID to ease cluster support later |
| Final project name | Open (LabDeck is a placeholder) |

## 15. Success Metrics

- Idle RAM under 50 MB and under 128 MB peak with 5 browser tabs open.
- Common actions (start/stop/snapshot) done in 2 clicks or fewer.
- Installation from zero to working dashboard in under 5 minutes.
- Daily use on both desktop and phone without needing the Proxmox GUI for routine tasks.

## 16. Appendix: Using This PRD with Antigravity

### Setup

1. Create the repo and add this PRD as `docs/PRD.md`.
2. Add an `AGENTS.md` summarizing the non-negotiables: Go + embedded static frontend, no external DB, resource budget (Section 7.4), security rules (Section 8), and "never send the Proxmox token to the browser."
3. Create a dedicated Proxmox API token for development and keep it out of git (`.env`, `config.yaml` in `.gitignore`).

### Workflow tips

- Work **one milestone per agent task**, and ask for an implementation plan first. Review it before the agent writes code.
- Ask the agent to verify against the real Proxmox API viewer rather than guessing parameters.
- Require tests and the resource-budget check as part of each milestone's definition of done.
- Develop against a mock Proxmox server first so UI work does not depend on a live host.

### Kickoff prompt (paste into Antigravity)

> Read `docs/PRD.md` and `AGENTS.md`. We are building LabDeck, a lightweight web UI for managing Proxmox VE VMs and LXCs. Start with **Milestone M0 (Scaffold)**. First produce an implementation plan covering the repo structure, dependencies, and how the frontend will be embedded in the Go binary. Wait for my approval before writing code. Keep memory usage and bundle size within the budgets in Section 7.4, and do not add a database.

## 17. Appendix B: Antigravity Skills and Rules for Security

Create these files in the repo and commit them. Skills load when the agent judges a task relevant, so the always-on rule at the end carries the non-negotiables. Review every skill and script before adding any third-party skill to this project.

```
.agents/
  rules/
    labdeck-security.md
  skills/
    security-review/SKILL.md
    auth-implementation/SKILL.md
    proxmox-client-guard/SKILL.md
```

### B.1 `security-review`

Use at the end of every milestone and before merging any auth, API, or Proxmox client change.

```
---
name: security-review
description: Security review of LabDeck code. Use at the end of every milestone, before merging changes to auth, API handlers, config, or the Proxmox client, or when asked to audit security.
---

# Security Review

## Goal
Find and fix security problems before a milestone is marked done.

## Instructions
1. Run these tools and summarize findings by severity:
   - `gitleaks detect`
   - `govulncheck ./...`
   - `gosec ./...`
2. Review the code and check each item, citing file and line:
   - The Proxmox token never appears in logs, API responses, error messages, the frontend bundle, or committed files.
   - Session cookies are HttpOnly and SameSite=Strict, and Secure when TLS is on.
   - Every POST, PUT, PATCH, and DELETE route enforces CSRF protection.
   - Login is rate limited and returns the same error for a wrong user or a wrong password.
   - TLS verification to Proxmox is on by default. Skip-verify exists only as an explicit config opt-in that logs a warning.
   - Every /api route except login and healthz requires an authenticated session.
   - Read-only mode blocks every write endpoint.
   - All path and body parameters are validated before use.
   - The app warns at startup if the config file is readable by other users.
3. Output a pass/fail checklist. Fix each failure, or list it as a blocker for the milestone.

## Constraints
- Do not disable, weaken, or skip a check to make it pass.
- Do not add a dependency without stating why and what it costs in size.
- Never print secret values in the report.
```

### B.2 `auth-implementation`

Use whenever the agent writes or changes login, sessions, or password handling (milestone M6).

```
---
name: auth-implementation
description: Rules for implementing LabDeck's login, sessions, CSRF, and password handling. Use when writing or modifying anything in internal/auth or login-related handlers.
---

# Auth Implementation

## Goal
Implement single-admin authentication using vetted libraries and no custom cryptography.

## Instructions
- Hash passwords with Argon2id from `golang.org/x/crypto/argon2`, using at least OWASP's minimum parameters (for example 19 MiB memory, 2 iterations, 1 lane). Store the encoded hash in config. Provide a `labdeck hash-password` command to generate it.
- Compare secrets with `crypto/subtle`.
- Generate session IDs with `crypto/rand` (256 bits). Keep sessions server-side in memory with idle and absolute timeouts. Issue a new session ID on login and delete it on logout.
- Cookies: HttpOnly, SameSite=Strict, Secure when serving TLS, narrow Path.
- CSRF: require a per-session token in a request header on every state-changing request, and also check the Origin header.
- Rate limit login attempts per IP with exponential backoff. Use a generic failure message.
- Never log passwords, hashes, session IDs, or tokens.

## Constraints
- No home-made crypto, token formats, or password schemes.
- No default or hard-coded credentials. First run must require the user to set a password hash.
- Add tests for: wrong password, expired session, missing CSRF token, and rate limit trigger.
```

### B.3 `proxmox-client-guard`

Use whenever the agent writes or changes code that calls the Proxmox API.

```
---
name: proxmox-client-guard
description: Safety rules for LabDeck's Proxmox API client. Use when writing or modifying internal/proxmox or any handler that calls the Proxmox API.
---

# Proxmox Client Guard

## Goal
Ensure user input can never alter which Proxmox endpoint is called, and that the token is handled safely.

## Instructions
- Validate all inputs server-side before building any upstream URL:
  - VMID: digits only, within Proxmox's valid range.
  - Node name: letters, digits, and hyphens only.
  - Snapshot name: starts with a letter, then letters, digits, underscore, or hyphen, with a length limit.
  - Guest type: allowlist `qemu` and `lxc`.
  - Action: allowlist `start`, `shutdown`, `stop`, `reboot`.
- Build URLs from validated parts only, and use `url.PathEscape` on each segment.
- Route every write call through one function that checks read-only mode first.
- Send the token only in the Authorization header, and strip it from logs, errors, and panics.
- Set timeouts on every request, limit response body size, and support certificate fingerprint pinning.
- Test against recorded fixtures. Never run tests against a real host unless an env flag is set.

## Constraints
- Never pass raw user strings into an upstream path or query.
- Never expose raw Proxmox error bodies to the browser if they could contain internal details. Map them to safe messages.
```

### B.4 Always-on rule: `.agents/rules/labdeck-security.md`

```
- Never send the Proxmox token to the browser or log it.
- Never disable TLS verification by default.
- Never commit secrets. config.yaml and .env stay in .gitignore.
- No new dependencies without a stated reason and size impact.
- Use the dev-only, read-only (PVEAuditor) Proxmox token or the mock server. Never use a write-capable production token in this workspace.
- Run the security-review skill before marking any milestone done.
```

### B.5 Agent safety settings

- Set Antigravity's terminal command approval to ask before running commands, at least during M1 and M6.
- Add `gitleaks` as a pre-commit hook.
- Treat generated auth and Proxmox client code as security-sensitive: read the diff yourself, not just the agent's summary.
