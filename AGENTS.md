# LabDeck Agent Instructions

This repository implements **LabDeck**, a lightweight web manager for Proxmox VE VMs and LXC containers. Read [`docs/PRD.md`](docs/PRD.md) before making architectural or feature changes.

## Non-Negotiable Architecture & Stack

- **Backend:** Go standard library (`net/http`) + `github.com/go-chi/chi/v5` + `gopkg.in/yaml.v3`.
- **Frontend:** Svelte via Vite static build, embedded into the Go binary using `go:embed`.
- **Package Manager:** Use `pnpm` for all frontend dependency and build operations in `web/`.
- **Storage:** Configuration file (`config.yaml`) and in-memory cache only. **No external database.**
- **Realtime:** Single backend polling loop against Proxmox VE API, fanned out to browsers via Server-Sent Events (SSE).

## Resource Budget (PRD Section 7.4)

| Metric | Target | Hard Limit |
| --- | --- | --- |
| Idle RAM (RSS) | < 50 MB | < 128 MB |
| Peak RAM (5 clients) | < 100 MB | < 256 MB |
| Binary size | < 20 MB | < 40 MB |
| Frontend bundle (gzip) | < 150 KB | < 300 KB |
| Cold start | < 1 s | < 3 s |
| Upstream polling | 1 call / 5 s (default) | >= 2 s minimum |

## Security Rules (PRD Section 8 & `.agents/rules/labdeck-security.md`)

- **Never send the Proxmox API token to the browser or log it.** Strip tokens from logs, API responses, and error messages.
- **Never disable TLS verification by default.** `insecure_skip_verify` must default to `false` and only work as an explicit opt-in with a logged warning. Support certificate fingerprint pinning and custom CA bundles.
- **Never commit secrets.** `config.yaml`, `.env`, and `.env.*` must remain in `.gitignore`.
- **Support read-only mode.** Route write actions through a guard that blocks all mutations when `read_only: true`.
- **Workspace credentials:** Use only a dev-only, read-only (`PVEAuditor`) Proxmox token or the mock Proxmox server in this workspace. Never use a write-capable production token.
- **Dependency discipline:** Do not add new Go or npm dependencies without stating why they are needed and their binary/bundle size impact.
- **Milestone gate:** Run the `security-review` skill (`gitleaks detect`, `govulncheck ./...`, `gosec ./...`, and manual checklist) before marking any milestone done.
