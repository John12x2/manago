# LabDeck

A lightweight, single-binary web dashboard for managing Proxmox VE VMs and LXC containers (Milestone M0: Repository & Scaffold).

LabDeck connects to the official Proxmox VE REST API from a Go backend and embeds a static Svelte/Vite frontend via `go:embed` with no external database.

## Prerequisites

- **Go** (1.22+ recommended)
- **Node.js** and **pnpm** (for building the `web/` frontend)

## Local Build & Run

1. Copy the example config and adjust values for your environment (do not commit `config.yaml`):

   ```sh
   cp config.example.yaml config.yaml
   chmod 600 config.yaml
   ```

2. Install frontend dependencies and build the static assets:

   ```sh
   pnpm --dir web install
   pnpm --dir web run build
   ```

3. Build the single Go binary:

   ```sh
   go build -ldflags="-s -w" ./cmd/labdeck
   ```

4. Run LabDeck:

   ```sh
   ./labdeck
   ```

## Security & Network Notice (PRD Section 8.5)

> **Warning:** LabDeck is intended for **LAN or VPN access only** (for example, WireGuard or Tailscale). It is not designed for direct exposure to the public internet. If exposed beyond your LAN, it **must** sit behind a TLS-terminating reverse proxy (such as Caddy or Nginx).
