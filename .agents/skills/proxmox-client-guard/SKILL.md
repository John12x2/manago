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