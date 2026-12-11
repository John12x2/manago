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