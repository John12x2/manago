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