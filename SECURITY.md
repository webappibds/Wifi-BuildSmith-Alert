# Security policy

## Reporting a vulnerability

Please email **security@your-domain.example** (replace with your address) with details and steps to reproduce. Do not open a public issue. We aim to reply within 3 working days.

## What is in place

| Layer | Control |
| --- | --- |
| Transport | TLS via Caddy (Let's Encrypt), HSTS 2 years, `upgrade-insecure-requests` |
| Browser | Strict CSP (`script-src 'self'`, no inline code), `frame-ancestors 'none'`, nosniff, `Referrer-Policy: no-referrer`, COOP/CORP, locked-down Permissions-Policy |
| Sessions | 256-bit random tokens, only SHA-256 hashes stored, `__Host-` cookie, `HttpOnly; Secure; SameSite=Strict`, 12 h lifetime, rotated on login |
| CSRF | Per-session token in `X-CSRF-Token` + Origin / Sec-Fetch-Site check on every state-changing request |
| Passwords | scrypt (N=32768, r=8), unique salt, minimum 12 characters, constant-time compare, dummy hashing for unknown emails |
| Sign-in abuse | 20 auth requests / 15 min per IP, account lockout after 8 failures (15 min), identical error messages |
| 2FA | TOTP (RFC 6238), ±30 s window, secret encrypted at rest |
| Authorisation | Roles owner > admin > viewer; every query is scoped by `org_id` (tenant isolation, covered by tests) |
| Secrets at rest | Sensor keys, webhook secrets and TOTP seeds encrypted with AES-256-GCM, key derived from `APP_SECRET` with HKDF |
| Sensor ingest | Per-sensor 256-bit key, HMAC-SHA256 over `timestamp.body`, ±60 s clock window, replay cache, input validation and size limits |
| Webhooks | HTTPS only, signed (`X-BSA-Signature`), redirects not followed, private/loopback/metadata addresses refused (SSRF guard), 5 s timeout |
| Supply chain | Zero runtime npm dependencies; container runs as non-root, read-only file system, all capabilities dropped |
| Accountability | Audit log of authentication, arming, sensor, team, webhook and plan changes, with IP and actor |
| Privacy | Per-organisation retention with automatic purge, JSON export, full organisation deletion |

## Known limitations / roadmap

- Rate limits and the replay cache are in memory: run **one** app instance, or move them to Redis before scaling horizontally.
- The webhook SSRF guard resolves DNS before connecting. A DNS-rebinding attacker could still race it. For high-assurance deployments, send webhooks through an egress proxy.
- There is no billing integration yet. Plans are set by a platform administrator.
- Back up `/data` (the SQLite database) and keep `APP_SECRET` safe: losing it makes stored sensor keys unreadable.
