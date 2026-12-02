# Wi-Fi BuildSmith Alert

**Your Wi-Fi, turned into a silent sonar.** BuildSmith Alert detects people moving inside a Wi-Fi area from changes in the radio channel. It raises intrusion alerts on a live radar, sounds an alarm, and sends signed webhooks. It is a multi-tenant service, so you can rent it to other organisations, each with its own sites, sensors, team and data.

> Inspired and Created by **BuildSmith**, member of the Royal Order of Scotland.
> The idea for this app was born on Princes Street, Edinburgh, UK 🇬🇧

---

## How the "Wi-Fi sonar" works

A Wi-Fi link between a router and a sensor carries **Channel State Information (CSI)**: one amplitude per OFDM sub-carrier, many times a second. In a still room those numbers barely change. A person moving through the area changes the multipath reflections, and the amplitudes start to fluctuate.

For every sensor link, `src/detector.js`:

1. **Learns the quiet.** It calibrates a baseline (median and MAD) of frame-to-frame change over about 5 s, then keeps adapting to slow drift while the area is still.
2. **Listens for echoes.** It scores the smoothed change against that baseline as a robust z-score. The site's sensitivity (1–10) sets the threshold, from 9σ down to 3σ.
3. **Raises the alarm.** Three consecutive frames over the threshold start a motion event, and about 1.5 s of quiet ends it. If the site is **armed**, an alert is stored, pushed live to the console and sent to webhooks (with a 20 s cooldown per sensor).

The radar places each sensor at its configured position relative to the router and estimates the position of the movement as a weighted centroid of the links that see it.

**Be honest with customers about what it can do.** It detects *that* someone is moving and roughly *where* (which link). It does not identify people or produce images, and it is not a certified intruder alarm.

## Quick start (demo)

Requires Node.js ≥ 22.13. There are no npm packages to install.

```bash
npm run dev            # demo mode: http://localhost:8080
npm test               # 14 tests: detectors (CSI + RSSI), Wi-Fi parsers, crypto, TOTP, tenant isolation, CSRF, ingest, lockout
```

Open http://localhost:8080 and choose **Open the live demo**, or sign in as `demo@buildsmith.local` / `Edinburgh-Demo-2026`. Five simulated sensors in the "Princes Street Office" see an intruder walk through every 45 seconds.

## Try it on your own Wi-Fi right now (laptop mode, no hardware)

Your laptop can act as a coarse sensor using its own Wi-Fi signal strength to the router:

```bash
npm run try-laptop                # Windows, macOS or Linux, on Wi-Fi (not a cable)
npm run try-laptop -- --simulate  # no Wi-Fi reading, fake signal to explore the app
```

This one command starts the app on http://localhost:8080 (reachable from this computer only). On first run it creates your account, a "Home" site and a "This laptop" sensor, then streams the laptop's signal into it. The login details are printed and saved in `data/laptop-login.txt`. Sign in, switch the site to **ARMED**, and walk between the laptop and your router.

How it works, and its limits:
- It reads the signal strength (RSSI, in dBm) 5 times a second: from `/proc/net/wireless`, `iw` or `nmcli` on Linux, `airport`, CoreWLAN or `system_profiler` on macOS, and `netsh` on Windows. It also pings your router in the background to keep the reading fresh.
- A still room wobbles by about 1 dB. A person crossing the path between laptop and router causes swings of several dB. The `RssiDetector` in `src/detector.js` scores those swings against a calibrated quiet baseline.
- It covers one path, from the laptop to the router. Movement elsewhere in the house may not register, and the laptop shouldn't move while armed.
- On many Windows drivers the reading updates only every few seconds, so expect weaker results there. On newer macOS without Xcode Command Line Tools it falls back to a slow reading (every 2 s).
- For real coverage of several rooms, use ESP32-S3 sensors (see below).

You can also add laptop mode to any sensor: `npm run laptop -- --url <app url> --id <sensor id> --secret <secret>`.

## Connecting real sensors

Each sensor posts signed batches of sub-carrier amplitudes to `POST /api/ingest`:

```
X-Sensor-Id: <id>    X-Timestamp: <unix s>    X-Signature: hex(HMAC-SHA256(secret, ts + "." + body))
{"frames":[{"amps":[…one number per sub-carrier…]}, …]}     # 1–100 frames, ~10 frames/s
```

Add a sensor in **Sites & sensors** to get its ID and secret (shown once). Then:

| Hardware | How |
| --- | --- |
| Just this laptop | `npm run try-laptop` (see above) |
| Nothing yet | `npm run sensor:sim -- --url http://localhost:8080 --id <id> --secret <secret>` |
| ESP32-S3 CSI node(s) running a [RuView](https://github.com/ruvnet/RuView) sensing server | `npm run bridge:ruview -- --url https://alert.example.com --id <id> --secret <secret> --ruview http://127.0.0.1:3000 --ruview-token $RUVIEW_API_TOKEN --node 0` (one bridge per node) |
| Your own firmware | Sign and POST as above. Any device that can report per-sub-carrier amplitudes works. |

## Running it as a rented service

```bash
cp .env.example .env     # set APP_SECRET (openssl rand -hex 32), PUBLIC_ORIGIN, DOMAIN, PLATFORM_ADMIN_EMAILS
docker compose up -d     # app + Caddy with automatic HTTPS
```

- **Tenants** sign up at `/register` and become the owner of their organisation. Set `ALLOW_REGISTRATION=0` to make sign-up invitation-only.
- **Plans** (`src/config.js` → `PLANS`) cap sites, sensors, members and retention. You, as platform admin (your email in `PLATFORM_ADMIN_EMAILS`, **with 2FA on**), change a tenant's plan in **Console → Platform**. The prices on the landing page (`public/index.html`) are placeholders: set your own.
- **Roles**: *owner* (billing-level settings, team, delete), *admin* (sites, sensors, arming, webhooks, audit), *viewer* (radar and alerts, can acknowledge).
- **Back up** the `bsa-data` volume and keep `APP_SECRET` safe.

Before taking payments:
1. Have the [privacy notice](public/privacy.html) and [terms / acceptable use](public/terms.html) templates reviewed, and add your company details.
2. Add billing (for example Stripe Checkout and webhooks) that sets `orgs.plan`. The hook point is `PATCH /api/platform/orgs/:id`.
3. Set the security contact in `SECURITY.md`.

## Security

See [SECURITY.md](SECURITY.md) for the full list. In short: scrypt passwords, TOTP 2FA, lockout and rate limits, `__Host-` SameSite=Strict cookies, CSRF tokens and Origin checks, a strict CSP with no inline code, AES-256-GCM secrets at rest, HMAC-signed and replay-protected sensor traffic, SSRF-guarded signed webhooks, per-tenant isolation in every query, an audit log, retention, export and deletion. There are zero runtime dependencies.

## Project layout

```
src/
  server.js      boot, retention purge, graceful shutdown
  app.js         HTTP router, sessions, CSRF, roles, all API endpoints, static files
  detector.js    the Wi-Fi sonar: per-link motion detection and position estimate
  engine.js      live state, alerts, server-sent events, webhooks, SSRF guard
  security.js    scrypt, AES-GCM, HMAC, TOTP, rate limiter, security headers
  db.js          SQLite schema (node:sqlite)
  simulator.js   synthetic CSI and walker for demo and tests
  seed.js        demo organisation
public/          landing page, console (app.html + js/console.js), legal pages, SVG artwork
bridge/          laptop Wi-Fi sensor, sensor simulator, RuView/ESP32 bridge
scripts/         try-laptop: one-command local setup
test/            node:test suites
```

## Public landing page (GitHub Pages)

`.github/workflows/pages.yml` builds the marketing pages (landing, security, privacy, terms, get started) with `scripts/build-pages.mjs` and publishes them to the `gh-pages` branch on every push to `main` that touches `public/`. The site is served at **https://webappibds.github.io/Wifi-BuildSmith-Alert/**.

GitHub Pages has no backend, so "Sign in" and "Start free trial" lead to the Get started page. Once you host the app, set a repository variable `APP_URL` (Settings → Secrets and variables → Actions → Variables), for example `https://alert.example.com`, and the buttons will point at it.

## Responsible use

Use this only on premises you own or control, and tell the people there that Wi-Fi motion sensing is in use. Covert monitoring of people is prohibited by the Acceptable Use Policy, and in the UK it is likely unlawful under UK GDPR.
