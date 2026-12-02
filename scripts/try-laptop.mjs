#!/usr/bin/env node
// One command to try BuildSmith Alert with nothing but this laptop:
//   npm run try-laptop            (add -- --simulate if the laptop is on a cable)
//
// It starts the app on http://localhost:8080 (this computer only), creates your
// own account, a "Home" site and a "This laptop" sensor on first run, and then
// streams this laptop's Wi-Fi signal strength into it.
import { spawn } from 'node:child_process';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const argv = process.argv.slice(2);
const flag = (n) => argv.includes(`--${n}`);
const opt = (n, d) => { const i = argv.indexOf(`--${n}`); return i >= 0 && argv[i + 1] ? argv[i + 1] : d; };

const PORT = opt('port', process.env.PORT || '8080');
const DB_PATH = process.env.DB_PATH || join(root, 'data', 'laptop.sqlite');
Object.assign(process.env, { PORT, DB_PATH, HOST: '127.0.0.1', COOKIE_SECURE: '0', PUBLIC_ORIGIN: `http://localhost:${PORT}`, ALLOW_REGISTRATION: '1' });

// Imported after the environment is set: config reads it once.
const { openDb } = await import('../src/db.js');
const { hashPassword, encrypt, decrypt, newId, randomToken } = await import('../src/security.js');
const { runLaptopSensor } = await import('../bridge/laptop-sensor.mjs');

const url = `http://localhost:${PORT}`;
const loginFile = join(dirname(DB_PATH), 'laptop-login.txt');

// ---- start the app ----
const server = spawn(process.execPath, ['--disable-warning=ExperimentalWarning', join(root, 'src', 'server.js')], { env: process.env, stdio: ['ignore', 'ignore', 'inherit'] });
server.on('exit', (code) => { if (code) { console.error(`The app stopped (exit ${code}). Is port ${PORT} already in use? Try --port 8081.`); process.exit(code); } });
for (let i = 0; i < 50; i++) {
  try { if ((await fetch(`${url}/api/health`)).ok) break; } catch { /* not up yet */ }
  await new Promise((r) => setTimeout(r, 200));
}

// ---- first-run setup: account, site, sensor ----
const db = openDb(DB_PATH);
const email = opt('email', 'me@home.local');
let user = db.get('SELECT * FROM users WHERE email = ?', email);
if (!user) {
  const password = randomToken(12);
  const orgId = newId(), userId = newId(), siteId = newId(), now = Date.now();
  const pw = await hashPassword(password);
  db.tx(() => {
    db.run("INSERT INTO orgs (id, name, plan, created_at) VALUES (?, 'My Home', 'starter', ?)", orgId, now);
    db.run("INSERT INTO users (id, org_id, email, name, role, pw_hash, created_at) VALUES (?, ?, ?, 'Me', 'owner', ?, ?)", userId, orgId, email, pw, now);
    db.run("INSERT INTO sites (id, org_id, name, sensitivity, consent_by, consent_at, created_at) VALUES (?, ?, 'Home', 5, ?, ?, ?)", siteId, orgId, email, now, now);
    db.run("INSERT INTO sensors (id, org_id, site_id, name, pos_x, pos_y, secret_enc, created_at) VALUES (?, ?, ?, 'This laptop', 3, 0, ?, ?)",
      newId(), orgId, siteId, encrypt(randomToken(32)), now);
    db.run('INSERT INTO audit (org_id, user_id, actor, action, detail, at) VALUES (?, ?, ?, ?, ?, ?)', orgId, userId, email, 'org.created', '{"via":"try-laptop"}', now);
  });
  writeFileSync(loginFile, `${url}\nemail:    ${email}\npassword: ${password}\n`, { mode: 0o600 });
  user = db.get('SELECT * FROM users WHERE email = ?', email);
  console.log('\nCreated your account, a "Home" site and a "This laptop" sensor.');
}
const sensor = db.get("SELECT s.* FROM sensors s WHERE s.org_id = ? ORDER BY (s.name = 'This laptop') DESC, s.created_at LIMIT 1", user.org_id);
if (!sensor) { console.error('No sensor found in your organisation. Add one in the console, then run this again.'); process.exit(1); }

// ---- stream this laptop's signal ----
let sensorRun;
try {
  sensorRun = await runLaptopSensor({ url, id: sensor.id, secret: decrypt(sensor.secret_enc), simulate: flag('simulate'), iface: opt('iface'), hz: opt('hz', 5), ping: !flag('no-ping') });
} catch (e) {
  console.error(`\n${e.message}`);
  server.kill();
  process.exit(1);
}
// Only now that the signal is being read, show where to sign in.
console.log('\n┌──────────────────────────────────────────────────────────────');
console.log(`│  BuildSmith Alert, laptop mode: open ${url}`);
if (existsSync(loginFile)) for (const line of readFileSync(loginFile, 'utf8').trim().split('\n').slice(1)) console.log(`│  ${line}`);
else console.log(`│  Sign in as ${email} (password from your first run)`);
console.log('│  Then press ARMED on the Live radar and walk between this laptop and your router.');
console.log(`│  Login details are saved in ${loginFile}`);
console.log('└──────────────────────────────────────────────────────────────\n');

for (const sig of ['SIGINT', 'SIGTERM']) process.on(sig, () => { sensorRun.stop(); server.kill(); process.exit(0); });
