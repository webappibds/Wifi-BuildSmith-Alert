// HTTP layer: static pages, JSON API, sessions, CSRF, roles, tenant isolation.
import { readFile, stat } from 'node:fs/promises';
import { extname, join, normalize, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { config, PLANS } from './config.js';
import {
  RateLimiter, burnPasswordTime, decrypt, encrypt, hashPassword, hmacHex, newId, newTotpSecret,
  passwordProblems, randomToken, safeEqual, securityHeaders, sha256, verifyPassword, verifyTotp,
} from './security.js';
import { assertPublicUrl } from './engine.js';

const PUBLIC_DIR = resolve(fileURLToPath(new URL('../public', import.meta.url)));
const ROLE_RANK = { viewer: 1, admin: 2, owner: 3 };
const COOKIE = config.cookieSecure ? '__Host-bsa_session' : 'bsa_session';
const PAGES = {
  '/': 'index.html', '/login': 'login.html', '/register': 'register.html', '/app': 'app.html',
  '/privacy': 'privacy.html', '/terms': 'terms.html', '/security': 'security.html',
};
const TYPES = {
  '.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8', '.js': 'text/javascript; charset=utf-8',
  '.svg': 'image/svg+xml', '.png': 'image/png', '.ico': 'image/x-icon', '.json': 'application/json', '.txt': 'text/plain; charset=utf-8',
};

class HttpError extends Error {
  constructor(status, message, extra) { super(message); this.status = status; this.extra = extra; }
}
const bad = (m) => new HttpError(400, m);
const forbidden = (m = 'You do not have permission to do that') => new HttpError(403, m);
const notFound = (m = 'Not found') => new HttpError(404, m);

// ---------- validation helpers ----------
const str = (v, name, { min = 1, max = 120 } = {}) => {
  if (typeof v !== 'string') throw bad(`${name} is required`);
  const s = v.trim();
  if (s.length < min || s.length > max) throw bad(`${name} must be ${min}–${max} characters`);
  if (/[\u0000-\u001f\u007f]/.test(s)) throw bad(`${name} contains invalid characters`);
  return s;
};
const email = (v) => {
  const s = str(v, 'Email', { min: 3, max: 254 }).toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(s)) throw bad('Enter a valid email address');
  return s;
};
const num = (v, name, min, max) => {
  const n = Number(v);
  if (!Number.isFinite(n) || n < min || n > max) throw bad(`${name} must be between ${min} and ${max}`);
  return n;
};

export function createApp({ db, engine }) {
  const authLimiter = new RateLimiter({ limit: 20, windowMs: 15 * 60_000 });
  const apiLimiter = new RateLimiter({ limit: 600, windowMs: 60_000 });
  const ingestLimiter = new RateLimiter({ limit: 900, windowMs: 30_000 });
  const seenSignatures = new Map();
  setInterval(() => { const n = Date.now(); for (const [k, e] of seenSignatures) if (e < n) seenSignatures.delete(k); }, 60_000).unref();

  const audit = (req, action, detail = null, orgId = req.ctx?.org?.id, userId = req.ctx?.user?.id) =>
    db.run('INSERT INTO audit (org_id, user_id, actor, action, detail, ip, at) VALUES (?, ?, ?, ?, ?, ?, ?)',
      orgId ?? null, userId ?? null, req.ctx?.user?.email ?? null, action, detail ? JSON.stringify(detail) : null, req.ip, Date.now());

  // ---------- sessions ----------
  function readCookie(req) {
    const raw = req.headers.cookie || '';
    for (const part of raw.split(';')) {
      const i = part.indexOf('=');
      if (i > 0 && part.slice(0, i).trim() === COOKIE) return decodeURIComponent(part.slice(i + 1).trim());
    }
    return null;
  }

  function setCookie(res, value, maxAgeSec) {
    const attrs = [`${COOKIE}=${value}`, 'Path=/', 'HttpOnly', 'SameSite=Strict', `Max-Age=${maxAgeSec}`];
    if (config.cookieSecure) attrs.push('Secure');
    res.setHeader('Set-Cookie', attrs.join('; '));
  }

  function loadSession(req) {
    const token = readCookie(req);
    if (!token || token.length > 100) return null;
    const row = db.get(
      `SELECT s.id_hash, s.csrf, s.mfa_pending, s.expires_at, u.id AS user_id, u.email, u.name, u.role, u.totp_enabled,
              o.id AS org_id, o.name AS org_name, o.plan, o.retention_days, o.is_demo
         FROM sessions s JOIN users u ON u.id = s.user_id JOIN orgs o ON o.id = u.org_id
        WHERE s.id_hash = ?`, sha256(token));
    if (!row) return null;
    if (row.expires_at < Date.now()) { db.run('DELETE FROM sessions WHERE id_hash = ?', row.id_hash); return null; }
    return {
      sessionHash: row.id_hash, csrf: row.csrf, mfaPending: !!row.mfa_pending,
      user: { id: row.user_id, email: row.email, name: row.name, role: row.role, totpEnabled: !!row.totp_enabled },
      org: { id: row.org_id, name: row.org_name, plan: row.plan, retentionDays: row.retention_days, isDemo: !!row.is_demo },
    };
  }

  function startSession(req, res, userId, mfaPending) {
    const old = readCookie(req);
    if (old) db.run('DELETE FROM sessions WHERE id_hash = ?', sha256(old));
    const token = randomToken(32);
    const ttl = mfaPending ? 10 * 60 : config.sessionTtlHours * 3600;
    db.run('INSERT INTO sessions (id_hash, user_id, csrf, mfa_pending, created_at, expires_at, ip, ua) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
      sha256(token), userId, randomToken(24), mfaPending ? 1 : 0, Date.now(), Date.now() + ttl * 1000, req.ip,
      String(req.headers['user-agent'] || '').slice(0, 200));
    setCookie(res, token, ttl);
  }

  // ---------- routes ----------
  const routes = [];
  const route = (method, path, opts, handler) => {
    const keys = [];
    const re = new RegExp('^' + path.replace(/:(\w+)/g, (_, k) => { keys.push(k); return '([A-Za-z0-9_-]{1,64})'; }) + '$');
    routes.push({ method, re, keys, opts, handler });
  };
  // opts: { auth: true|false, role, csrf (default true for mutating when auth), raw }

  const requireRole = (ctx, role) => { if (ROLE_RANK[ctx.user.role] < ROLE_RANK[role]) throw forbidden(); };
  const notDemo = (ctx) => { if (ctx.org.isDemo) throw forbidden('This is disabled in the shared demo account'); };
  const plan = (ctx) => PLANS[ctx.org.plan] || PLANS.starter;
  const siteOf = (ctx, id) => {
    const s = db.get('SELECT * FROM sites WHERE id = ? AND org_id = ?', id, ctx.org.id);
    if (!s) throw notFound('Site not found');
    return s;
  };
  const sensorOf = (ctx, id) => {
    const s = db.get('SELECT * FROM sensors WHERE id = ? AND org_id = ?', id, ctx.org.id);
    if (!s) throw notFound('Sensor not found');
    return s;
  };
  const publicSite = (s) => ({ id: s.id, name: s.name, armed: !!s.armed, sensitivity: s.sensitivity, consentAt: s.consent_at, createdAt: s.created_at });
  const publicSensor = (s) => ({ id: s.id, siteId: s.site_id, name: s.name, x: s.pos_x, y: s.pos_y, simulated: !!s.simulated, lastSeen: s.last_seen, createdAt: s.created_at });

  // --- public ---
  route('GET', '/api/health', { auth: false }, () => ({ status: 'ok', time: new Date().toISOString() }));
  route('GET', '/api/plans', { auth: false }, () => PLANS);

  route('GET', '/api/session', { auth: false }, (req) => {
    const s = req.ctx;
    if (!s) {
      return {
        authenticated: false, registrationOpen: config.allowRegistration,
        demo: config.demoMode ? { email: 'demo@buildsmith.local', password: process.env.DEMO_PASSWORD || 'Edinburgh-Demo-2026' } : null,
      };
    }
    if (s.mfaPending) return { authenticated: false, mfaRequired: true, csrf: s.csrf };
    return {
      authenticated: true, csrf: s.csrf, user: s.user,
      org: { ...s.org, limits: plan(s) },
      platformAdmin: config.platformAdmins.includes(s.user.email) && s.user.totpEnabled,
    };
  });

  route('POST', '/api/auth/register', { auth: false, limit: 'auth' }, async (req, res, body) => {
    const invite = typeof body.invite === 'string' && body.invite ? body.invite : null;
    if (!invite && !config.allowRegistration) throw forbidden('Sign-up is by invitation only');
    const name = str(body.name, 'Name', { max: 80 });
    const mail = email(body.email);
    const problems = passwordProblems(body.password);
    if (problems.length) throw bad(`Password needs ${problems.join(', ')}`);
    if (body.acceptTerms !== true) throw bad('You must accept the Terms and the Acceptable Use Policy');
    if (db.get('SELECT 1 FROM users WHERE email = ?', mail)) throw bad('An account with this email already exists');
    const pwHash = await hashPassword(body.password);
    const userId = newId();
    let orgId, role;
    db.tx(() => {
      if (invite) {
        const inv = db.get('SELECT * FROM invites WHERE token_hash = ?', sha256(invite));
        if (!inv || inv.used_at || inv.expires_at < Date.now()) throw bad('This invitation is invalid or has expired');
        const members = db.get('SELECT COUNT(*) n FROM users WHERE org_id = ?', inv.org_id).n;
        const org = db.get('SELECT plan FROM orgs WHERE id = ?', inv.org_id);
        if (members >= (PLANS[org.plan] || PLANS.starter).members) throw bad('This organisation has reached its member limit');
        orgId = inv.org_id; role = inv.role;
        db.run('UPDATE invites SET used_at = ? WHERE token_hash = ?', Date.now(), inv.token_hash);
      } else {
        orgId = newId(); role = 'owner';
        db.run('INSERT INTO orgs (id, name, created_at) VALUES (?, ?, ?)', orgId, str(body.orgName, 'Organisation name', { max: 80 }), Date.now());
      }
      db.run('INSERT INTO users (id, org_id, email, name, role, pw_hash, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)',
        userId, orgId, mail, name, role, pwHash, Date.now());
    });
    startSession(req, res, userId, false);
    audit(req, invite ? 'member.joined' : 'org.created', { email: mail, role }, orgId, userId);
    return { ok: true };
  });

  route('POST', '/api/auth/login', { auth: false, limit: 'auth' }, async (req, res, body) => {
    const mail = typeof body.email === 'string' ? body.email.trim().toLowerCase() : '';
    const password = typeof body.password === 'string' ? body.password : '';
    const u = db.get('SELECT * FROM users WHERE email = ?', mail);
    const fail = new HttpError(401, 'Email or password is incorrect');
    if (!u) { await burnPasswordTime(password); throw fail; }
    if (u.locked_until > Date.now()) throw new HttpError(429, 'Too many failed attempts. Try again in a few minutes.');
    if (!(await verifyPassword(password, u.pw_hash))) {
      const n = u.failed_logins + 1;
      db.run('UPDATE users SET failed_logins = ?, locked_until = ? WHERE id = ?', n, n >= 8 ? Date.now() + 15 * 60_000 : 0, u.id);
      audit(req, 'auth.login_failed', { email: mail, attempts: n }, u.org_id, u.id);
      throw fail;
    }
    db.run('UPDATE users SET failed_logins = 0, locked_until = 0 WHERE id = ?', u.id);
    startSession(req, res, u.id, !!u.totp_enabled);
    if (u.totp_enabled) return { mfaRequired: true };
    db.run('UPDATE users SET last_login_at = ? WHERE id = ?', Date.now(), u.id);
    audit(req, 'auth.login', null, u.org_id, u.id);
    return { ok: true };
  });

  route('POST', '/api/auth/mfa', { auth: 'mfa', limit: 'auth' }, (req, res, body) => {
    const u = db.get('SELECT * FROM users WHERE id = ?', req.ctx.user.id);
    if (!u.totp_enabled || !verifyTotp(decrypt(u.totp_secret_enc), String(body.code || '').trim())) {
      audit(req, 'auth.mfa_failed');
      throw new HttpError(401, 'That code is not valid');
    }
    startSession(req, res, u.id, false);
    db.run('UPDATE users SET last_login_at = ? WHERE id = ?', Date.now(), u.id);
    audit(req, 'auth.login', { mfa: true });
    return { ok: true };
  });

  route('POST', '/api/auth/logout', { auth: 'any' }, (req, res) => {
    db.run('DELETE FROM sessions WHERE id_hash = ?', req.ctx.sessionHash);
    setCookie(res, '', 0);
    return { ok: true };
  });

  // --- organisation ---
  route('GET', '/api/org', {}, (req) => ({ ...req.ctx.org, limits: plan(req.ctx) }));

  route('PATCH', '/api/org', { role: 'owner' }, (req, res, body) => {
    notDemo(req.ctx);
    const name = body.name !== undefined ? str(body.name, 'Organisation name', { max: 80 }) : req.ctx.org.name;
    const retention = body.retentionDays !== undefined ? num(body.retentionDays, 'Retention', 1, plan(req.ctx).retentionMax) : req.ctx.org.retentionDays;
    db.run('UPDATE orgs SET name = ?, retention_days = ? WHERE id = ?', name, Math.round(retention), req.ctx.org.id);
    audit(req, 'org.updated', { name, retentionDays: retention });
    return { ok: true };
  });

  route('GET', '/api/org/export', { role: 'owner' }, (req) => {
    const o = req.ctx.org.id;
    return {
      exportedAt: new Date().toISOString(), org: req.ctx.org,
      members: db.all('SELECT email, name, role, created_at, last_login_at FROM users WHERE org_id = ?', o),
      sites: db.all('SELECT * FROM sites WHERE org_id = ?', o).map(publicSite),
      sensors: db.all('SELECT * FROM sensors WHERE org_id = ?', o).map(publicSensor),
      alerts: db.all('SELECT id, site_id, sensor_name, severity, peak, started_at, ended_at, ack_by, ack_at FROM alerts WHERE org_id = ? ORDER BY started_at DESC', o),
      audit: db.all('SELECT actor, action, detail, ip, at FROM audit WHERE org_id = ? ORDER BY at DESC', o),
    };
  });

  route('DELETE', '/api/org', { role: 'owner' }, async (req, res, body) => {
    notDemo(req.ctx);
    const u = db.get('SELECT pw_hash FROM users WHERE id = ?', req.ctx.user.id);
    if (!(await verifyPassword(String(body.password || ''), u.pw_hash))) throw forbidden('Password is incorrect');
    for (const s of db.all('SELECT id FROM sensors WHERE org_id = ?', req.ctx.org.id)) engine.forget(s.id);
    db.run('DELETE FROM orgs WHERE id = ?', req.ctx.org.id);
    db.run('DELETE FROM audit WHERE org_id = ?', req.ctx.org.id);
    setCookie(res, '', 0);
    return { ok: true };
  });

  // --- sites ---
  route('GET', '/api/sites', {}, (req) => db.all('SELECT * FROM sites WHERE org_id = ? ORDER BY created_at', req.ctx.org.id).map(publicSite));

  route('POST', '/api/sites', { role: 'admin' }, (req, res, body) => {
    const name = str(body.name, 'Site name', { max: 80 });
    if (body.consent !== true) throw bad('Confirm that you control these premises and that people there are informed');
    const count = db.get('SELECT COUNT(*) n FROM sites WHERE org_id = ?', req.ctx.org.id).n;
    if (count >= plan(req.ctx).sites) throw bad(`Your ${plan(req.ctx).label} plan allows ${plan(req.ctx).sites} site(s)`);
    const id = newId();
    db.run('INSERT INTO sites (id, org_id, name, consent_by, consent_at, created_at) VALUES (?, ?, ?, ?, ?, ?)',
      id, req.ctx.org.id, name, req.ctx.user.email, Date.now(), Date.now());
    audit(req, 'site.created', { id, name, consent: 'premises-control-and-notice attested' });
    return publicSite(db.get('SELECT * FROM sites WHERE id = ?', id));
  });

  route('PATCH', '/api/sites/:id', { role: 'admin' }, (req, res, body) => {
    const s = siteOf(req.ctx, req.params.id);
    const name = body.name !== undefined ? str(body.name, 'Site name', { max: 80 }) : s.name;
    const sens = body.sensitivity !== undefined ? Math.round(num(body.sensitivity, 'Sensitivity', 1, 10)) : s.sensitivity;
    db.run('UPDATE sites SET name = ?, sensitivity = ? WHERE id = ?', name, sens, s.id);
    engine.setSensitivity(s.id, sens);
    audit(req, 'site.updated', { id: s.id, name, sensitivity: sens });
    return publicSite(db.get('SELECT * FROM sites WHERE id = ?', s.id));
  });

  route('POST', '/api/sites/:id/arm', { role: 'admin' }, (req, res, body) => {
    const s = siteOf(req.ctx, req.params.id);
    const armed = body.armed === true;
    db.run('UPDATE sites SET armed = ? WHERE id = ?', armed ? 1 : 0, s.id);
    audit(req, armed ? 'site.armed' : 'site.disarmed', { id: s.id, name: s.name });
    engine.publish(req.ctx.org.id, 'site', { id: s.id, armed, by: req.ctx.user.name });
    return { ok: true, armed };
  });

  route('POST', '/api/sites/:id/recalibrate', { role: 'admin' }, (req) => {
    const s = siteOf(req.ctx, req.params.id);
    engine.recalibrate(s.id);
    audit(req, 'site.recalibrated', { id: s.id });
    return { ok: true };
  });

  route('DELETE', '/api/sites/:id', { role: 'owner' }, (req) => {
    const s = siteOf(req.ctx, req.params.id);
    for (const x of db.all('SELECT id FROM sensors WHERE site_id = ?', s.id)) engine.forget(x.id);
    db.run('DELETE FROM sites WHERE id = ?', s.id);
    audit(req, 'site.deleted', { id: s.id, name: s.name });
    return { ok: true };
  });

  // --- sensors ---
  route('GET', '/api/sensors', {}, (req) => db.all('SELECT * FROM sensors WHERE org_id = ? ORDER BY created_at', req.ctx.org.id).map(publicSensor));

  route('POST', '/api/sensors', { role: 'admin' }, (req, res, body) => {
    const site = siteOf(req.ctx, String(body.siteId || ''));
    const name = str(body.name, 'Sensor name', { max: 60 });
    const x = num(body.x ?? 0, 'X position', -50, 50), y = num(body.y ?? 0, 'Y position', -50, 50);
    const count = db.get('SELECT COUNT(*) n FROM sensors WHERE org_id = ?', req.ctx.org.id).n;
    if (count >= plan(req.ctx).sensors) throw bad(`Your ${plan(req.ctx).label} plan allows ${plan(req.ctx).sensors} sensors`);
    const id = newId();
    const secret = randomToken(32);
    db.run('INSERT INTO sensors (id, org_id, site_id, name, pos_x, pos_y, secret_enc, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
      id, req.ctx.org.id, site.id, name, x, y, encrypt(secret), Date.now());
    audit(req, 'sensor.created', { id, name, site: site.name });
    return { sensor: publicSensor(db.get('SELECT * FROM sensors WHERE id = ?', id)), secret };
  });

  route('PATCH', '/api/sensors/:id', { role: 'admin' }, (req, res, body) => {
    const s = sensorOf(req.ctx, req.params.id);
    const name = body.name !== undefined ? str(body.name, 'Sensor name', { max: 60 }) : s.name;
    const x = body.x !== undefined ? num(body.x, 'X position', -50, 50) : s.pos_x;
    const y = body.y !== undefined ? num(body.y, 'Y position', -50, 50) : s.pos_y;
    db.run('UPDATE sensors SET name = ?, pos_x = ?, pos_y = ? WHERE id = ?', name, x, y, s.id);
    audit(req, 'sensor.updated', { id: s.id, name, x, y });
    return publicSensor(db.get('SELECT * FROM sensors WHERE id = ?', s.id));
  });

  route('POST', '/api/sensors/:id/rotate', { role: 'admin' }, (req) => {
    const s = sensorOf(req.ctx, req.params.id);
    const secret = randomToken(32);
    db.run('UPDATE sensors SET secret_enc = ? WHERE id = ?', encrypt(secret), s.id);
    audit(req, 'sensor.secret_rotated', { id: s.id, name: s.name });
    return { secret };
  });

  route('DELETE', '/api/sensors/:id', { role: 'admin' }, (req) => {
    const s = sensorOf(req.ctx, req.params.id);
    db.run('DELETE FROM sensors WHERE id = ?', s.id);
    engine.forget(s.id);
    audit(req, 'sensor.deleted', { id: s.id, name: s.name });
    return { ok: true };
  });

  // --- alerts ---
  route('GET', '/api/alerts', {}, (req) => {
    const limit = Math.min(500, Math.max(1, Number(req.query.get('limit')) || 100));
    const site = req.query.get('site');
    const rows = site
      ? db.all('SELECT * FROM alerts WHERE org_id = ? AND site_id = ? ORDER BY started_at DESC LIMIT ?', req.ctx.org.id, site, limit)
      : db.all('SELECT * FROM alerts WHERE org_id = ? ORDER BY started_at DESC LIMIT ?', req.ctx.org.id, limit);
    return rows.map((a) => ({
      id: a.id, siteId: a.site_id, sensorName: a.sensor_name, severity: a.severity, peak: a.peak,
      startedAt: a.started_at, endedAt: a.ended_at, ackBy: a.ack_by, ackAt: a.ack_at,
    }));
  });

  route('POST', '/api/alerts/:id/ack', { role: 'viewer' }, (req) => {
    const a = db.get('SELECT id FROM alerts WHERE id = ? AND org_id = ?', req.params.id, req.ctx.org.id);
    if (!a) throw notFound('Alert not found');
    db.run('UPDATE alerts SET ack_by = ?, ack_at = ? WHERE id = ? AND ack_at IS NULL', req.ctx.user.name, Date.now(), a.id);
    audit(req, 'alert.acknowledged', { id: a.id });
    engine.publish(req.ctx.org.id, 'alert-ack', { id: a.id, by: req.ctx.user.name });
    return { ok: true };
  });

  // --- live stream ---
  route('GET', '/api/stream', { raw: true }, (req, res) => {
    res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-store', connection: 'keep-alive', 'x-accel-buffering': 'no' });
    res.write('retry: 3000\n\n');
    res.userId = req.ctx.user.id;
    engine.subscribe(req.ctx.org.id, res);
  });

  // --- team ---
  route('GET', '/api/team', {}, (req) =>
    db.all('SELECT id, email, name, role, totp_enabled, created_at, last_login_at FROM users WHERE org_id = ? ORDER BY created_at', req.ctx.org.id)
      .map((u) => ({ id: u.id, email: u.email, name: u.name, role: u.role, twoFactor: !!u.totp_enabled, createdAt: u.created_at, lastLoginAt: u.last_login_at })));

  route('POST', '/api/team/invites', { role: 'owner' }, (req, res, body) => {
    notDemo(req.ctx);
    const role = ['admin', 'viewer'].includes(body.role) ? body.role : 'viewer';
    const token = randomToken(24);
    db.run('INSERT INTO invites (token_hash, org_id, role, created_by, expires_at) VALUES (?, ?, ?, ?, ?)',
      sha256(token), req.ctx.org.id, role, req.ctx.user.id, Date.now() + 7 * 86400_000);
    audit(req, 'member.invited', { role });
    return { link: `${config.publicOrigin}/register#invite=${token}`, expiresInDays: 7 };
  });

  route('PATCH', '/api/team/:id', { role: 'owner' }, (req, res, body) => {
    notDemo(req.ctx);
    if (req.params.id === req.ctx.user.id) throw bad('You cannot change your own role');
    if (!['owner', 'admin', 'viewer'].includes(body.role)) throw bad('Unknown role');
    const r = db.run('UPDATE users SET role = ? WHERE id = ? AND org_id = ?', body.role, req.params.id, req.ctx.org.id);
    if (!r.changes) throw notFound('Member not found');
    audit(req, 'member.role_changed', { id: req.params.id, role: body.role });
    return { ok: true };
  });

  route('DELETE', '/api/team/:id', { role: 'owner' }, (req) => {
    notDemo(req.ctx);
    if (req.params.id === req.ctx.user.id) throw bad('You cannot remove yourself');
    const r = db.run('DELETE FROM users WHERE id = ? AND org_id = ?', req.params.id, req.ctx.org.id);
    if (!r.changes) throw notFound('Member not found');
    engine.closeStreamsForUser(req.params.id);
    audit(req, 'member.removed', { id: req.params.id });
    return { ok: true };
  });

  // --- my account ---
  route('POST', '/api/me/password', { role: 'viewer', limit: 'auth' }, async (req, res, body) => {
    notDemo(req.ctx);
    const u = db.get('SELECT pw_hash FROM users WHERE id = ?', req.ctx.user.id);
    if (!(await verifyPassword(String(body.current || ''), u.pw_hash))) throw forbidden('Current password is incorrect');
    const problems = passwordProblems(body.next);
    if (problems.length) throw bad(`Password needs ${problems.join(', ')}`);
    db.run('UPDATE users SET pw_hash = ? WHERE id = ?', await hashPassword(body.next), req.ctx.user.id);
    db.run('DELETE FROM sessions WHERE user_id = ? AND id_hash != ?', req.ctx.user.id, req.ctx.sessionHash);
    audit(req, 'account.password_changed');
    return { ok: true };
  });

  route('POST', '/api/me/totp/setup', { role: 'viewer' }, (req) => {
    notDemo(req.ctx);
    if (req.ctx.user.totpEnabled) throw bad('Two-factor sign-in is already on');
    const secret = newTotpSecret();
    db.run('UPDATE users SET totp_secret_enc = ? WHERE id = ?', encrypt(secret), req.ctx.user.id);
    const label = encodeURIComponent(`BuildSmith Alert:${req.ctx.user.email}`);
    return { secret, uri: `otpauth://totp/${label}?secret=${secret}&issuer=${encodeURIComponent('BuildSmith Alert')}&digits=6&period=30` };
  });

  route('POST', '/api/me/totp/enable', { role: 'viewer', limit: 'auth' }, (req, res, body) => {
    const u = db.get('SELECT totp_secret_enc FROM users WHERE id = ?', req.ctx.user.id);
    if (!u.totp_secret_enc) throw bad('Start setup first');
    if (!verifyTotp(decrypt(u.totp_secret_enc), String(body.code || '').trim())) throw bad('That code is not valid');
    db.run('UPDATE users SET totp_enabled = 1 WHERE id = ?', req.ctx.user.id);
    audit(req, 'account.2fa_enabled');
    return { ok: true };
  });

  route('POST', '/api/me/totp/disable', { role: 'viewer', limit: 'auth' }, async (req, res, body) => {
    const u = db.get('SELECT pw_hash, totp_secret_enc, totp_enabled FROM users WHERE id = ?', req.ctx.user.id);
    if (!u.totp_enabled) throw bad('Two-factor sign-in is not on');
    if (!(await verifyPassword(String(body.password || ''), u.pw_hash)) || !verifyTotp(decrypt(u.totp_secret_enc), String(body.code || '').trim())) {
      throw forbidden('Password or code is incorrect');
    }
    db.run('UPDATE users SET totp_enabled = 0, totp_secret_enc = NULL WHERE id = ?', req.ctx.user.id);
    audit(req, 'account.2fa_disabled');
    return { ok: true };
  });

  route('POST', '/api/me/logout-all', { role: 'viewer' }, (req) => {
    db.run('DELETE FROM sessions WHERE user_id = ? AND id_hash != ?', req.ctx.user.id, req.ctx.sessionHash);
    audit(req, 'account.sessions_revoked');
    return { ok: true };
  });

  // --- webhooks ---
  route('GET', '/api/webhooks', { role: 'admin' }, (req) =>
    db.all('SELECT id, url, enabled, last_status, created_at FROM webhooks WHERE org_id = ?', req.ctx.org.id)
      .map((h) => ({ id: h.id, url: h.url, enabled: !!h.enabled, lastStatus: h.last_status, createdAt: h.created_at })));

  route('POST', '/api/webhooks', { role: 'admin' }, async (req, res, body) => {
    const url = str(body.url, 'URL', { min: 8, max: 500 });
    try { await assertPublicUrl(url); } catch (e) { throw bad(`Webhook URL rejected: ${e.message}`); }
    if (db.get('SELECT COUNT(*) n FROM webhooks WHERE org_id = ?', req.ctx.org.id).n >= 5) throw bad('At most 5 webhooks');
    const id = newId(), secret = randomToken(32);
    db.run('INSERT INTO webhooks (id, org_id, url, secret_enc, created_at) VALUES (?, ?, ?, ?, ?)', id, req.ctx.org.id, url, encrypt(secret), Date.now());
    audit(req, 'webhook.created', { id, url });
    return { id, url, secret };
  });

  route('POST', '/api/webhooks/:id/test', { role: 'admin' }, async (req) => {
    if (!db.get('SELECT 1 FROM webhooks WHERE id = ? AND org_id = ?', req.params.id, req.ctx.org.id)) throw notFound();
    const [r] = await engine.deliverWebhooks(req.ctx.org.id, { type: 'test', message: 'Test delivery from Wi-Fi BuildSmith Alert' }, req.params.id);
    return r || { status: 'webhook disabled' };
  });

  route('DELETE', '/api/webhooks/:id', { role: 'admin' }, (req) => {
    const r = db.run('DELETE FROM webhooks WHERE id = ? AND org_id = ?', req.params.id, req.ctx.org.id);
    if (!r.changes) throw notFound();
    audit(req, 'webhook.deleted', { id: req.params.id });
    return { ok: true };
  });

  // --- audit ---
  route('GET', '/api/audit', { role: 'admin' }, (req) =>
    db.all('SELECT actor, action, detail, ip, at FROM audit WHERE org_id = ? ORDER BY at DESC LIMIT 300', req.ctx.org.id)
      .map((a) => ({ ...a, detail: a.detail ? JSON.parse(a.detail) : null })));

  // --- platform operator (you, the landlord) ---
  const platformOnly = (ctx) => {
    if (!(config.platformAdmins.includes(ctx.user.email) && ctx.user.totpEnabled)) throw forbidden('Platform administrators only (2FA required)');
  };
  route('GET', '/api/platform/orgs', { role: 'viewer' }, (req) => {
    platformOnly(req.ctx);
    return db.all(`SELECT o.id, o.name, o.plan, o.created_at,
        (SELECT COUNT(*) FROM users u WHERE u.org_id = o.id) members,
        (SELECT COUNT(*) FROM sensors s WHERE s.org_id = o.id) sensors
      FROM orgs o ORDER BY o.created_at DESC`);
  });
  route('PATCH', '/api/platform/orgs/:id', { role: 'viewer' }, (req, res, body) => {
    platformOnly(req.ctx);
    if (!PLANS[body.plan]) throw bad('Unknown plan');
    const r = db.run('UPDATE orgs SET plan = ? WHERE id = ?', body.plan, req.params.id);
    if (!r.changes) throw notFound();
    audit(req, 'platform.plan_changed', { org: req.params.id, plan: body.plan }, req.params.id);
    return { ok: true };
  });

  // --- sensor ingest (HMAC-signed, no cookies) ---
  route('POST', '/api/ingest', { auth: false, csrf: false, limit: 'ingest', maxBody: 1_000_000 }, (req, res, body) => {
    const sensorId = String(req.headers['x-sensor-id'] || '');
    const ts = Number(req.headers['x-timestamp']);
    const sig = String(req.headers['x-signature'] || '');
    const unauth = new HttpError(401, 'invalid sensor signature');
    if (!sensorId || !Number.isFinite(ts) || !/^[0-9a-f]{64}$/.test(sig)) throw unauth;
    if (Math.abs(Date.now() / 1000 - ts) > 60) throw new HttpError(401, 'timestamp outside the 60 s window — check the sensor clock');
    const sensor = db.get('SELECT * FROM sensors WHERE id = ?', sensorId);
    if (!sensor) throw unauth;
    if (!safeEqual(hmacHex(decrypt(sensor.secret_enc), `${ts}.${req.rawBody}`), sig)) throw unauth;
    if (seenSignatures.has(sig)) throw new HttpError(409, 'replayed request');
    seenSignatures.set(sig, Date.now() + 130_000);

    const frames = Array.isArray(body.frames) ? body.frames : [];
    if (!frames.length || frames.length > 100) throw bad('frames must hold 1–100 frames');
    let last;
    for (const f of frames) {
      if (f && typeof f.rssi === 'number') {
        if (!Number.isFinite(f.rssi) || f.rssi < -120 || f.rssi > 0) throw bad('rssi must be a dBm value between -120 and 0');
        last = engine.ingest(sensor, f.rssi);
        continue;
      }
      const amps = f?.amps;
      if (!Array.isArray(amps) || amps.length < 8 || amps.length > 1024 || !amps.every((v) => typeof v === 'number' && Number.isFinite(v))) {
        throw bad('each frame needs amps (8–1024 finite numbers) or rssi (dBm)');
      }
      last = engine.ingest(sensor, amps);
    }
    db.run('UPDATE sensors SET last_seen = ? WHERE id = ?', Date.now(), sensor.id);
    return { ok: true, accepted: frames.length, state: last };
  });

  // ---------- dispatcher ----------
  async function readBody(req, max) {
    const chunks = [];
    let size = 0;
    for await (const c of req) {
      size += c.length;
      if (size > max) throw new HttpError(413, 'Request body too large');
      chunks.push(c);
    }
    return Buffer.concat(chunks).toString('utf8');
  }

  function sameOrigin(req) {
    const origin = req.headers.origin;
    if (!origin) return req.headers['sec-fetch-site'] ? req.headers['sec-fetch-site'] === 'same-origin' : true;
    if (origin === config.publicOrigin) return true;
    try { return new URL(origin).host === req.headers.host; } catch { return false; }
  }

  async function handleApi(req, res, url) {
    const r = routes.find((x) => x.method === req.method && x.re.test(url.pathname));
    if (!r) {
      if (routes.some((x) => x.re.test(url.pathname))) throw new HttpError(405, 'Method not allowed');
      throw notFound();
    }
    const m = url.pathname.match(r.re);
    req.params = Object.fromEntries(r.keys.map((k, i) => [k, m[i + 1]]));
    req.query = url.searchParams;

    const limiter = r.opts.limit === 'auth' ? authLimiter : r.opts.limit === 'ingest' ? ingestLimiter : apiLimiter;
    const rl = limiter.take(r.opts.limit === 'ingest' ? `ingest:${req.headers['x-sensor-id']}` : `${r.opts.limit || 'api'}:${req.ip}`);
    if (!rl.ok) { res.setHeader('Retry-After', rl.retryAfter); throw new HttpError(429, 'Too many requests, slow down'); }

    const mutating = req.method !== 'GET';
    const authMode = r.opts.auth ?? true;
    if (authMode === true && (!req.ctx || req.ctx.mfaPending)) throw new HttpError(401, 'Please sign in');
    if (authMode === 'mfa' && (!req.ctx || !req.ctx.mfaPending)) throw new HttpError(401, 'Please sign in');
    if (authMode === 'any' && !req.ctx) throw new HttpError(401, 'Please sign in');
    if (r.opts.role) requireRole(req.ctx, r.opts.role);

    if (mutating && r.opts.csrf !== false) {
      if (!sameOrigin(req)) throw forbidden('Cross-site request blocked');
      if (authMode !== false && req.ctx && !safeEqual(req.headers['x-csrf-token'] || '', req.ctx.csrf)) throw forbidden('Security token missing or expired — reload the page');
    }

    let body = {};
    if (mutating) {
      const ct = String(req.headers['content-type'] || '');
      req.rawBody = await readBody(req, r.opts.maxBody || 64 * 1024);
      if (req.rawBody) {
        if (!ct.startsWith('application/json')) throw new HttpError(415, 'Use application/json');
        try { body = JSON.parse(req.rawBody); } catch { throw bad('Malformed JSON'); }
        if (!body || typeof body !== 'object' || Array.isArray(body)) throw bad('Expected a JSON object');
      }
    }
    const result = await r.handler(req, res, body);
    if (r.opts.raw) return;
    sendJson(res, 200, result);
  }

  function sendJson(res, status, data) {
    if (res.headersSent) return;
    const s = JSON.stringify(data ?? {});
    res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', 'content-length': Buffer.byteLength(s) });
    res.end(s);
  }

  async function serveStatic(req, res, url) {
    if (req.method !== 'GET' && req.method !== 'HEAD') throw new HttpError(405, 'Method not allowed');
    let rel = PAGES[url.pathname] ?? decodeURIComponent(url.pathname);
    const file = normalize(join(PUBLIC_DIR, rel));
    if (!file.startsWith(PUBLIC_DIR + '/') || rel.includes('\0')) throw notFound();
    let st;
    try { st = await stat(file); } catch { throw notFound(); }
    if (!st.isFile()) throw notFound();
    const type = TYPES[extname(file)] || 'application/octet-stream';
    const data = await readFile(file);
    res.writeHead(200, {
      'content-type': type, 'content-length': data.length,
      'cache-control': type.startsWith('text/html') ? 'no-store' : 'public, max-age=3600',
    });
    res.end(req.method === 'HEAD' ? undefined : data);
  }

  return async function handler(req, res) {
    req.ip = (config.trustProxy && String(req.headers['x-forwarded-for'] || '').split(',')[0].trim()) || req.socket.remoteAddress || '';
    securityHeaders(res);
    const url = new URL(req.url, 'http://local');
    try {
      if (url.pathname.startsWith('/api/')) {
        req.ctx = loadSession(req);
        await handleApi(req, res, url);
      } else {
        await serveStatic(req, res, url);
      }
    } catch (e) {
      const status = e instanceof HttpError ? e.status : 500;
      if (status === 500) console.error(e);
      if (url.pathname.startsWith('/api/')) sendJson(res, status, { error: status === 500 ? 'Internal error' : e.message });
      else if (!res.headersSent) {
        res.writeHead(status, { 'content-type': 'text/plain; charset=utf-8' });
        res.end(status === 404 ? 'Not found' : 'Error');
      }
    }
  };
}
