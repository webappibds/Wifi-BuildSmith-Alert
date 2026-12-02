import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import { start, client } from './helpers.js';
import { makeLinkModel } from '../src/simulator.js';

let app;
before(async () => { app = await start(); });
after(() => app.close());

const sign = (secret, ts, body) => createHmac('sha256', secret).update(`${ts}.${body}`).digest('hex');
async function ingest(base, id, secret, frames, { ts = Math.floor(Date.now() / 1000), sig } = {}) {
  const body = JSON.stringify({ frames });
  const res = await fetch(`${base}/api/ingest`, { method: 'POST', body, headers: { 'content-type': 'application/json', 'x-sensor-id': id, 'x-timestamp': String(ts), 'x-signature': sig ?? sign(secret, ts, body) } });
  return { status: res.status, data: await res.json() };
}

test('security headers are sent on every response', async () => {
  const r = await fetch(`${app.base}/`);
  assert.equal(r.status, 200);
  assert.match(r.headers.get('content-security-policy'), /script-src 'self'/);
  assert.equal(r.headers.get('x-frame-options'), 'DENY');
  assert.equal(r.headers.get('x-content-type-options'), 'nosniff');
  const t = await fetch(`${app.base}/..%2fpackage.json`);
  assert.equal(t.status, 404, 'no path traversal');
});

test('full tenant flow: isolation, CSRF, roles, signed ingest and alerts', async () => {
  const a = client(app.base), b = client(app.base);
  assert.equal((await a.register('Alpha Ltd', 'owner@alpha.test')).status, 200);
  assert.equal((await b.register('Beta Ltd', 'owner@beta.test')).status, 200);

  // consent is required to create a site
  assert.equal((await a.req('/api/sites', { method: 'POST', body: { name: 'HQ' } })).status, 400);
  const site = (await a.req('/api/sites', { method: 'POST', body: { name: 'HQ', consent: true } })).data;
  assert.ok(site.id);

  // CSRF: missing token and foreign origin are both refused
  assert.equal((await a.req('/api/sites', { method: 'POST', body: { name: 'X', consent: true }, noCsrf: true })).status, 403);
  assert.equal((await a.req('/api/sites', { method: 'POST', body: { name: 'X', consent: true }, origin: 'https://evil.test' })).status, 403);

  const { sensor, secret } = (await a.req('/api/sensors', { method: 'POST', body: { siteId: site.id, name: 'Door', x: 2, y: 1 } })).data;
  assert.ok(sensor.id && secret);

  // tenant isolation
  assert.deepEqual((await b.req('/api/sensors')).data, []);
  assert.equal((await b.req(`/api/sensors/${sensor.id}`, { method: 'PATCH', body: { name: 'pwned' } })).status, 404);
  assert.equal((await b.req(`/api/sites/${site.id}/arm`, { method: 'POST', body: { armed: false } })).status, 404);
  assert.equal((await b.req('/api/sensors', { method: 'POST', body: { siteId: site.id, name: 'Sneaky' } })).status, 404);

  // unauthenticated access is refused
  assert.equal((await fetch(`${app.base}/api/sites`)).status, 401);

  // ingest: bad signature, stale timestamp, replay
  const m = makeLinkModel(56, 3);
  assert.equal((await ingest(app.base, sensor.id, secret, [{ amps: m.frame(0, 0) }], { sig: 'a'.repeat(64) })).status, 401);
  assert.equal((await ingest(app.base, sensor.id, secret, [{ amps: m.frame(0, 0) }], { ts: Math.floor(Date.now() / 1000) - 600 })).status, 401);
  const ts = Math.floor(Date.now() / 1000);
  const frames = [{ amps: m.frame(0, 0) }];
  const body = JSON.stringify({ frames });
  const sig = sign(secret, ts, body);
  assert.equal((await ingest(app.base, sensor.id, secret, frames, { ts, sig })).status, 200);
  assert.equal((await ingest(app.base, sensor.id, secret, frames, { ts, sig })).status, 409);

  // arm, calibrate on a still link, then walk through it → alert
  assert.equal((await a.req(`/api/sites/${site.id}/arm`, { method: 'POST', body: { armed: true } })).status, 200);
  let t = 0;
  const batch = (n, d) => Array.from({ length: n }, () => ({ amps: m.frame((t += 0.1), d) }));
  for (let i = 0; i < 2; i++) assert.equal((await ingest(app.base, sensor.id, secret, batch(50, 0))).status, 200);
  const moving = await ingest(app.base, sensor.id, secret, batch(40, 1));
  assert.equal(moving.data.state.motion, true);
  const alerts = (await a.req('/api/alerts')).data;
  assert.equal(alerts.length, 1);
  assert.equal(alerts[0].sensorName, 'Door');
  assert.deepEqual((await b.req('/api/alerts')).data, [], 'other tenant sees no alerts');

  // laptop mode: the same sensor can report RSSI instead of CSI
  assert.equal((await ingest(app.base, sensor.id, secret, [{ rssi: -55 }, { rssi: -56 }])).status, 200);
  assert.equal((await ingest(app.base, sensor.id, secret, [{ rssi: 12 }])).status, 400);

  // roles: a viewer cannot add sensors or arm
  const inv = (await a.req('/api/team/invites', { method: 'POST', body: { role: 'viewer' } })).data;
  const token = new URL(inv.link).hash.split('=')[1];
  const v = client(app.base);
  assert.equal((await v.register('', 'viewer@alpha.test', { invite: token })).status, 200);
  assert.equal((await v.req('/api/sensors', { method: 'POST', body: { siteId: site.id, name: 'V' } })).status, 403);
  assert.equal((await v.req(`/api/sites/${site.id}/arm`, { method: 'POST', body: { armed: false } })).status, 403);
  assert.equal((await v.req(`/api/alerts/${alerts[0].id}/ack`, { method: 'POST' })).status, 200);
  // invite links are single use
  assert.equal((await client(app.base).register('', 'again@alpha.test', { invite: token })).status, 400);

  // audit trail recorded the important actions
  const audit = (await a.req('/api/audit')).data.map((x) => x.action);
  for (const act of ['org.created', 'site.created', 'sensor.created', 'site.armed', 'member.joined', 'alert.acknowledged']) assert.ok(audit.includes(act), act);
});

test('login: generic errors and lockout after repeated failures', async () => {
  const c = client(app.base);
  await c.register('Gamma', 'owner@gamma.test');
  const anon = client(app.base);
  const unknown = await anon.req('/api/auth/login', { method: 'POST', body: { email: 'nobody@gamma.test', password: 'whatever-123456' } });
  const wrong = await anon.req('/api/auth/login', { method: 'POST', body: { email: 'owner@gamma.test', password: 'wrong-password-1' } });
  assert.equal(unknown.status, 401); assert.equal(wrong.status, 401);
  assert.equal(unknown.data.error, wrong.data.error, 'same message whether or not the account exists');
  for (let i = 0; i < 8; i++) await anon.req('/api/auth/login', { method: 'POST', body: { email: 'owner@gamma.test', password: 'wrong-password-1' } });
  const locked = await anon.req('/api/auth/login', { method: 'POST', body: { email: 'owner@gamma.test', password: 'correct-horse-battery-1' } });
  assert.equal(locked.status, 429);
});
