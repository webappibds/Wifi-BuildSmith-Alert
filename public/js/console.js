// BuildSmith Alert security console. All user-provided text goes through
// textContent (never innerHTML), so stored data cannot inject markup.
'use strict';

const $ = (id) => document.getElementById(id);
const api = (...a) => BSA.api(...a);

function h(tag, attrs = {}, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (k === 'text') el.textContent = v;
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const kid of kids.flat()) if (kid !== null && kid !== undefined && kid !== false) el.append(kid instanceof Node ? kid : String(kid));
  return el;
}
const fill = (el, nodes) => { el.replaceChildren(...[nodes].flat()); };
const emptyRow = (cols, text) => h('tr', {}, h('td', { colspan: cols, class: 'empty', text }));

const dtf = new Intl.DateTimeFormat('en-GB', { dateStyle: 'medium', timeStyle: 'medium' });
const when = (ms) => (ms ? dtf.format(new Date(ms)) : '–');
function ago(ms) {
  if (!ms) return 'never';
  const s = Math.round((Date.now() - ms) / 1000);
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.round(s / 60)} min ago`;
  if (s < 86400) return `${Math.round(s / 3600)} h ago`;
  return `${Math.round(s / 86400)} d ago`;
}
const dur = (a, b) => { if (!b) return 'ongoing'; const s = Math.round((b - a) / 1000); return s < 60 ? `${s}s` : `${Math.floor(s / 60)}m ${s % 60}s`; };
const sevBadge = (s) => h('span', { class: `badge ${s === 'critical' ? 'danger' : s === 'high' ? 'warn' : 'accent'}`, text: s });

function toast(title, text, kind = '') {
  const t = h('div', { class: `toast ${kind}` }, h('b', { text: title }), h('span', { class: 'muted', text }));
  $('toasts').append(t);
  setTimeout(() => t.remove(), 6000);
}
const fail = (e) => toast('Something went wrong', e.message, 'danger');

const S = { session: null, sites: [], sensors: [], alerts: [], telemetry: { sites: {} }, siteId: null, live: false };
const rank = { viewer: 1, admin: 2, owner: 3 };
const can = (role) => rank[S.session.user.role] >= rank[role];
const site = () => S.sites.find((s) => s.id === S.siteId);

// ---------------- boot ----------------
(async function boot() {
  let s;
  try { s = await api('/api/session'); } catch { s = {}; }
  if (!s.authenticated) { location.replace('/login'); return; }
  S.session = s; BSA.csrf = s.csrf;
  $('user-name').textContent = s.user.name;
  $('user-role').textContent = `${s.user.role} · ${s.org.name}`;
  $('avatar').textContent = s.user.name.split(/\s+/).map((p) => p[0]).join('').slice(0, 2).toUpperCase();
  if (s.org.isDemo) $('demo-badge').classList.remove('hidden');
  if (!can('admin')) document.querySelectorAll('.admin-only').forEach((el) => el.classList.add('hidden'));
  if (!can('owner')) document.querySelectorAll('.owner-only').forEach((el) => el.classList.add('hidden'));
  if (s.platformAdmin) document.querySelector('[data-view=platform]').hidden = false;
  $('logout-btn').addEventListener('click', async () => { await api('/api/auth/logout', { method: 'POST' }).catch(() => {}); location.replace('/login'); });

  await Promise.all([loadSites(), loadSensors(), loadAlerts()]);
  wireForms();
  window.addEventListener('hashchange', route);
  route();
  connectStream();
  requestAnimationFrame(drawRadar);
  setInterval(renderKpis, 5000);
})();

// ---------------- views ----------------
const TITLES = { overview: 'Live radar', alerts: 'Alerts', sensors: 'Sites & sensors', team: 'Team', integrations: 'Integrations', account: 'My security', audit: 'Audit log', org: 'Organisation', platform: 'Platform' };
function route() {
  let v = location.hash.slice(1) || 'overview';
  if (!TITLES[v]) v = 'overview';
  document.querySelectorAll('.view').forEach((el) => el.classList.toggle('active', el.id === `view-${v}`));
  document.querySelectorAll('.side-link').forEach((el) => el.classList.toggle('active', el.dataset.view === v));
  $('view-title').textContent = TITLES[v];
  ({ alerts: renderAlerts, sensors: renderSitesAndSensors, team: loadTeam, integrations: loadHooks, account: renderAccount, audit: loadAudit, org: renderOrg, platform: loadPlatform }[v] || (() => {}))();
}

// ---------------- data ----------------
async function loadSites() {
  S.sites = await api('/api/sites');
  if (!S.sites.find((s) => s.id === S.siteId)) S.siteId = S.sites[0]?.id || null;
  fill($('site-select'), S.sites.length ? S.sites.map((s) => h('option', { value: s.id, text: s.name, selected: s.id === S.siteId })) : [h('option', { text: 'No sites yet' })]);
  fill($('sensor-site'), S.sites.map((s) => h('option', { value: s.id, text: s.name, selected: s.id === S.siteId })));
  renderArm();
}
async function loadSensors() { S.sensors = await api('/api/sensors'); }
async function loadAlerts() { S.alerts = await api('/api/alerts?limit=200'); renderRecent(); renderKpis(); }

$('site-select').addEventListener('change', (e) => { S.siteId = e.target.value; renderArm(); renderRecent(); renderKpis(); renderSitesAndSensors(); });

// ---------------- overview ----------------
function renderArm() {
  const s = site();
  $('arm-site').textContent = s ? s.name : 'Add a site to begin';
  $('arm-state').textContent = s ? (s.armed ? 'ARMED' : 'DISARMED') : '–';
  $('arm-state').className = `arm-state ${s ? (s.armed ? 'armed' : 'disarmed') : ''}`;
  $('arm-toggle').checked = !!s?.armed;
  $('arm-toggle').disabled = !s || !can('admin');
  $('recal-btn').disabled = !s || !can('admin');
  $('sens-site').textContent = s ? s.name : 'this site';
  $('sens-range').value = s?.sensitivity ?? 5;
  $('sens-val').textContent = s?.sensitivity ?? 5;
  $('sens-range').disabled = !s || !can('admin');
  if (!s?.armed) $('intrusion-banner').classList.remove('show');
}

$('arm-toggle').addEventListener('change', async (e) => {
  const s = site(); if (!s) return;
  try {
    await api(`/api/sites/${s.id}/arm`, { method: 'POST', body: { armed: e.target.checked } });
    s.armed = e.target.checked; renderArm(); renderKpis();
    toast(s.armed ? 'Site armed' : 'Site disarmed', s.name, s.armed ? 'danger' : 'ok');
  } catch (err) { e.target.checked = !e.target.checked; fail(err); }
});
$('recal-btn').addEventListener('click', async () => {
  const s = site(); if (!s) return;
  try { await api(`/api/sites/${s.id}/recalibrate`, { method: 'POST' }); toast('Recalibrating', 'Keep the area still for about 5 seconds.'); } catch (e) { fail(e); }
});

function liveSensors() { return S.telemetry.sites[S.siteId]?.sensors || []; }

function renderSensorLive() {
  const list = liveSensors();
  if (!list.length) { fill($('sensor-live'), h('p', { class: 'empty', text: 'No sensors on this site yet.' })); return; }
  fill($('sensor-live'), list.map((s) => {
    const bar = h('i', { class: s.motion ? 'hot' : '' });
    bar.style.width = `${s.level}%`;
    const state = !s.online ? h('span', { class: 'badge', text: 'offline' })
      : s.calibrating ? h('span', { class: 'badge warn', text: 'calibrating' })
      : s.motion ? h('span', { class: 'badge danger', text: 'motion' })
      : h('span', { class: 'badge ok', text: 'quiet' });
    return h('div', { class: 'sensor-row' }, h('span', { text: s.name }), h('div', { class: 'meter' }, bar), state);
  }));
}

function renderRecent() {
  const list = S.alerts.filter((a) => a.siteId === S.siteId).slice(0, 6);
  if (!list.length) { fill($('recent-alerts'), h('p', { class: 'empty', text: 'No alerts. All quiet.' })); return; }
  fill($('recent-alerts'), list.map((a) => h('div', { class: 'alert-item' },
    sevBadge(a.severity),
    h('div', {}, h('b', { text: a.sensorName || 'Sensor' }), h('div', { class: 'faint mono', text: when(a.startedAt) })),
    a.ackAt ? h('span', { class: 'faint', text: '✓ ack' }) : h('button', { class: 'btn btn-sm', type: 'button', text: 'Acknowledge', onclick: () => ack(a.id) }),
  )));
}

function renderKpis() {
  const s = site();
  const live = liveSensors();
  $('kpi-status').textContent = s ? (s.armed ? 'Armed' : 'Disarmed') : '–';
  $('kpi-online').textContent = `${live.filter((x) => x.online).length} / ${live.length}`;
  $('kpi-alerts').textContent = String(S.alerts.filter((a) => a.siteId === S.siteId && a.startedAt > Date.now() - 86400_000).length);
  $('kpi-moving').textContent = String(live.filter((x) => x.motion).length);
}

async function ack(id) {
  try { await api(`/api/alerts/${id}/ack`, { method: 'POST' }); const a = S.alerts.find((x) => x.id === id); if (a) { a.ackAt = Date.now(); a.ackBy = S.session.user.name; } renderRecent(); renderAlerts(); $('intrusion-banner').classList.remove('show'); }
  catch (e) { fail(e); }
}

// ---------------- live stream ----------------
function connectStream() {
  const es = new EventSource('/api/stream');
  const badge = $('live-badge');
  es.onopen = () => { badge.className = 'badge ok'; fill(badge, [h('span', { class: 'dot pulse' }), ' Live']); };
  es.onerror = () => {
    badge.className = 'badge warn'; fill(badge, [h('span', { class: 'dot' }), ' Reconnecting']);
    api('/api/session').then((s) => { if (!s.authenticated) location.replace('/login'); }).catch(() => {});
  };
  es.addEventListener('telemetry', (e) => { S.telemetry = JSON.parse(e.data); renderSensorLive(); renderKpis(); });
  es.addEventListener('alert', (e) => {
    const a = JSON.parse(e.data);
    S.alerts.unshift({ id: a.id, siteId: a.siteId, sensorName: a.sensorName, severity: a.severity, peak: a.peak, startedAt: a.startedAt });
    renderRecent(); renderKpis(); renderAlerts();
    toast(`Intrusion · ${a.sensorName}`, `${a.siteName} · severity ${a.severity}`, 'danger');
    if (a.siteId === S.siteId) {
      $('intrusion-text').textContent = `INTRUSION DETECTED: ${a.sensorName}, ${a.siteName} (${new Date(a.startedAt).toLocaleTimeString('en-GB')})`;
      $('intrusion-banner').classList.add('show');
    }
    beep();
  });
  es.addEventListener('alert-ended', (e) => { const d = JSON.parse(e.data); const a = S.alerts.find((x) => x.id === d.id); if (a) a.endedAt = d.endedAt; renderAlerts(); });
  es.addEventListener('alert-ack', (e) => { const d = JSON.parse(e.data); const a = S.alerts.find((x) => x.id === d.id); if (a) { a.ackAt = Date.now(); a.ackBy = d.by; } renderRecent(); renderAlerts(); });
  es.addEventListener('site', (e) => { const d = JSON.parse(e.data); const s = S.sites.find((x) => x.id === d.id); if (s) { s.armed = d.armed; renderArm(); renderKpis(); } });
}

let audioCtx;
document.addEventListener('pointerdown', () => { try { audioCtx ??= new AudioContext(); } catch { /* no audio */ } }, { once: true });
function beep() {
  if (!audioCtx) return;
  const t = audioCtx.currentTime;
  for (let i = 0; i < 3; i++) {
    const o = audioCtx.createOscillator(), g = audioCtx.createGain();
    o.type = 'square'; o.frequency.value = 880;
    g.gain.setValueAtTime(0.0001, t + i * 0.25); g.gain.exponentialRampToValueAtTime(0.08, t + i * 0.25 + 0.02); g.gain.exponentialRampToValueAtTime(0.0001, t + i * 0.25 + 0.18);
    o.connect(g).connect(audioCtx.destination); o.start(t + i * 0.25); o.stop(t + i * 0.25 + 0.2);
  }
}

// ---------------- radar ----------------
const css = (v) => getComputedStyle(document.documentElement).getPropertyValue(v).trim();
const glow = new Map(); // sensor id → last lit intensity (afterglow)
function drawRadar(ts) {
  requestAnimationFrame(drawRadar);
  const cv = $('radar');
  if (!cv.offsetParent) return;
  const dpr = Math.min(2, window.devicePixelRatio || 1);
  const size = Math.round(cv.clientWidth * dpr);
  if (cv.width !== size) { cv.width = size; cv.height = size; }
  const g = cv.getContext('2d');
  const W = size, c = W / 2, R = W / 2 - 18 * dpr;
  const accent = css('--accent') || '#2dd4bf', danger = css('--danger') || '#f43f5e', gold = css('--gold') || '#d4a847';
  const sensors = liveSensors();
  const range = Math.max(8, ...sensors.map((s) => Math.hypot(s.x, s.y) + 2));
  const px = (m) => (m / range) * R;

  g.clearRect(0, 0, W, W);
  const bg = g.createRadialGradient(c, c, 0, c, c, R);
  bg.addColorStop(0, '#0c2230'); bg.addColorStop(1, '#050a14');
  g.fillStyle = bg; g.beginPath(); g.arc(c, c, R, 0, Math.PI * 2); g.fill();

  g.strokeStyle = 'rgba(45,212,191,.18)'; g.lineWidth = dpr;
  g.font = `${11 * dpr}px ui-monospace, monospace`; g.fillStyle = 'rgba(147,164,195,.6)';
  for (let m = 2; m <= range; m += 2) { g.beginPath(); g.arc(c, c, px(m), 0, Math.PI * 2); g.stroke(); g.fillText(`${m}m`, c + px(m) * 0.707 + 4, c - px(m) * 0.707); }
  g.beginPath(); g.moveTo(c - R, c); g.lineTo(c + R, c); g.moveTo(c, c - R); g.lineTo(c, c + R); g.stroke();
  g.fillText('N', c - 4 * dpr, c - R + 14 * dpr);

  // sweep
  const ang = ((ts || 0) / 4000) * Math.PI * 2;
  if (g.createConicGradient) {
    const sw = g.createConicGradient(ang - Math.PI / 2 - 0.4 * Math.PI, c, c);
    sw.addColorStop(0, 'rgba(45,212,191,0)'); sw.addColorStop(0.2, 'rgba(45,212,191,.32)'); sw.addColorStop(0.2001, 'rgba(45,212,191,0)');
    g.fillStyle = sw; g.beginPath(); g.arc(c, c, R, 0, Math.PI * 2); g.fill();
  }
  g.strokeStyle = 'rgba(45,212,191,.7)'; g.lineWidth = 1.5 * dpr;
  g.beginPath(); g.moveTo(c, c); g.lineTo(c + Math.cos(ang - Math.PI / 2) * R, c + Math.sin(ang - Math.PI / 2) * R); g.stroke();
  g.beginPath(); g.arc(c, c, R, 0, Math.PI * 2); g.strokeStyle = 'rgba(45,212,191,.5)'; g.stroke();

  // router at centre
  g.fillStyle = gold; g.fillRect(c - 6 * dpr, c - 6 * dpr, 12 * dpr, 12 * dpr);
  g.fillStyle = 'rgba(230,237,247,.8)'; g.fillText('Wi-Fi router', c + 10 * dpr, c + 18 * dpr);

  // sensors
  const pulse = (Math.sin((ts || 0) / 180) + 1) / 2;
  for (const s of sensors) {
    const x = c + px(s.x), y = c - px(s.y);
    const prev = glow.get(s.id) || 0;
    const lit = Math.max(s.motion ? s.level / 100 : 0, prev * 0.97);
    glow.set(s.id, lit);
    if (lit > 0.02) {
      const rr = (14 + lit * 50 + pulse * 10) * dpr;
      const gr = g.createRadialGradient(x, y, 0, x, y, rr);
      gr.addColorStop(0, `rgba(244,63,94,${0.55 * lit + 0.1})`); gr.addColorStop(1, 'rgba(244,63,94,0)');
      g.fillStyle = gr; g.beginPath(); g.arc(x, y, rr, 0, Math.PI * 2); g.fill();
      g.strokeStyle = `rgba(244,63,94,${0.6 * lit})`; g.beginPath(); g.arc(x, y, rr * 0.8, 0, Math.PI * 2); g.stroke();
    }
    g.fillStyle = !s.online ? '#5d6e8e' : s.motion ? danger : accent;
    g.beginPath(); g.arc(x, y, 7 * dpr, 0, Math.PI * 2); g.fill();
    g.strokeStyle = '#050a14'; g.lineWidth = 2 * dpr; g.stroke();
    g.fillStyle = 'rgba(230,237,247,.92)'; g.font = `600 ${12 * dpr}px system-ui, sans-serif`;
    g.fillText(s.name, x + 11 * dpr, y - 9 * dpr);
    g.font = `${10 * dpr}px ui-monospace, monospace`; g.fillStyle = 'rgba(147,164,195,.85)';
    g.fillText(s.online ? (s.calibrating ? 'calibrating' : `${s.level}%`) : 'offline', x + 11 * dpr, y + 5 * dpr);
  }

  // estimated position
  const est = S.telemetry.sites[S.siteId]?.estimate;
  if (est) {
    const x = c + px(est.x), y = c - px(est.y);
    g.strokeStyle = gold; g.lineWidth = 2 * dpr;
    for (let i = 0; i < 2; i++) { g.globalAlpha = 1 - (pulse + i) / 2.2; g.beginPath(); g.arc(x, y, (12 + (pulse + i) * 18) * dpr, 0, Math.PI * 2); g.stroke(); }
    g.globalAlpha = 1; g.fillStyle = gold; g.beginPath(); g.arc(x, y, 5 * dpr, 0, Math.PI * 2); g.fill();
    g.font = `700 ${11 * dpr}px ui-monospace, monospace`; g.fillText('MOVEMENT', x + 10 * dpr, y + 22 * dpr);
  }

  const s = site();
  g.font = `800 ${13 * dpr}px ui-monospace, monospace`;
  g.fillStyle = s?.armed ? danger : '#22c55e';
  g.fillText(s ? (s.armed ? '● ARMED' : '● DISARMED') : 'NO SITE', 12 * dpr, 22 * dpr);
}

// ---------------- alerts ----------------
function renderAlerts() {
  const rows = S.alerts.filter((a) => !S.siteId || a.siteId === S.siteId);
  if (!rows.length) { fill($('alerts-body'), emptyRow(7, 'No alerts recorded for this site.')); return; }
  fill($('alerts-body'), rows.map((a) => h('tr', {},
    h('td', { class: 'mono', text: when(a.startedAt) }), h('td', { text: a.sensorName || '–' }), h('td', {}, sevBadge(a.severity)),
    h('td', { class: 'mono', text: `${Number(a.peak).toFixed(1)}σ` }), h('td', { text: dur(a.startedAt, a.endedAt) }),
    h('td', { text: a.ackAt ? `${a.ackBy} · ${ago(a.ackAt)}` : '–' }),
    h('td', {}, a.ackAt ? '' : h('button', { class: 'btn btn-sm', type: 'button', text: 'Acknowledge', onclick: () => ack(a.id) })),
  )));
}

// ---------------- sites & sensors ----------------
function renderSitesAndSensors() {
  fill($('sites-body'), S.sites.length ? S.sites.map((s) => h('tr', {},
    h('td', {}, h('a', { href: '#sensors', text: s.name, onclick: () => { S.siteId = s.id; $('site-select').value = s.id; renderArm(); renderSitesAndSensors(); } }),
      s.id === S.siteId ? h('span', { class: 'faint', text: ' (selected)' }) : ''),
    h('td', {}, h('span', { class: `badge ${s.armed ? 'danger' : 'ok'}`, text: s.armed ? 'armed' : 'disarmed' })),
    h('td', { text: `${s.sensitivity}/10` }),
    h('td', {}, can('owner') ? h('button', { class: 'btn btn-sm btn-danger', type: 'button', text: 'Delete', onclick: () => deleteSite(s) }) : ''),
  )) : emptyRow(4, 'No sites yet. Add your first one below.'));

  const names = Object.fromEntries(S.sites.map((s) => [s.id, s.name]));
  fill($('sensors-body'), S.sensors.length ? S.sensors.map((s) => h('tr', {},
    h('td', {}, s.name, s.simulated ? h('span', { class: 'badge gold', text: 'sim' }) : ''),
    h('td', { text: names[s.siteId] || '–' }),
    h('td', { class: 'mono', text: `${s.x}, ${s.y}` }),
    h('td', { text: ago(s.lastSeen) }),
    h('td', { class: 'mono faint', text: s.id }),
    h('td', {}, can('admin') ? [
      h('button', { class: 'btn btn-sm', type: 'button', text: 'New key', onclick: () => rotate(s) }), ' ',
      h('button', { class: 'btn btn-sm btn-danger', type: 'button', text: 'Remove', onclick: () => deleteSensor(s) }),
    ] : ''),
  )) : emptyRow(6, 'No sensors yet.'));
}

async function deleteSite(s) {
  if (!confirm(`Delete site "${s.name}" with all its sensors and alerts? This cannot be undone.`)) return;
  try { await api(`/api/sites/${s.id}`, { method: 'DELETE' }); await Promise.all([loadSites(), loadSensors()]); renderSitesAndSensors(); toast('Site deleted', s.name); } catch (e) { fail(e); }
}
async function deleteSensor(s) {
  if (!confirm(`Remove sensor "${s.name}"? It will stop being able to send data.`)) return;
  try { await api(`/api/sensors/${s.id}`, { method: 'DELETE' }); await loadSensors(); renderSitesAndSensors(); toast('Sensor removed', s.name); } catch (e) { fail(e); }
}
async function rotate(s) {
  if (!confirm(`Issue a new key for "${s.name}"? The old key stops working immediately.`)) return;
  try { const r = await api(`/api/sensors/${s.id}/rotate`, { method: 'POST' }); showSecret(`New signing key for sensor "${s.name}".`, r.secret, ingestHelp(s.id, r.secret)); } catch (e) { fail(e); }
}

function ingestHelp(id, secret) {
  return `# This laptop as the sensor (uses its own Wi-Fi signal strength, no extra hardware):
npm run laptop -- --url ${location.origin} --id ${id} --secret ${secret}

# Simulated sensor (from the project folder):
npm run sensor:sim -- --url ${location.origin} --id ${id} --secret ${secret}

# Bridge a RuView / ESP32 sensing server:
npm run bridge:ruview -- --url ${location.origin} --id ${id} --secret ${secret} \\
  --ruview http://127.0.0.1:3000 --ruview-token $RUVIEW_API_TOKEN`;
}

function showSecret(intro, secret, help) {
  $('secret-intro').textContent = `${intro} It is shown only once. We store it encrypted and can never display it again.`;
  $('secret-value').textContent = secret;
  $('secret-help').textContent = help || '';
  $('secret-help').classList.toggle('hidden', !help);
  $('secret-dialog').showModal();
}

// ---------------- team ----------------
async function loadTeam() {
  try {
    const team = await api('/api/team');
    fill($('team-body'), team.map((m) => h('tr', {},
      h('td', { text: m.name }), h('td', { class: 'mono', text: m.email }),
      h('td', {}, can('owner') && m.id !== S.session.user.id
        ? h('select', { 'aria-label': `Role for ${m.name}`, onchange: async (e) => { try { await api(`/api/team/${m.id}`, { method: 'PATCH', body: { role: e.target.value } }); toast('Role updated', `${m.name} is now ${e.target.value}`, 'ok'); } catch (err) { fail(err); loadTeam(); } } },
          ['owner', 'admin', 'viewer'].map((r) => h('option', { value: r, text: r, selected: r === m.role })))
        : h('span', { class: 'badge', text: m.role })),
      h('td', {}, h('span', { class: `badge ${m.twoFactor ? 'ok' : 'warn'}`, text: m.twoFactor ? 'on' : 'off' })),
      h('td', { text: ago(m.lastLoginAt) }),
      h('td', {}, can('owner') && m.id !== S.session.user.id ? h('button', { class: 'btn btn-sm btn-danger', type: 'button', text: 'Remove', onclick: async () => {
        if (!confirm(`Remove ${m.name} from the organisation?`)) return;
        try { await api(`/api/team/${m.id}`, { method: 'DELETE' }); loadTeam(); } catch (e) { fail(e); }
      } }) : ''),
    )));
  } catch (e) { fail(e); }
}

// ---------------- integrations ----------------
async function loadHooks() {
  $('ingest-example').textContent = `POST ${location.origin}/api/ingest
Content-Type: application/json
X-Sensor-Id:  <sensor id>
X-Timestamp:  <unix seconds>
X-Signature:  hex(HMAC-SHA256(sensor_secret, X-Timestamp + "." + raw_body))

{"frames":[{"amps":[18.2, 19.7, 21.0, … one amplitude per sub-carrier …]}]}
   or, laptop mode (signal strength only):  {"frames":[{"rssi":-56},{"rssi":-55}]}

# Up to 100 frames per request, 8–1024 sub-carriers each, ~10 frames/s per sensor.
# Requests older than 60 s, or replayed, are rejected.`;
  if (!can('admin')) return;
  try {
    const hooks = await api('/api/webhooks');
    fill($('hooks-body'), hooks.length ? hooks.map((w) => h('tr', {},
      h('td', { class: 'mono', text: w.url }), h('td', { class: 'faint', text: w.lastStatus || 'not yet used' }),
      h('td', {},
        h('button', { class: 'btn btn-sm', type: 'button', text: 'Send test', onclick: async () => { try { const r = await api(`/api/webhooks/${w.id}/test`, { method: 'POST' }); toast('Test sent', r.status); loadHooks(); } catch (e) { fail(e); } } }), ' ',
        h('button', { class: 'btn btn-sm btn-danger', type: 'button', text: 'Delete', onclick: async () => { try { await api(`/api/webhooks/${w.id}`, { method: 'DELETE' }); loadHooks(); } catch (e) { fail(e); } } })),
    )) : emptyRow(3, 'No webhooks yet.'));
  } catch (e) { fail(e); }
}

// ---------------- account ----------------
function renderAccount() {
  const on = S.session.user.totpEnabled;
  $('totp-state').textContent = on ? 'Two-factor sign-in is ON. Your account is protected by a second factor.' : 'Two-factor sign-in is OFF. Turn it on: it is the single best protection for an alarm console.';
  $('totp-start').classList.toggle('hidden', on);
  $('totp-off').classList.toggle('hidden', !on);
}

// ---------------- audit ----------------
async function loadAudit() {
  if (!can('admin')) { fill($('audit-body'), emptyRow(5, 'Only admins and owners can view the audit log.')); return; }
  try {
    const rows = await api('/api/audit');
    fill($('audit-body'), rows.length ? rows.map((r) => h('tr', {},
      h('td', { class: 'mono', text: when(r.at) }), h('td', { text: r.actor || 'system' }), h('td', {}, h('span', { class: `badge ${/failed|deleted|removed|disarmed/.test(r.action) ? 'warn' : 'accent'}`, text: r.action })),
      h('td', { class: 'faint mono', text: r.detail ? JSON.stringify(r.detail) : '' }), h('td', { class: 'mono faint', text: r.ip || '' }),
    )) : emptyRow(5, 'Nothing recorded yet.'));
  } catch (e) { fail(e); }
}

// ---------------- organisation ----------------
function renderOrg() {
  const o = S.session.org;
  $('org-name').value = o.name; $('org-ret').value = o.retentionDays; $('org-ret').max = o.limits.retentionMax;
  $('org-name').disabled = $('org-ret').disabled = !can('owner');
  $('plan-name').textContent = o.limits.label;
  fill($('plan-limits'), [
    h('li', { text: `${o.limits.sites} site(s)` }), h('li', { text: `${o.limits.sensors} sensors` }),
    h('li', { text: `${o.limits.members} team members` }), h('li', { text: `Up to ${o.limits.retentionMax} days of alert history` }),
  ]);
}

async function loadPlatform() {
  try {
    const orgs = await api('/api/platform/orgs');
    fill($('platform-body'), orgs.map((o) => h('tr', {},
      h('td', { text: o.name }), h('td', { text: o.members }), h('td', { text: o.sensors }), h('td', { class: 'mono', text: when(o.created_at) }),
      h('td', {}, h('select', { 'aria-label': `Plan for ${o.name}`, onchange: async (e) => { try { await api(`/api/platform/orgs/${o.id}`, { method: 'PATCH', body: { plan: e.target.value } }); toast('Plan changed', `${o.name} → ${e.target.value}`, 'ok'); } catch (err) { fail(err); } } },
        ['starter', 'pro', 'enterprise'].map((p) => h('option', { value: p, text: p, selected: p === o.plan })))),
    )));
  } catch (e) { fail(e); }
}

// ---------------- forms ----------------
function wireForms() {
  $('sens-range').addEventListener('input', (e) => { $('sens-val').textContent = e.target.value; });
  $('sens-range').addEventListener('change', async (e) => {
    const s = site(); if (!s) return;
    try { const r = await api(`/api/sites/${s.id}`, { method: 'PATCH', body: { sensitivity: Number(e.target.value) } }); s.sensitivity = r.sensitivity; toast('Sensitivity saved', `${s.name}: ${r.sensitivity}/10`, 'ok'); } catch (err) { fail(err); }
  });

  $('site-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const s = await api('/api/sites', { method: 'POST', body: { name: $('site-name').value, consent: $('site-consent').checked } });
      S.siteId = s.id; $('site-name').value = ''; $('site-consent').checked = false;
      await loadSites(); renderSitesAndSensors(); toast('Site added', s.name, 'ok');
    } catch (err) { fail(err); }
  });

  $('sensor-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const r = await api('/api/sensors', { method: 'POST', body: { siteId: $('sensor-site').value, name: $('sensor-name').value, x: Number($('sensor-x').value), y: Number($('sensor-y').value) } });
      $('sensor-name').value = '';
      await loadSensors(); renderSitesAndSensors();
      showSecret(`Signing key for sensor "${r.sensor.name}" (ID ${r.sensor.id}).`, r.secret, ingestHelp(r.sensor.id, r.secret));
    } catch (err) { fail(err); }
  });

  $('invite-btn').addEventListener('click', async () => {
    try { const r = await api('/api/team/invites', { method: 'POST', body: { role: $('invite-role').value } }); $('invite-out').textContent = r.link; $('invite-out').classList.remove('hidden'); toast('Invite link created', `Valid for ${r.expiresInDays} days, single use.`, 'ok'); } catch (e) { fail(e); }
  });

  $('hook-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try { const r = await api('/api/webhooks', { method: 'POST', body: { url: $('hook-url').value } }); $('hook-url').value = ''; loadHooks(); showSecret(`Signing secret for webhook ${r.url}.`, r.secret, 'Verify: HMAC-SHA256(secret, t + "." + raw_body) == v1 from the X-BSA-Signature header, and reject t older than 5 minutes.'); } catch (err) { fail(err); }
  });

  $('totp-start').addEventListener('click', async () => {
    try { const r = await api('/api/me/totp/setup', { method: 'POST' }); $('totp-secret').textContent = r.secret.replace(/(.{4})/g, '$1 ').trim(); $('totp-uri').textContent = r.uri; $('totp-setup').classList.remove('hidden'); $('totp-code').focus(); } catch (e) { fail(e); }
  });
  $('totp-enable').addEventListener('click', async () => {
    try { await api('/api/me/totp/enable', { method: 'POST', body: { code: $('totp-code').value.trim() } }); S.session.user.totpEnabled = true; $('totp-setup').classList.add('hidden'); renderAccount(); toast('Two-factor sign-in is on', 'You will be asked for a code at each sign-in.', 'ok'); } catch (e) { fail(e); }
  });
  $('totp-off').addEventListener('submit', async (e) => {
    e.preventDefault();
    try { await api('/api/me/totp/disable', { method: 'POST', body: { password: $('off-pw').value, code: $('off-code').value.trim() } }); S.session.user.totpEnabled = false; renderAccount(); toast('Two-factor sign-in turned off', '', 'danger'); } catch (err) { fail(err); }
  });
  $('pw-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try { await api('/api/me/password', { method: 'POST', body: { current: $('pw-cur').value, next: $('pw-new').value } }); $('pw-cur').value = $('pw-new').value = ''; toast('Password changed', 'Other sessions were signed out.', 'ok'); } catch (err) { fail(err); }
  });
  $('logout-all').addEventListener('click', async () => {
    try { await api('/api/me/logout-all', { method: 'POST' }); toast('Done', 'All other sessions were signed out.', 'ok'); } catch (e) { fail(e); }
  });

  $('org-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try { await api('/api/org', { method: 'PATCH', body: { name: $('org-name').value, retentionDays: Number($('org-ret').value) } }); S.session.org.name = $('org-name').value; S.session.org.retentionDays = Number($('org-ret').value); toast('Saved', 'Organisation settings updated.', 'ok'); } catch (err) { fail(err); }
  });
  $('export-btn').addEventListener('click', async () => {
    try {
      const data = await api('/api/org/export');
      const url = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' }));
      const a = h('a', { href: url, download: `buildsmith-alert-export-${new Date().toISOString().slice(0, 10)}.json` });
      document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(url), 2000);
    } catch (e) { fail(e); }
  });
  $('delete-org').addEventListener('submit', async (e) => {
    e.preventDefault();
    if (!confirm('Permanently delete this organisation, its sites, sensors, alerts and members? This cannot be undone.')) return;
    try { await api('/api/org', { method: 'DELETE', body: { password: $('del-pw').value } }); location.replace('/'); } catch (err) { fail(err); }
  });
}
