// Live state: one LinkDetector per sensor, alert lifecycle, live stream (SSE)
// and outgoing webhooks. Everything is keyed by organisation so tenants never
// see each other's data.
import { lookup } from 'node:dns/promises';
import { isIP } from 'node:net';
import { LinkDetector, RssiDetector, estimatePosition, severityFor } from './detector.js';
import { decrypt, hmacHex, newId } from './security.js';
import { config } from './config.js';

const ALERT_COOLDOWN_MS = 20_000;

export class Engine {
  constructor(db) {
    this.db = db;
    this.links = new Map();      // sensorId → { det, sensor, state, lastAlertAt, openAlertId }
    this.streams = new Map();    // orgId → Set<res>
    this.dirtyOrgs = new Set();
    this.tick = setInterval(() => this.flushTelemetry(), 250);
    this.heartbeat = setInterval(() => this.broadcastAll(': keep-alive\n\n'), 25_000);
    this.tick.unref(); this.heartbeat.unref();
  }

  stop() { clearInterval(this.tick); clearInterval(this.heartbeat); }

  /** @param {'csi'|'rssi'} kind which detector the incoming samples need */
  link(sensor, kind = 'csi') {
    let l = this.links.get(sensor.id);
    if (!l || l.kind !== kind) {
      const site = this.db.get('SELECT sensitivity FROM sites WHERE id = ?', sensor.site_id);
      const sensitivity = site?.sensitivity ?? 5;
      l = {
        kind, sensor, state: null, lastAlertAt: l?.lastAlertAt ?? 0, openAlertId: null,
        det: kind === 'rssi' ? new RssiDetector({ sensitivity }) : new LinkDetector({ sensitivity }),
      };
      this.links.set(sensor.id, l);
    }
    l.sensor = sensor;
    return l;
  }

  forget(sensorId) { this.links.delete(sensorId); }

  setSensitivity(siteId, s) {
    for (const l of this.links.values()) if (l.sensor.site_id === siteId) l.det.setSensitivity(s);
  }

  recalibrate(siteId) {
    for (const l of this.links.values()) if (l.sensor.site_id === siteId) l.det.reset();
  }

  /**
   * Feed one frame from a sensor: an array of sub-carrier amplitudes (CSI)
   * or a single RSSI reading in dBm (laptop mode).
   */
  ingest(sensor, sample, now = Date.now()) {
    const l = this.link(sensor, typeof sample === 'number' ? 'rssi' : 'csi');
    const r = l.det.push(sample);
    l.state = { ...r, at: now };
    this.dirtyOrgs.add(sensor.org_id);

    if (r.started) {
      const site = this.db.get('SELECT id, armed, sensitivity, name FROM sites WHERE id = ? AND org_id = ?', sensor.site_id, sensor.org_id);
      if (site?.armed && now - l.lastAlertAt > ALERT_COOLDOWN_MS) {
        const id = newId();
        const severity = severityFor(r.peak, l.det.threshold);
        this.db.run(
          `INSERT INTO alerts (id, org_id, site_id, sensor_id, sensor_name, severity, peak, started_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
          id, sensor.org_id, site.id, sensor.id, sensor.name, severity, r.peak, now,
        );
        l.lastAlertAt = now;
        l.openAlertId = id;
        const alert = { id, siteId: site.id, siteName: site.name, sensorId: sensor.id, sensorName: sensor.name, severity, peak: r.peak, startedAt: now };
        this.publish(sensor.org_id, 'alert', alert);
        this.deliverWebhooks(sensor.org_id, { type: 'intrusion.detected', alert }).catch(() => {});
      }
    }
    if (l.openAlertId && (r.motion || r.ended)) {
      const severity = severityFor(r.peak, l.det.threshold);
      this.db.run('UPDATE alerts SET peak = MAX(peak, ?), severity = ? WHERE id = ?', r.peak, severity, l.openAlertId);
    }
    if (r.ended && l.openAlertId) {
      this.db.run('UPDATE alerts SET ended_at = ? WHERE id = ?', now, l.openAlertId);
      this.publish(sensor.org_id, 'alert-ended', { id: l.openAlertId, endedAt: now });
      l.openAlertId = null;
    }
    return r;
  }

  telemetryFor(orgId) {
    const sensors = this.db.all('SELECT id, site_id, name, pos_x, pos_y, last_seen FROM sensors WHERE org_id = ?', orgId);
    const bySite = {};
    const now = Date.now();
    for (const s of sensors) {
      const st = this.links.get(s.id)?.state;
      const online = !!st && now - st.at < 5000;
      (bySite[s.site_id] ??= []).push({
        id: s.id, name: s.name, x: s.pos_x, y: s.pos_y, online,
        mode: this.links.get(s.id)?.kind || null,
        calibrating: online ? st.calibrating : false,
        motion: online ? st.motion : false,
        level: online ? st.level : 0,
      });
    }
    const sites = {};
    for (const [siteId, list] of Object.entries(bySite)) sites[siteId] = { sensors: list, estimate: estimatePosition(list) };
    return { at: now, sites };
  }

  flushTelemetry() {
    for (const orgId of this.dirtyOrgs) {
      if (this.streams.get(orgId)?.size) this.publish(orgId, 'telemetry', this.telemetryFor(orgId));
    }
    this.dirtyOrgs.clear();
  }

  // ---------- server-sent events ----------
  subscribe(orgId, res) {
    let set = this.streams.get(orgId);
    if (!set) { set = new Set(); this.streams.set(orgId, set); }
    set.add(res);
    res.on('close', () => set.delete(res));
    this.publish(orgId, 'telemetry', this.telemetryFor(orgId));
  }

  publish(orgId, event, data) {
    const set = this.streams.get(orgId);
    if (!set) return;
    const msg = `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`;
    for (const res of set) res.write(msg);
  }

  broadcastAll(raw) { for (const set of this.streams.values()) for (const res of set) res.write(raw); }

  closeStreamsForUser(userId) {
    for (const set of this.streams.values()) for (const res of set) if (res.userId === userId) res.end();
  }

  // ---------- webhooks (signed, SSRF-guarded) ----------
  async deliverWebhooks(orgId, payload, onlyId = null) {
    const hooks = this.db.all('SELECT * FROM webhooks WHERE org_id = ? AND enabled = 1', orgId)
      .filter((h) => !onlyId || h.id === onlyId);
    const results = [];
    for (const h of hooks) {
      let status;
      try {
        await assertPublicUrl(h.url);
        const body = JSON.stringify({ ...payload, sentAt: new Date().toISOString() });
        const ts = Math.floor(Date.now() / 1000);
        const sig = hmacHex(decrypt(h.secret_enc), `${ts}.${body}`);
        const r = await fetch(h.url, {
          method: 'POST',
          redirect: 'manual',
          signal: AbortSignal.timeout(5000),
          headers: { 'content-type': 'application/json', 'user-agent': 'WiFi-BuildSmith-Alert/1.0', 'x-bsa-signature': `t=${ts},v1=${sig}` },
          body,
        });
        status = `HTTP ${r.status}`;
      } catch (e) {
        status = `error: ${String(e.message || e).slice(0, 120)}`;
      }
      this.db.run('UPDATE webhooks SET last_status = ? WHERE id = ?', `${new Date().toISOString()} ${status}`, h.id);
      results.push({ id: h.id, status });
    }
    return results;
  }
}

const PRIVATE_V4 = [
  [0x00000000, 8], [0x0a000000, 8], [0x64400000, 10], [0x7f000000, 8], [0xa9fe0000, 16],
  [0xac100000, 12], [0xc0000000, 24], [0xc0a80000, 16], [0xc6120000, 15], [0xe0000000, 4], [0xf0000000, 4],
];

export function isPrivateAddress(ip) {
  if (isIP(ip) === 4) {
    const n = ip.split('.').reduce((a, o) => (a << 8) + Number(o), 0) >>> 0;
    return PRIVATE_V4.some(([base, bits]) => (n >>> (32 - bits)) === (base >>> (32 - bits)));
  }
  const v = ip.toLowerCase();
  if (v.startsWith('::ffff:')) return isPrivateAddress(v.slice(7));
  return v === '::' || v === '::1' || v.startsWith('fc') || v.startsWith('fd') || v.startsWith('fe8') || v.startsWith('fe9') || v.startsWith('fea') || v.startsWith('feb');
}

export async function assertPublicUrl(raw) {
  const u = new URL(raw);
  if (u.protocol !== 'https:' && !(config.allowPrivateWebhooks && u.protocol === 'http:')) throw new Error('webhooks must use https');
  if (u.username || u.password) throw new Error('credentials in URL are not allowed');
  if (config.allowPrivateWebhooks) return;
  const host = u.hostname.replace(/^\[|\]$/g, '');
  const addrs = isIP(host) ? [{ address: host }] : await lookup(host, { all: true });
  if (!addrs.length || addrs.some((a) => isPrivateAddress(a.address))) throw new Error('webhook host resolves to a private address');
}
