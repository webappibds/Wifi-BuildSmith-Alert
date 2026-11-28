// Shared by the sensor-side tools: argument parsing and signed upload.
import { createHmac } from 'node:crypto';

export function args(defs) {
  const out = { ...defs };
  const a = process.argv.slice(2);
  for (let i = 0; i < a.length; i++) {
    if (!a[i].startsWith('--')) continue;
    const k = a[i].slice(2).replace(/-([a-z])/g, (_, c) => c.toUpperCase());
    out[k] = a[i + 1] && !a[i + 1].startsWith('--') ? a[++i] : true;
  }
  for (const [k, v] of Object.entries(out)) if (v === undefined) { console.error(`missing --${k.replace(/[A-Z]/g, (c) => '-' + c.toLowerCase())}`); process.exit(2); }
  return out;
}

export async function upload({ url, id, secret }, frames) {
  const body = JSON.stringify({ frames });
  const ts = Math.floor(Date.now() / 1000);
  const sig = createHmac('sha256', secret).update(`${ts}.${body}`).digest('hex');
  const res = await fetch(`${url.replace(/\/$/, '')}/api/ingest`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-sensor-id': id, 'x-timestamp': String(ts), 'x-signature': sig },
    body,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(`${res.status} ${data.error || ''}`);
  return data;
}
