#!/usr/bin/env node
// Bridges a RuView / WiFi-DensePose sensing server (which talks to ESP32-S3 CSI
// nodes) into BuildSmith Alert. It polls the server's latest CSI frame and
// forwards the sub-carrier amplitudes as signed frames for one sensor.
//
//   npm run bridge:ruview -- --url https://alert.example.com --id <sensor id> --secret <key> \
//        --ruview http://127.0.0.1:3000 --ruview-token "$RUVIEW_API_TOKEN" [--node 0]
//
// Use one bridge per physical sensor node (--node picks which node in the RuView response).
import { args, upload } from './common.mjs';

const o = args({ url: undefined, id: undefined, secret: undefined, ruview: 'http://127.0.0.1:3000', ruviewToken: '', node: '0', hz: '10' });
const headers = o.ruviewToken ? { authorization: `Bearer ${o.ruviewToken}` } : {};
let batch = [], lastSig = '';

async function poll() {
  try {
    const r = await fetch(`${o.ruview.replace(/\/$/, '')}/api/v1/sensing/latest`, { headers, signal: AbortSignal.timeout(2000) });
    if (!r.ok) throw new Error(`RuView HTTP ${r.status}`);
    const j = await r.json();
    if (j.source && j.source !== 'live' && !globalThis.warned) { console.warn(`Note: RuView reports source="${j.source}". This is not live hardware data.`); globalThis.warned = true; }
    const amps = j.nodes?.[Number(o.node)]?.amplitude;
    if (!Array.isArray(amps)) return;
    const sig = amps.slice(0, 6).join(',');
    if (sig === lastSig) return; // same frame as last poll
    lastSig = sig;
    batch.push({ amps: amps.map(Number) });
    if (batch.length >= 5) {
      const frames = batch; batch = [];
      const res = await upload(o, frames);
      process.stdout.write(`\rforwarded ${frames.length} frames · ${res.state?.motion ? 'MOTION' : 'quiet '} · level ${res.state?.level ?? 0}%   `);
    }
  } catch (e) { console.error(`\n${e.message}`); }
}
setInterval(poll, Math.round(1000 / Number(o.hz)));
console.log(`Bridging RuView ${o.ruview} (node ${o.node}) → ${o.url} as sensor ${o.id}`);
