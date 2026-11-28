#!/usr/bin/env node
// Pretends to be one Wi-Fi sensor: sends 10 frames/s in signed batches of 5.
// Every --period seconds someone walks past for --walk seconds.
//   npm run sensor:sim -- --url http://localhost:8080 --id <sensor id> --secret <key>
import { args, upload } from './common.mjs';
import { makeLinkModel } from '../src/simulator.js';

const o = args({ url: undefined, id: undefined, secret: undefined, period: '40', walk: '10' });
const model = makeLinkModel(56);
const t0 = Date.now();
let batch = [];
console.log(`Simulated sensor ${o.id} → ${o.url}. Ctrl+C to stop.`);
setInterval(async () => {
  const t = (Date.now() - t0) / 1000;
  const phase = (t + Number(o.period) - 12) % Number(o.period); // first walk after ~12 s calibration
  const d = phase < Number(o.walk) ? Math.sin((phase / Number(o.walk)) * Math.PI) * 1.3 : 0;
  batch.push({ amps: model.frame(t, d) });
  if (batch.length >= 5) {
    const frames = batch; batch = [];
    try {
      const r = await upload(o, frames);
      process.stdout.write(`\r${r.state?.calibrating ? 'calibrating' : r.state?.motion ? 'MOTION     ' : 'quiet      '} level=${String(r.state?.level ?? 0).padStart(3)}%   `);
    } catch (e) { console.error(`\nupload failed: ${e.message}`); }
  }
}, 100);
