#!/usr/bin/env node
// Laptop mode: this computer becomes a (coarse) Wi-Fi motion sensor using its
// own signal strength to the router. No extra hardware.
//
//   npm run laptop -- --url http://localhost:8080 --id <sensor id> --secret <key>
//   options: --hz 5 (readings per second)  --iface wlan0  --simulate  --no-ping
import { pathToFileURL } from 'node:url';
import { upload } from './common.mjs';
import { createRssiReader, defaultGateway, keepAlive } from './wifi-signal.mjs';

export async function runLaptopSensor({ url, id, secret, hz = 5, iface, simulate = false, ping = true, log = console.log }) {
  const reader = await createRssiReader({ simulate, iface });
  const rate = reader.slow ? 0.5 : Math.max(1, Math.min(10, Number(hz) || 5));
  log(`Reading Wi-Fi signal via ${reader.name} at ${rate}/s → ${url} as sensor ${id}`);
  if (reader.slow) log('Note: this method is slow (one reading every 2 s), so only big movements will register.');

  let pinger = { stop() {} };
  if (ping && !simulate) {
    const gw = await defaultGateway();
    pinger = keepAlive(gw);
    if (gw) log(`Pinging your router (${gw}) in the background to keep the reading fresh.`);
  }

  log('Keep still for about 10 seconds while it calibrates…');
  let batch = [], last = null, lastChange = Date.now(), warnedStale = false, busy = false;
  const timer = setInterval(async () => {
    const v = await reader.read().catch(() => null);
    if (typeof v === 'number' && v < 0) {
      if (v !== last) { last = v; lastChange = Date.now(); }
      batch.push({ rssi: v });
    }
    if (!warnedStale && Date.now() - lastChange > 20000) {
      warnedStale = true;
      log('\nThe signal reading has not changed for 20 s. Your Wi-Fi driver may only update it occasionally (common on Windows), so detection will be limited.');
    }
    if (batch.length >= Math.max(1, Math.round(rate)) && !busy) {
      const frames = batch; batch = []; busy = true;
      try {
        const r = await upload({ url, id, secret }, frames);
        const s = r.state || {};
        process.stdout.write(`\rsignal ${String(last).padStart(4)} dBm · ${s.calibrating ? 'calibrating…' : s.motion ? 'MOVEMENT   ' : 'quiet      '} · level ${String(s.level ?? 0).padStart(3)}%   `);
      } catch (e) { log(`\nupload failed: ${e.message}`); }
      finally { busy = false; }
    }
  }, Math.round(1000 / rate));

  const stop = () => { clearInterval(timer); pinger.stop(); reader.close(); };
  return { stop, reader };
}

// CLI
if (import.meta.url === pathToFileURL(process.argv[1] || '').href) {
  const { args } = await import('./common.mjs');
  const o = args({ url: undefined, id: undefined, secret: undefined, hz: '5', iface: '', simulate: false, noPing: false });
  try {
    const s = await runLaptopSensor({ url: o.url, id: o.id, secret: o.secret, hz: o.hz, iface: o.iface || undefined, simulate: !!o.simulate, ping: !o.noPing });
    for (const sig of ['SIGINT', 'SIGTERM']) process.on(sig, () => { s.stop(); process.exit(0); });
  } catch (e) { console.error(e.message); process.exit(1); }
}
