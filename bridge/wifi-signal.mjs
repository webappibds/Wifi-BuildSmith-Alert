// Reads this computer's Wi-Fi signal strength (RSSI, dBm) on Linux, macOS and
// Windows, using only the tools that ship with the operating system. Commands
// run without a shell (execFile), so no input is ever interpreted by one.
import { execFile, spawn } from 'node:child_process';
import { existsSync, readFileSync, writeFileSync, mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const run = (cmd, args, timeout = 3000) => new Promise((resolve) => {
  execFile(cmd, args, { timeout, windowsHide: true, maxBuffer: 4 * 1024 * 1024 }, (err, stdout) => resolve(err ? null : String(stdout)));
});
const pctToDbm = (pct) => Math.round(pct / 2 - 100);

// ---------- parsers (exported for tests) ----------
export function parseProcNetWireless(text, iface) {
  for (const line of String(text).split('\n').slice(2)) {
    const m = line.match(/^\s*([^:\s]+):\s+\S+\s+(-?[\d.]+)\s+(-?[\d.]+)/);
    if (!m || (iface && m[1] !== iface)) continue;
    const level = parseFloat(m[3]);
    if (level < 0) return { iface: m[1], dbm: Math.round(level) };
    if (level > 0 && level <= 100) return { iface: m[1], dbm: pctToDbm(level) }; // driver reports a percentage
  }
  return null;
}
export const parseIwLink = (t) => { const m = String(t).match(/signal:\s*(-?\d+)\s*dBm/); return m ? Number(m[1]) : null; };
export function parseNmcli(t) {
  for (const line of String(t).split('\n')) { const m = line.match(/^\*:(\d+)/); if (m) return pctToDbm(Number(m[1])); }
  return null;
}
export const parseAirport = (t) => { const m = String(t).match(/agrCtlRSSI:\s*(-?\d+)/); return m ? Number(m[1]) : null; };
export const parseSystemProfiler = (t) => { const m = String(t).match(/Signal \/ Noise:\s*(-?\d+)\s*dBm/); return m ? Number(m[1]) : null; };
export function parseNetsh(t) {
  const rssi = String(t).match(/^\s*Rssi\s*:\s*(-?\d+)/im);
  if (rssi) return Number(rssi[1]);
  const sig = String(t).match(/^\s*Signal\s*:\s*(\d+)\s*%/im);
  return sig ? pctToDbm(Number(sig[1])) : null;
}

// ---------- readers ----------
function simulatedReader() {
  const t0 = Date.now();
  let drift = 0;
  return {
    name: 'simulated laptop (no real Wi-Fi read)',
    async read() {
      const t = (Date.now() - t0) / 1000;
      drift += (Math.random() - 0.5) * 0.05;
      const phase = (t + 25) % 45; // someone walks past for 12 s every 45 s (first after ~20 s)
      const walking = phase < 12 ? Math.sin((phase / 12) * Math.PI) : 0;
      const swing = walking * (4 * Math.sin(t * 2.3) + 2.5 * Math.sin(t * 5.7));
      const noise = (Math.random() + Math.random() - 1) * 0.9;
      return Math.round(-56 + drift + swing + noise);
    },
    close() {},
  };
}

async function linuxReader(iface) {
  if (existsSync('/proc/net/wireless')) {
    const first = parseProcNetWireless(readFileSync('/proc/net/wireless', 'utf8'), iface);
    if (first) {
      return { name: `Linux ${first.iface} (/proc/net/wireless)`, async read() { return parseProcNetWireless(readFileSync('/proc/net/wireless', 'utf8'), first.iface)?.dbm ?? null; }, close() {} };
    }
  }
  const dev = await run('iw', ['dev']);
  const name = iface || dev?.match(/Interface\s+(\S+)/)?.[1];
  if (name && parseIwLink(await run('iw', ['dev', name, 'link'])) !== null) {
    return { name: `Linux ${name} (iw)`, async read() { return parseIwLink(await run('iw', ['dev', name, 'link'])); }, close() {} };
  }
  if (parseNmcli(await run('nmcli', ['-t', '-f', 'IN-USE,SIGNAL', 'dev', 'wifi'])) !== null) {
    return { name: 'Linux (nmcli, coarse)', async read() { return parseNmcli(await run('nmcli', ['-t', '-f', 'IN-USE,SIGNAL', 'dev', 'wifi', 'list', '--rescan', 'no'])); }, close() {} };
  }
  return null;
}

async function macReader() {
  const airport = '/System/Library/PrivateFrameworks/Apple80211.framework/Versions/Current/Resources/airport';
  if (existsSync(airport) && parseAirport(await run(airport, ['-I'])) !== null) {
    return { name: 'macOS (airport)', async read() { return parseAirport(await run(airport, ['-I'])); }, close() {} };
  }
  // Newer macOS removed `airport`. CoreWLAN via a small Swift helper (needs Xcode Command Line Tools).
  if (await run('xcrun', ['--find', 'swift'])) {
    const dir = mkdtempSync(join(tmpdir(), 'bsa-'));
    const file = join(dir, 'rssi.swift');
    writeFileSync(file, 'import CoreWLAN\nimport Foundation\nsetvbuf(stdout, nil, _IOLBF, 0)\nwhile true { print(CWWiFiClient.shared().interface()?.rssiValue() ?? 0); usleep(200000) }\n');
    const child = spawn('xcrun', ['swift', file], { stdio: ['ignore', 'pipe', 'ignore'] });
    let latest = null;
    child.stdout.on('data', (d) => { const v = Number(String(d).trim().split('\n').pop()); if (v < 0) latest = v; });
    for (let i = 0; i < 60 && latest === null && child.exitCode === null; i++) await new Promise((r) => setTimeout(r, 500)); // first run compiles
    if (latest !== null) return { name: 'macOS (CoreWLAN)', async read() { return latest; }, close() { child.kill(); } };
    child.kill();
  }
  if (parseSystemProfiler(await run('system_profiler', ['SPAirPortDataType'], 15000)) !== null) {
    return { name: 'macOS (system_profiler, slow)', slow: true, async read() { return parseSystemProfiler(await run('system_profiler', ['SPAirPortDataType'], 15000)); }, close() {} };
  }
  return null;
}

async function windowsReader() {
  if (parseNetsh(await run('netsh', ['wlan', 'show', 'interfaces'])) === null) return null;
  return { name: 'Windows (netsh)', async read() { return parseNetsh(await run('netsh', ['wlan', 'show', 'interfaces'])); }, close() {} };
}

/** Pick the best way to read Wi-Fi signal strength on this machine. */
export async function createRssiReader({ simulate = false, iface } = {}) {
  if (simulate) return simulatedReader();
  const r = process.platform === 'linux' ? await linuxReader(iface)
    : process.platform === 'darwin' ? await macReader()
    : process.platform === 'win32' ? await windowsReader() : null;
  if (!r) {
    throw new Error('Could not read Wi-Fi signal strength. Is this computer connected to Wi-Fi (not cable)? '
      + 'Run with --simulate to try the app without a Wi-Fi reading.');
  }
  return r;
}

/** Default gateway (your router), used to keep fresh traffic flowing so the signal reading updates. */
export async function defaultGateway() {
  if (process.platform === 'linux') return (await run('ip', ['route', 'show', 'default']))?.match(/default via (\S+)/)?.[1] || null;
  if (process.platform === 'darwin') return (await run('route', ['-n', 'get', 'default']))?.match(/gateway:\s*(\S+)/)?.[1] || null;
  if (process.platform === 'win32') {
    const out = await run('route', ['print', '-4', '0.0.0.0']);
    return out?.match(/^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)/m)?.[1] || null;
  }
  return null;
}

/** Pings the router in the background. Each reply refreshes the driver's signal reading. */
export function keepAlive(gateway) {
  if (!gateway || !/^[\d.:a-fA-F]+$/.test(gateway)) return { stop() {} };
  const args = process.platform === 'win32' ? ['-t', gateway] : ['-i', '0.2', gateway];
  let child;
  try {
    child = spawn('ping', args, { stdio: 'ignore', windowsHide: true });
    child.on('error', () => {});
  } catch { return { stop() {} }; }
  return { stop() { child?.kill(); } };
}
