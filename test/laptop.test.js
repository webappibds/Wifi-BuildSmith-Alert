import { test } from 'node:test';
import assert from 'node:assert/strict';
import { RssiDetector } from '../src/detector.js';
import { parseProcNetWireless, parseIwLink, parseNmcli, parseAirport, parseSystemProfiler, parseNetsh } from '../bridge/wifi-signal.mjs';

const quiet = () => Math.round(-56 + (Math.random() + Math.random() - 1) * 0.9);

test('RSSI: a still room calibrates and raises no alarm', () => {
  const d = new RssiDetector({ sensitivity: 5 });
  let starts = 0, last;
  for (let i = 0; i < 1500; i++) { last = d.push(quiet()); if (last.started) starts++; }
  assert.equal(last.calibrating, false);
  assert.equal(starts, 0);
});

test('RSSI: someone walking through the signal path is detected, then clears', () => {
  const d = new RssiDetector({ sensitivity: 5 });
  let started = false, ended = false;
  for (let i = 0; i < 60; i++) d.push(quiet());
  for (let i = 0; i < 40; i++) { const t = i / 5; if (d.push(Math.round(-56 + 4 * Math.sin(t * 2.3) + 2.5 * Math.sin(t * 5.7))).started) started = true; }
  for (let i = 0; i < 80; i++) if (d.push(quiet()).ended) ended = true;
  assert.ok(started, 'movement detected');
  assert.ok(ended, 'cleared afterwards');
});

test('Wi-Fi signal parsers for Linux, macOS and Windows', () => {
  const proc = `Inter-| sta-|   Quality        |   Discarded packets               | Missed | WE
 face | tus | link level noise |  nwid  crypt   frag  retry   misc | beacon | 22
wlp2s0: 0000   58.  -52.  -256        0      0      0      0     27        0\n`;
  assert.deepEqual(parseProcNetWireless(proc), { iface: 'wlp2s0', dbm: -52 });
  assert.equal(parseProcNetWireless(proc, 'wlan9'), null);
  assert.equal(parseIwLink('Connected to aa:bb\n\tSSID: Home\n\tsignal: -61 dBm\n'), -61);
  assert.equal(parseNmcli(' :40\n*:72\n'), -64);
  assert.equal(parseAirport('     agrCtlRSSI: -48\n     agrExtRSSI: 0\n'), -48);
  assert.equal(parseSystemProfiler('Current Network Information:\n  Home:\n    Signal / Noise: -57 dBm / -92 dBm\n'), -57);
  assert.equal(parseNetsh('    State                  : connected\n    Signal                 : 90%\n    Rssi                   : -45\n'), -45);
  assert.equal(parseNetsh('    Signal                 : 80%\n'), -60);
});
