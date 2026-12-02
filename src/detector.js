// The "Wi-Fi sonar".
//
// A Wi-Fi link between an access point and a sensor carries Channel State
// Information (CSI): an amplitude per OFDM sub-carrier. In an empty, still room
// those amplitudes are almost constant. A person moving through the area
// changes the multipath — reflections off the body — so the amplitudes start to
// fluctuate. Like a sonar listening for echoes, we learn what "quiet" sounds
// like for each link and raise an event when the echo pattern departs from it.
//
// Per frame we compute the normalised frame-to-frame change across all
// sub-carriers, smooth it over a short window, and compare it with a baseline
// learned while the area is still (a robust z-score). This gives coarse,
// per-link motion — honest about what Wi-Fi can do: it tells you *that* and
// roughly *where* (which link) something moves, not a camera image.

export function sensitivityToThreshold(s) {
  const level = Math.min(10, Math.max(1, Number(s) || 5));
  return 9 - (level - 1) * (6 / 9); // 1 → 9σ (least sensitive) … 10 → 3σ
}

export class LinkDetector {
  constructor({ sensitivity = 5, window = 10, calibrationFrames = 50 } = {}) {
    this.window = window;
    this.calibrationFrames = calibrationFrames;
    this.setSensitivity(sensitivity);
    this.reset();
  }

  setSensitivity(s) { this.threshold = sensitivityToThreshold(s); }

  reset() {
    this.prev = null;
    this.recent = [];
    this.calib = [];
    this.mu = 0;
    this.sigma = 0;
    this.calibrated = false;
    this.inMotion = false;
    this.above = 0;
    this.below = 0;
    this.peak = 0;
    this.level = 0;
    this.z = 0;
  }

  /** @param {number[]} amps sub-carrier amplitudes for one frame */
  push(amps) {
    const out = { started: false, ended: false };
    if (!Array.isArray(amps) || amps.length < 8) return { ...this.state(), ...out };
    if (!this.prev || this.prev.length !== amps.length) {
      this.prev = amps;
      return { ...this.state(), ...out };
    }
    let diff = 0, mag = 0;
    for (let k = 0; k < amps.length; k++) {
      diff += Math.abs(amps[k] - this.prev[k]);
      mag += Math.abs(this.prev[k]);
    }
    this.prev = amps;
    const d = diff / (mag + 1e-9);

    this.recent.push(d);
    if (this.recent.length > this.window) this.recent.shift();
    const m = this.recent.reduce((a, b) => a + b, 0) / this.recent.length;

    if (!this.calibrated) {
      this.calib.push(m);
      if (this.calib.length >= this.calibrationFrames) {
        const sorted = [...this.calib].sort((a, b) => a - b);
        const med = sorted[sorted.length >> 1];
        const mad = [...sorted].map((v) => Math.abs(v - med)).sort((a, b) => a - b)[sorted.length >> 1];
        this.mu = med;
        this.sigma = Math.max(1.4826 * mad, med * 0.05, 1e-6);
        this.calibrated = true;
      }
      return { ...this.state(), ...out };
    }

    const z = (m - this.mu) / this.sigma;
    this.z = z;
    this.level = Math.round(Math.max(0, Math.min(100, (z / (2 * this.threshold)) * 100)));

    if (!this.inMotion) {
      // Track slow drift (temperature, furniture moved) only while quiet.
      if (z < this.threshold * 0.5) {
        this.mu += 0.01 * (m - this.mu);
        this.sigma = Math.max(this.sigma + 0.01 * (Math.abs(m - this.mu) * 1.25 - this.sigma), this.mu * 0.05, 1e-6);
      }
      this.above = z > this.threshold ? this.above + 1 : 0;
      if (this.above >= 3) {
        this.inMotion = true; this.below = 0; this.peak = z; out.started = true;
      }
    } else {
      this.peak = Math.max(this.peak, z);
      this.below = z < this.threshold * 0.6 ? this.below + 1 : 0;
      if (this.below >= 15) {
        this.inMotion = false; this.above = 0; out.ended = true;
      }
    }
    return { ...this.state(), ...out };
  }

  state() {
    return {
      calibrating: !this.calibrated,
      motion: this.inMotion,
      level: this.calibrated ? this.level : 0,
      z: Number(this.z.toFixed(2)),
      peak: Number(this.peak.toFixed(2)),
    };
  }
}

/** Weighted centroid of moving links → rough position of the disturbance. */
export function estimatePosition(sensors) {
  let w = 0, x = 0, y = 0;
  for (const s of sensors) {
    if (!s.motion || s.level <= 0) continue;
    w += s.level; x += s.x * s.level; y += s.y * s.level;
  }
  if (w === 0) return null;
  return { x: x / w, y: y / w, confidence: Math.min(1, w / 150) };
}

export const severityFor = (peak, threshold) =>
  peak >= threshold * 2.5 ? 'critical' : peak >= threshold * 1.5 ? 'high' : 'medium';

// ---------------------------------------------------------------------------
// Laptop mode: a single received-signal-strength (RSSI, dBm) reading per frame.
//
// Without channel-state data we only see one number: how strongly this
// computer hears the router. A still room gives a reading that wobbles by about
// 1 dB. A body moving between or near the laptop and the router absorbs and
// reflects the signal, and the reading swings by several dB. We score the
// short-term spread of the readings against a calibrated quiet baseline.
// This is coarse: it says "something moved near this laptop's Wi-Fi path".
export class RssiDetector {
  constructor({ sensitivity = 5, window = 8, calibrationFrames = 40, scale = 0.8, sigmaFrac = 0.4, need = 4 } = {}) {
    this.kind = 'rssi';
    this.scale = scale; this.sigmaFrac = sigmaFrac; this.need = need;
    this.window = window;
    this.calibrationFrames = calibrationFrames;
    this.setSensitivity(sensitivity);
    this.reset();
  }

  // Tuned on simulated RSSI (1 dB steps, ±0.9 dB noise): at sensitivity 5 no
  // false alarms in 60 000 still readings, and a person crossing the signal
  // path (±4 dB swings) is caught every time. The threshold is 0.8× the CSI one.
  setSensitivity(s) { this.threshold = sensitivityToThreshold(s) * (this.scale ?? 0.8); }

  reset() {
    this.values = [];
    this.calib = [];
    this.mu = 0; this.sigma = 0; this.calibrated = false;
    this.inMotion = false; this.above = 0; this.below = 0;
    this.peak = 0; this.level = 0; this.z = 0;
  }

  /** @param {number} rssi received signal strength in dBm (e.g. -55) */
  push(rssi) {
    const out = { started: false, ended: false };
    if (typeof rssi !== 'number' || !Number.isFinite(rssi)) return { ...this.state(), ...out };
    this.values.push(rssi);
    if (this.values.length > this.window) this.values.shift();
    if (this.values.length < 3) return { ...this.state(), ...out };
    const mean = this.values.reduce((a, b) => a + b, 0) / this.values.length;
    // spread = mean absolute deviation + mean absolute step (catches slow swings and jitter)
    let dev = 0, step = 0;
    for (let i = 0; i < this.values.length; i++) {
      dev += Math.abs(this.values[i] - mean);
      if (i) step += Math.abs(this.values[i] - this.values[i - 1]);
    }
    const m = dev / this.values.length + step / (this.values.length - 1);

    if (!this.calibrated) {
      this.calib.push(m);
      if (this.calib.length >= this.calibrationFrames) {
        const sorted = [...this.calib].sort((a, b) => a - b);
        const med = sorted[sorted.length >> 1];
        const mad = sorted.map((v) => Math.abs(v - med)).sort((a, b) => a - b)[sorted.length >> 1];
        this.mu = med;
        this.sigma = Math.max(1.4826 * mad, med * this.sigmaFrac, 0.3);
        this.calibrated = true;
      }
      return { ...this.state(), ...out };
    }

    const z = (m - this.mu) / this.sigma;
    this.z = z;
    this.level = Math.round(Math.max(0, Math.min(100, (z / (2 * this.threshold)) * 100)));
    if (!this.inMotion) {
      if (z < this.threshold * 0.5) {
        this.mu += 0.01 * (m - this.mu);
        this.sigma = Math.max(this.sigma + 0.01 * (Math.abs(m - this.mu) * 1.25 - this.sigma), this.mu * this.sigmaFrac, 0.3);
      }
      this.above = z > this.threshold ? this.above + 1 : 0;
      if (this.above >= this.need) { this.inMotion = true; this.below = 0; this.peak = z; out.started = true; }
    } else {
      this.peak = Math.max(this.peak, z);
      this.below = z < this.threshold * 0.6 ? this.below + 1 : 0;
      if (this.below >= 15) { this.inMotion = false; this.above = 0; out.ended = true; }
    }
    return { ...this.state(), ...out };
  }

  state() {
    return {
      calibrating: !this.calibrated, motion: this.inMotion,
      level: this.calibrated ? this.level : 0, z: Number(this.z.toFixed(2)), peak: Number(this.peak.toFixed(2)),
    };
  }
}
