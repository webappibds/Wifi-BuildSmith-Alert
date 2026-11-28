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
