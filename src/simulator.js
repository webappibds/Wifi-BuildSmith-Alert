// Synthetic CSI for demos and tests. A "walker" crosses the site now and then;
// each sensor link sees multipath disturbance that grows as the walker nears it.

export function makeLinkModel(subcarriers = 56, seed = Math.random() * 1000) {
  const base = Array.from({ length: subcarriers }, (_, k) => 18 + 6 * Math.sin(k / 4 + seed) + 3 * Math.cos(k / 9 + seed * 2));
  const phase = Array.from({ length: subcarriers }, () => Math.random() * Math.PI * 2);
  return {
    frame(t, disturbance) {
      return base.map((b, k) => {
        const noise = (Math.random() - 0.5) * 0.35;
        const echo = disturbance * (2.2 * Math.sin(t * 5.1 + phase[k] + k * 0.37) + 1.1 * Math.sin(t * 11.3 + phase[k] * 2));
        return Number((b + noise + echo).toFixed(3));
      });
    },
  };
}

/** A walker that enters every `period` seconds and crosses for `duration` seconds. */
export function walkerAt(t, { period = 45, duration = 14, extent = 8 } = {}) {
  const phase = t % period;
  if (phase > duration) return null;
  const u = phase / duration;
  const lap = Math.floor(t / period);
  const dir = lap % 2 ? -1 : 1;
  return { x: dir * (-extent + 2 * extent * u), y: Math.sin(u * Math.PI * 1.5 + lap) * extent * 0.55 };
}

export function disturbanceFor(sensor, walker) {
  if (!walker) return 0;
  const d = Math.hypot(sensor.pos_x - walker.x, sensor.pos_y - walker.y);
  return Math.max(0, 1.4 - d / 4.5);
}

/** Drive all simulated sensors (simulated = 1) through the engine at 10 Hz. */
export function startSimulator(db, engine) {
  const models = new Map();
  const t0 = Date.now();
  const timer = setInterval(() => {
    const t = (Date.now() - t0) / 1000;
    const sensors = db.all('SELECT * FROM sensors WHERE simulated = 1');
    const walkers = new Map();
    for (const s of sensors) {
      if (!walkers.has(s.site_id)) walkers.set(s.site_id, walkerAt(t + 20));
      let m = models.get(s.id);
      if (!m) { m = makeLinkModel(56, s.pos_x * 3 + s.pos_y); models.set(s.id, m); }
      engine.ingest(s, m.frame(t, disturbanceFor(s, walkers.get(s.site_id))));
    }
    if (sensors.length) db.run('UPDATE sensors SET last_seen = ? WHERE simulated = 1', Date.now());
  }, 100);
  timer.unref();
  return () => clearInterval(timer);
}
