import { createServer } from 'node:http';
import { config } from './config.js';
import { openDb } from './db.js';
import { Engine } from './engine.js';
import { createApp } from './app.js';
import { startSimulator } from './simulator.js';
import { seedDemo } from './seed.js';

const db = openDb();
const engine = new Engine(db);
const handler = createApp({ db, engine });

if (config.demoMode) {
  await seedDemo(db);
  startSimulator(db, engine);
}

// Retention: purge what each tenant asked us not to keep.
function purge() {
  const now = Date.now();
  db.run(`DELETE FROM alerts WHERE started_at < ? - (SELECT retention_days FROM orgs WHERE orgs.id = alerts.org_id) * 86400000`, now);
  db.run('DELETE FROM audit WHERE at < ?', now - 365 * 86400000);
  db.run('DELETE FROM sessions WHERE expires_at < ?', now);
  db.run('DELETE FROM invites WHERE expires_at < ?', now);
}
purge();
setInterval(purge, 3600_000).unref();

const server = createServer(handler);
server.headersTimeout = 15_000;
server.requestTimeout = 30_000;
server.listen(config.port, config.host, () => {
  console.log(`Wi-Fi BuildSmith Alert listening on ${config.host}:${config.port} (${config.env})`);
  console.log(`Public origin: ${config.publicOrigin}${config.demoMode ? ' — demo mode ON' : ''}`);
});

for (const sig of ['SIGINT', 'SIGTERM']) {
  process.on(sig, () => { engine.stop(); server.close(() => process.exit(0)); setTimeout(() => process.exit(0), 3000).unref(); });
}
