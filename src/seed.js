import { hashPassword, newId, encrypt, randomToken } from './security.js';

export const DEMO_EMAIL = 'demo@buildsmith.local';

/** Creates the shared demo organisation with simulated sensors (DEMO_MODE=1 only). */
export async function seedDemo(db) {
  if (db.get('SELECT 1 FROM orgs WHERE is_demo = 1')) return;
  const password = process.env.DEMO_PASSWORD || 'Edinburgh-Demo-2026';
  const orgId = newId(), siteId = newId(), now = Date.now();
  const pw = await hashPassword(password);
  db.tx(() => {
    db.run("INSERT INTO orgs (id, name, plan, retention_days, is_demo, created_at) VALUES (?, 'BuildSmith Demo Estate', 'pro', 30, 1, ?)", orgId, now);
    db.run("INSERT INTO users (id, org_id, email, name, role, pw_hash, created_at) VALUES (?, ?, ?, 'Demo Operator', 'admin', ?, ?)", newId(), orgId, DEMO_EMAIL, pw, now);
    db.run("INSERT INTO sites (id, org_id, name, armed, sensitivity, consent_by, consent_at, created_at) VALUES (?, ?, 'Princes Street Office', 1, 6, 'demo', ?, ?)", siteId, orgId, now, now);
    const sensors = [
      ['Front Door', -7, 3], ['Hallway', -3.5, 0], ['Boardroom', 2.5, 4.5], ['Server Room', 6.5, -2.5], ['Kitchen', 0, -5.5],
    ];
    for (const [name, x, y] of sensors) {
      db.run('INSERT INTO sensors (id, org_id, site_id, name, pos_x, pos_y, secret_enc, simulated, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?)',
        newId(), orgId, siteId, name, x, y, encrypt(randomToken(32)), now);
    }
  });
  console.log(`Demo organisation ready — sign in as ${DEMO_EMAIL} / ${password}`);
}
