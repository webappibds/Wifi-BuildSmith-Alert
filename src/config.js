import { randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';

const env = process.env;
const bool = (v, d) => (v === undefined || v === '' ? d : ['1', 'true', 'yes', 'on'].includes(String(v).toLowerCase()));
const port = Number(env.PORT || 8080);

export const config = {
  env: env.NODE_ENV || 'development',
  port,
  host: env.HOST || '0.0.0.0',
  publicOrigin: (env.PUBLIC_ORIGIN || `http://localhost:${port}`).replace(/\/$/, ''),
  dbPath: env.DB_PATH || 'data/bsa.sqlite',
  appSecret: env.APP_SECRET || '',
  cookieSecure: bool(env.COOKIE_SECURE, true),
  trustProxy: bool(env.TRUST_PROXY, false),
  demoMode: bool(env.DEMO_MODE, false),
  allowRegistration: bool(env.ALLOW_REGISTRATION, true),
  allowPrivateWebhooks: bool(env.ALLOW_PRIVATE_WEBHOOKS, false),
  platformAdmins: (env.PLATFORM_ADMIN_EMAILS || '').split(',').map((s) => s.trim().toLowerCase()).filter(Boolean),
  sessionTtlHours: Number(env.SESSION_TTL_HOURS || 12),
};

export const PLANS = {
  starter: { label: 'Starter', sensors: 3, sites: 1, members: 3, retentionMax: 30 },
  pro: { label: 'Professional', sensors: 16, sites: 5, members: 15, retentionMax: 180 },
  enterprise: { label: 'Enterprise', sensors: 250, sites: 100, members: 500, retentionMax: 730 },
};

if (config.appSecret.length < 32) {
  if (config.env === 'production') {
    throw new Error('APP_SECRET must be set (at least 32 characters) when NODE_ENV=production');
  }
  // Development: keep a generated secret next to the database so encrypted
  // sensor secrets survive restarts.
  const file = config.dbPath === ':memory:' ? null : `${dirname(config.dbPath)}/.app-secret`;
  if (file && existsSync(file)) {
    config.appSecret = readFileSync(file, 'utf8').trim();
  } else {
    config.appSecret = randomBytes(32).toString('hex');
    if (file) {
      mkdirSync(dirname(file), { recursive: true });
      writeFileSync(file, config.appSecret, { mode: 0o600 });
    }
  }
}
