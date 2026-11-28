// Starts the app on a random port with an in-memory database.
process.env.DB_PATH = ':memory:';
process.env.NODE_ENV = 'test';
process.env.COOKIE_SECURE = '0';
process.env.ALLOW_REGISTRATION = '1';

const { createServer } = await import('node:http');
const { openDb } = await import('../src/db.js');
const { Engine } = await import('../src/engine.js');
const { createApp } = await import('../src/app.js');

export async function start() {
  const db = openDb(':memory:');
  const engine = new Engine(db);
  const server = createServer(createApp({ db, engine }));
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${server.address().port}`;
  return { db, engine, base, close: () => { engine.stop(); server.closeAllConnections(); return new Promise((r) => server.close(r)); } };
}

/** A tiny cookie-keeping client that behaves like the browser console. */
export function client(base) {
  let cookie = '', csrf = '';
  const c = {
    async req(path, { method = 'GET', body, headers = {}, noCsrf = false, origin = base } = {}) {
      const h = { ...headers };
      if (cookie) h.cookie = cookie;
      if (body !== undefined) h['content-type'] = 'application/json';
      if (method !== 'GET') { h.origin = origin; if (csrf && !noCsrf) h['x-csrf-token'] = csrf; }
      const res = await fetch(base + path, { method, headers: h, body: body === undefined ? undefined : JSON.stringify(body) });
      const set = res.headers.get('set-cookie');
      if (set) cookie = set.split(';')[0];
      const data = await res.json().catch(() => ({}));
      return { status: res.status, data, headers: res.headers };
    },
    async refresh() { const r = await c.req('/api/session'); csrf = r.data.csrf || ''; return r.data; },
    async register(orgName, email, extra = {}) {
      const r = await c.req('/api/auth/register', { method: 'POST', body: { orgName, name: 'Test User', email, password: 'correct-horse-battery-1', acceptTerms: true, ...extra } });
      await c.refresh();
      return r;
    },
  };
  return c;
}
