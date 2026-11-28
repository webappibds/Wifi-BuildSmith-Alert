import { test } from 'node:test';
import assert from 'node:assert/strict';
process.env.DB_PATH = ':memory:';
const { totpAt, verifyTotp, base32Encode, encrypt, decrypt, hashPassword, verifyPassword, passwordProblems } = await import('../src/security.js');
const { isPrivateAddress } = await import('../src/engine.js');

test('TOTP matches the RFC 6238 test vector', () => {
  const secret = base32Encode(Buffer.from('12345678901234567890'));
  assert.equal(totpAt(secret, 1), '287082');           // T = 59 s
  assert.equal(totpAt(secret, 37037036), '081804');    // T = 1111111109 s
  assert.ok(verifyTotp(secret, '287082', 59_000));
  assert.ok(!verifyTotp(secret, '000000', 59_000));
  assert.ok(!verifyTotp(secret, 'abc', 59_000));
});

test('secrets at rest are encrypted and tamper-evident', () => {
  const c = encrypt('sensor-key');
  assert.notEqual(c, 'sensor-key');
  assert.equal(decrypt(c), 'sensor-key');
  const parts = c.split('.');
  parts[2] = parts[2].slice(0, -2) + (parts[2].endsWith('AA') ? 'BB' : 'AA');
  assert.throws(() => decrypt(parts.join('.')));
});

test('passwords are salted scrypt hashes', async () => {
  const a = await hashPassword('correct-horse-battery-1');
  const b = await hashPassword('correct-horse-battery-1');
  assert.notEqual(a, b);
  assert.ok(await verifyPassword('correct-horse-battery-1', a));
  assert.ok(!(await verifyPassword('wrong-password-here', a)));
  assert.ok(passwordProblems('short').length > 0);
  assert.deepEqual(passwordProblems('a long enough passphrase'), []);
});

test('private and loopback addresses are recognised (webhook SSRF guard)', () => {
  for (const ip of ['127.0.0.1', '10.1.2.3', '172.16.0.1', '192.168.1.1', '169.254.169.254', '::1', 'fd00::1', '::ffff:10.0.0.1', '100.64.0.1']) assert.ok(isPrivateAddress(ip), ip);
  for (const ip of ['8.8.8.8', '1.1.1.1', '2606:4700::1111']) assert.ok(!isPrivateAddress(ip), ip);
});
