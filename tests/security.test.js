'use strict';
/* Adversarial / deep-path tests: crafted containers, rollback paths,
   boundary values, parser-context style name attacks. */
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const vault = require('../vault');

const PW = 'Correct-Horse-Battery-42!';
const FAST = { kdf: { N: 1024 } };

function tmpDir(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'arjo-vault-sec-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}
function makeVault(t) {
  const dir = tmpDir(t);
  const vaultPath = path.join(dir, 'test.arjvault');
  const session = vault.createVault(vaultPath, PW, FAST);
  return { dir, vaultPath, session };
}
function throwsCode(fn, code) {
  assert.throws(fn, err => err instanceof vault.VaultError && err.code === code);
}

/** Decrypt a container with the known password, mutate payload, re-encrypt.
    Simulates a payload crafted by someone who knows the password (or a bug):
    structural validation must still reject unsafe contents. */
function craftPayload(vaultPath, mutate) {
  const env = JSON.parse(fs.readFileSync(vaultPath, 'utf8'));
  const salt = Buffer.from(env.kdf.salt, 'base64');
  const key = crypto.scryptSync(PW, salt, 32, { N: env.kdf.N, r: env.kdf.r, p: env.kdf.p, maxmem: 512 * 1024 * 1024 });
  const aad = Buffer.from(JSON.stringify({
    magic: 'ARJO-VAULT', formatVersion: 1,
    kdf: { name: 'scrypt', N: env.kdf.N, r: env.kdf.r, p: env.kdf.p, keyLen: 32, salt: env.kdf.salt },
    cipher: 'aes-256-gcm',
  }), 'utf8');
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(env.cipher.iv, 'base64'));
  decipher.setAAD(aad);
  decipher.setAuthTag(Buffer.from(env.cipher.tag, 'base64'));
  const payload = JSON.parse(Buffer.concat([
    decipher.update(Buffer.from(env.ciphertext, 'base64')), decipher.final(),
  ]).toString('utf8'));
  mutate(payload);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(aad);
  const ciphertext = Buffer.concat([cipher.update(JSON.stringify(payload), 'utf8'), cipher.final()]);
  env.cipher.iv = iv.toString('base64');
  env.cipher.tag = cipher.getAuthTag().toString('base64');
  env.ciphertext = ciphertext.toString('base64');
  fs.writeFileSync(vaultPath, JSON.stringify(env));
}

test('crafted payload with duplicate names is rejected on unlock', t => {
  const { vaultPath, session } = makeVault(t);
  vault.addData(session, 'a.txt', Buffer.from('a'));
  vault.lockVault(session);
  craftPayload(vaultPath, payload => {
    const copy = JSON.parse(JSON.stringify(payload.entries[0]));
    copy.id = crypto.randomUUID();
    copy.name = 'A.TXT';
    payload.entries.push(copy);
  });
  throwsCode(() => vault.unlockVault(vaultPath, PW), 'CORRUPT');
});

test('crafted payload with traversal name is rejected on unlock', t => {
  const { vaultPath, session } = makeVault(t);
  vault.addData(session, 'a.txt', Buffer.from('a'));
  vault.lockVault(session);
  craftPayload(vaultPath, payload => { payload.entries[0].name = '../../etc/cron.d/evil'; });
  throwsCode(() => vault.unlockVault(vaultPath, PW), 'CORRUPT');
});

test('crafted payload with lying size/hash is rejected on unlock', t => {
  const { vaultPath, session } = makeVault(t);
  vault.addData(session, 'a.txt', Buffer.from('a'));
  vault.lockVault(session);
  craftPayload(vaultPath, payload => { payload.entries[0].size = 9999; });
  throwsCode(() => vault.unlockVault(vaultPath, PW), 'CORRUPT');
});

test('crafted payload with swapped data (hash mismatch) is rejected', t => {
  const { vaultPath, session } = makeVault(t);
  vault.addData(session, 'a.txt', Buffer.from('original'));
  vault.lockVault(session);
  craftPayload(vaultPath, payload => {
    payload.entries[0].data = Buffer.from('replaced').toString('base64');
  });
  throwsCode(() => vault.unlockVault(vaultPath, PW), 'CORRUPT');
});

test('unlock through a symlink is refused', t => {
  const { dir, vaultPath, session } = makeVault(t);
  vault.lockVault(session);
  const link = path.join(dir, 'link.arjvault');
  fs.symlinkSync(vaultPath, link);
  throwsCode(() => vault.unlockVault(link, PW), 'UNSAFE_PATH');
});

test('replace near total cap: net growth counts only new data minus dropped history', t => {
  const { dir, session } = makeVault(t);
  // Seed a large entry directly; point the vault at a missing folder so the
  // save fails fast AFTER the cap check, proving the cap check passed.
  const big = Buffer.alloc(240 * 1024 * 1024, 0x61);
  session.entries.push({
    id: crypto.randomUUID(), name: 'big.bin', data: big,
    sha256: crypto.createHash('sha256').update(big).digest('hex'),
    addedAt: null, modifiedAt: null, version: 1, history: [],
  });
  session.path = path.join(dir, 'gone', 'v.arjvault');
  // Correct net growth is 10 MiB (total 250 MiB <= 256 MiB): must reach the
  // write stage and fail there, not at the cap check.
  throwsCode(() => vault.addData(session, 'big.bin', Buffer.alloc(10 * 1024 * 1024)), 'WRITE_FAILED');
  // Rollback restored the original entry.
  assert.equal(session.entries[0].data.length, 240 * 1024 * 1024);
  assert.equal(session.entries[0].version, 1);
  vault.lockVault(session);
});

test('change password rolls back when the write fails', t => {
  const { dir, vaultPath, session } = makeVault(t);
  vault.addData(session, 'a.txt', Buffer.from('data'));
  const backup = path.join(dir, 'copy');
  fs.renameSync(vaultPath, backup);
  fs.mkdirSync(vaultPath);
  assert.throws(() => vault.changePassword(session, PW, 'New-Password-99!'), vault.VaultError);
  fs.rmdirSync(vaultPath);
  fs.renameSync(backup, vaultPath);
  // Session still works with the old key and can save.
  vault.addData(session, 'b.txt', Buffer.from('more'));
  vault.lockVault(session);
  const reopened = vault.unlockVault(vaultPath, PW);
  assert.equal(vault.listEntries(reopened).length, 2);
  vault.lockVault(reopened);
  throwsCode(() => vault.unlockVault(vaultPath, 'New-Password-99!'), 'WRONG_PASSWORD_OR_CORRUPT');
});

test('replace rolls back version and history when the write fails', t => {
  const { dir, vaultPath, session } = makeVault(t);
  vault.addData(session, 'f.txt', Buffer.from('v1'));
  vault.addData(session, 'f.txt', Buffer.from('v2'));
  const backup = path.join(dir, 'copy');
  fs.renameSync(vaultPath, backup);
  fs.mkdirSync(vaultPath);
  assert.throws(() => vault.addData(session, 'f.txt', Buffer.from('v3')), vault.VaultError);
  fs.rmdirSync(vaultPath);
  fs.renameSync(backup, vaultPath);
  const [entry] = vault.listEntries(session);
  assert.equal(entry.version, 2);
  assert.equal(entry.history.length, 1);
  assert.equal(vault.extractData(session, 'f.txt').data.toString(), 'v2');
  vault.lockVault(session);
});

test('password boundaries: 8 ok, 7 refused on create, >1024 refused', t => {
  const dir = tmpDir(t);
  const s = vault.createVault(path.join(dir, 'a.arjvault'), '12345678', FAST);
  vault.lockVault(s);
  throwsCode(() => vault.createVault(path.join(dir, 'b.arjvault'), '1234567', FAST), 'WEAK_PASSWORD');
  throwsCode(() => vault.createVault(path.join(dir, 'c.arjvault'), 'x'.repeat(1025), FAST), 'BAD_PASSWORD');
  throwsCode(() => vault.unlockVault(path.join(dir, 'a.arjvault'), 'x'.repeat(1025)), 'BAD_PASSWORD');
});

test('name boundaries: 255 chars ok, 256 refused; rename sanitizes traversal', t => {
  const { session } = makeVault(t);
  const name255 = 'a'.repeat(251) + '.txt';
  vault.addData(session, name255, Buffer.from('x'));
  throwsCode(() => vault.addData(session, 'a'.repeat(252) + '.txt', Buffer.from('x')), 'BAD_NAME');
  vault.addData(session, 'old.txt', Buffer.from('y'));
  const renamed = vault.renameEntry(session, 'old.txt', '../../../new.txt');
  assert.equal(renamed.name, 'new.txt');
  vault.lockVault(session);
});

test('search treats query as literal text, not regex', t => {
  const { session } = makeVault(t);
  vault.addData(session, 'a+b (final).txt', Buffer.from('1'));
  vault.addData(session, 'aab.txt', Buffer.from('2'));
  assert.equal(vault.searchEntries(session, 'a+b').length, 1);
  assert.equal(vault.searchEntries(session, '.*').length, 0);
  assert.equal(vault.searchEntries(session, '(').length, 1);
  vault.lockVault(session);
});

test('history persists across lock/unlock and extracts after reopen', t => {
  const { vaultPath, session } = makeVault(t);
  vault.addData(session, 'doc.txt', Buffer.from('first'));
  vault.addData(session, 'doc.txt', Buffer.from('second'));
  vault.lockVault(session);
  const reopened = vault.unlockVault(vaultPath, PW);
  assert.equal(vault.extractData(reopened, 'doc.txt', 1).data.toString(), 'first');
  assert.equal(vault.extractData(reopened, 'doc.txt', 2).data.toString(), 'second');
  vault.lockVault(reopened);
});

test('export backup refuses symlink destination and missing folder', t => {
  const { dir, session } = makeVault(t);
  vault.addData(session, 'a.txt', Buffer.from('x'));
  const target = path.join(dir, 'target.arjvault');
  fs.writeFileSync(target, 'keep');
  const link = path.join(dir, 'link.arjvault');
  fs.symlinkSync(target, link);
  throwsCode(() => vault.exportBackup(session, link, { overwrite: true }), 'UNSAFE_PATH');
  assert.equal(fs.readFileSync(target, 'utf8'), 'keep');
  throwsCode(() => vault.exportBackup(session, path.join(dir, 'gone', 'b.arjvault')), 'BAD_PATH');
  vault.lockVault(session);
});

test('auto-lock arm caps absurd values and ignores junk', () => {
  const timer = new vault.AutoLockTimer(() => {});
  assert.equal(timer.arm(10 ** 12), 24 * 60 * 60 * 1000);
  timer.disarm();
  assert.equal(timer.arm('junk'), 0);
  assert.equal(timer.arm(-5), 0);
  assert.equal(timer.armed, false);
});

test('extract into symlinked folder lands in the real folder only', t => {
  const { dir, session } = makeVault(t);
  vault.addData(session, 'x.txt', Buffer.from('x-content'));
  const real = path.join(dir, 'real');
  fs.mkdirSync(real);
  const linkDir = path.join(dir, 'linkdir');
  fs.symlinkSync(real, linkDir);
  const result = vault.extractEntry(session, 'x.txt', linkDir);
  assert.equal(path.dirname(result.path), fs.realpathSync(real));
  assert.equal(fs.readFileSync(path.join(real, 'x.txt'), 'utf8'), 'x-content');
  vault.lockVault(session);
});

test('many small files: list sorted, search and integrity at scale', t => {
  const { session } = makeVault(t);
  for (let i = 0; i < 60; i++) {
    vault.addData(session, `file-${String(i).padStart(3, '0')}.txt`, Buffer.from(`content-${i}`));
  }
  const names = vault.listEntries(session).map(e => e.name);
  assert.deepEqual(names, [...names].sort((a, b) => a.localeCompare(b)));
  assert.equal(vault.searchEntries(session, 'file-05').length, 10);
  assert.equal(vault.integrityCheck(session).ok, true);
  vault.lockVault(session);
});
