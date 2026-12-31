'use strict';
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
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'arjo-vault-test-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}
function makeVault(t, password = PW) {
  const dir = tmpDir(t);
  const vaultPath = path.join(dir, 'test.arjvault');
  const session = vault.createVault(vaultPath, password, FAST);
  return { dir, vaultPath, session };
}
function throwsCode(fn, code) {
  assert.throws(fn, err => err instanceof vault.VaultError && err.code === code);
}

test('create + unlock round-trip preserves files byte-exactly', t => {
  const { vaultPath, session } = makeVault(t);
  const binary = crypto.randomBytes(100000);
  vault.addData(session, 'notes.txt', Buffer.from('hello vault', 'utf8'));
  vault.addData(session, 'blob.bin', binary);
  vault.addData(session, 'empty.dat', Buffer.alloc(0));
  vault.lockVault(session);
  const reopened = vault.unlockVault(vaultPath, PW);
  assert.equal(vault.listEntries(reopened).length, 3);
  assert.equal(vault.extractData(reopened, 'notes.txt').data.toString('utf8'), 'hello vault');
  assert.deepEqual(vault.extractData(reopened, 'blob.bin').data, binary);
  assert.equal(vault.extractData(reopened, 'empty.dat').data.length, 0);
  vault.lockVault(reopened);
});

test('container on disk contains no plaintext file content or names', t => {
  const { vaultPath, session } = makeVault(t);
  vault.addData(session, 'secret-plans.txt', Buffer.from('TOP-SECRET-CONTENT-12345'));
  vault.lockVault(session);
  const raw = fs.readFileSync(vaultPath, 'utf8');
  assert.ok(!raw.includes('TOP-SECRET-CONTENT-12345'));
  assert.ok(!raw.includes('secret-plans'));
  assert.ok(!raw.includes(PW));
  const env = JSON.parse(raw);
  assert.equal(env.magic, 'ARJO-VAULT');
  assert.equal(env.cipher.name, 'aes-256-gcm');
  assert.equal(env.kdf.name, 'scrypt');
});

test('vault file permissions are owner-only (0600)', t => {
  const { vaultPath, session } = makeVault(t);
  vault.addData(session, 'a.txt', Buffer.from('x'));
  const mode = fs.statSync(vaultPath).mode & 0o777;
  assert.equal(mode, 0o600);
  vault.lockVault(session);
});

test('wrong password is refused with ambiguous error', t => {
  const { vaultPath, session } = makeVault(t);
  vault.addData(session, 'a.txt', Buffer.from('x'));
  vault.lockVault(session);
  throwsCode(() => vault.unlockVault(vaultPath, 'Wrong-Password-123'), 'WRONG_PASSWORD_OR_CORRUPT');
  throwsCode(() => vault.unlockVault(vaultPath, ''), 'BAD_PASSWORD');
});

test('create refuses weak password, existing file, missing folder', t => {
  const dir = tmpDir(t);
  throwsCode(() => vault.createVault(path.join(dir, 'v.arjvault'), 'short', FAST), 'WEAK_PASSWORD');
  const p = path.join(dir, 'v.arjvault');
  fs.writeFileSync(p, 'existing');
  throwsCode(() => vault.createVault(p, PW, FAST), 'EXISTS');
  assert.equal(fs.readFileSync(p, 'utf8'), 'existing', 'existing file untouched');
  throwsCode(() => vault.createVault(path.join(dir, 'nope', 'v.arjvault'), PW, FAST), 'BAD_PATH');
  const s = vault.createVault(p, PW, { ...FAST, overwrite: true });
  vault.lockVault(s);
  assert.ok(vault.unlockVault(p, PW));
});

test('unlock refuses missing, empty, non-vault, and directory paths', t => {
  const dir = tmpDir(t);
  throwsCode(() => vault.unlockVault(path.join(dir, 'missing.arjvault'), PW), 'NOT_FOUND');
  const empty = path.join(dir, 'empty.arjvault');
  fs.writeFileSync(empty, '');
  throwsCode(() => vault.unlockVault(empty, PW), 'CORRUPT');
  const junk = path.join(dir, 'junk.arjvault');
  fs.writeFileSync(junk, 'this is not a vault at all');
  throwsCode(() => vault.unlockVault(junk, PW), 'CORRUPT');
  const json = path.join(dir, 'json.arjvault');
  fs.writeFileSync(json, JSON.stringify({ magic: 'OTHER' }));
  throwsCode(() => vault.unlockVault(json, PW), 'CORRUPT');
  throwsCode(() => vault.unlockVault(dir, PW), 'NOT_FOUND');
});

test('tampering with ciphertext, tag, iv, salt, or kdf params fails unlock', t => {
  const { dir, vaultPath, session } = makeVault(t);
  vault.addData(session, 'a.txt', Buffer.from('payload'));
  vault.lockVault(session);
  const original = JSON.parse(fs.readFileSync(vaultPath, 'utf8'));
  const flip = b64 => {
    const buf = Buffer.from(b64, 'base64');
    buf[0] ^= 0xff;
    return buf.toString('base64');
  };
  const cases = [
    env => { env.ciphertext = flip(env.ciphertext); },
    env => { env.cipher.tag = flip(env.cipher.tag); },
    env => { env.cipher.iv = flip(env.cipher.iv); },
    env => { env.kdf.salt = flip(env.kdf.salt); },
    env => { env.kdf.N = 2048; },
    env => { env.formatVersion = 99; },
  ];
  cases.forEach((mutate, i) => {
    const env = JSON.parse(JSON.stringify(original));
    mutate(env);
    const p = path.join(dir, `tampered-${i}.arjvault`);
    fs.writeFileSync(p, JSON.stringify(env));
    assert.throws(() => vault.unlockVault(p, PW), vault.VaultError, `case ${i} must fail`);
  });
});

test('crafted KDF headers cannot force huge allocations', t => {
  const dir = tmpDir(t);
  const mk = (kdf, name) => {
    const p = path.join(dir, name);
    fs.writeFileSync(p, JSON.stringify({
      magic: 'ARJO-VAULT', formatVersion: 1,
      kdf: { name: 'scrypt', keyLen: 32, salt: crypto.randomBytes(32).toString('base64'), ...kdf },
      cipher: { name: 'aes-256-gcm', iv: crypto.randomBytes(12).toString('base64'), tag: crypto.randomBytes(16).toString('base64') },
      ciphertext: crypto.randomBytes(64).toString('base64'),
    }));
    return p;
  };
  throwsCode(() => vault.unlockVault(mk({ N: 2 ** 30, r: 8, p: 1 }, 'a.arjvault'), PW), 'CORRUPT');
  throwsCode(() => vault.unlockVault(mk({ N: 1000, r: 8, p: 1 }, 'b.arjvault'), PW), 'CORRUPT');
  throwsCode(() => vault.unlockVault(mk({ N: 1048576, r: 32, p: 16 }, 'c.arjvault'), PW), 'CORRUPT');
  throwsCode(() => vault.unlockVault(mk({ N: 1024, r: 8, p: 1, keyLen: 16 }, 'd.arjvault'), PW), 'CORRUPT');
});

test('random corrupt files never crash unlock with non-VaultError', t => {
  const dir = tmpDir(t);
  for (let i = 0; i < 40; i++) {
    const p = path.join(dir, `fuzz-${i}.arjvault`);
    fs.writeFileSync(p, crypto.randomBytes(crypto.randomInt(1, 4096)));
    assert.throws(() => vault.unlockVault(p, PW), vault.VaultError);
  }
});

test('addFile reads real files; refuses folders, symlinks, vault itself, missing', t => {
  const { dir, vaultPath, session } = makeVault(t);
  const src = path.join(dir, 'report.pdf');
  fs.writeFileSync(src, Buffer.from('%PDF-fake-content'));
  const entry = vault.addFile(session, src);
  assert.equal(entry.name, 'report.pdf');
  assert.equal(entry.size, 17);
  throwsCode(() => vault.addFile(session, dir), 'BAD_PATH');
  throwsCode(() => vault.addFile(session, path.join(dir, 'missing.txt')), 'NOT_FOUND');
  throwsCode(() => vault.addFile(session, vaultPath), 'BAD_PATH');
  const link = path.join(dir, 'link.txt');
  fs.symlinkSync(src, link);
  throwsCode(() => vault.addFile(session, link), 'UNSAFE_PATH');
  vault.lockVault(session);
});

test('entry names are sanitized: traversal parts stripped, junk refused', t => {
  const { session } = makeVault(t);
  assert.equal(vault.sanitizeEntryName('../../etc/passwd'), 'passwd');
  assert.equal(vault.sanitizeEntryName('C:\\Users\\x\\file.txt'), 'file.txt');
  assert.equal(vault.sanitizeEntryName('normal name (1).txt'), 'normal name (1).txt');
  for (const bad of ['', '   ', '.', '..', '/', '\\\\', 'a'.repeat(256), 'bad\u0000name', 42, null]) {
    assert.throws(() => vault.sanitizeEntryName(bad), vault.VaultError, JSON.stringify(bad));
  }
  const e = vault.addData(session, '../../../evil.sh', Buffer.from('echo hi'));
  assert.equal(e.name, 'evil.sh');
  vault.lockVault(session);
});

test('extract writes verified copy, refuses overwrite and symlink targets', t => {
  const { dir, session } = makeVault(t);
  vault.addData(session, 'doc.txt', Buffer.from('document body'));
  const outDir = path.join(dir, 'out');
  fs.mkdirSync(outDir);
  const result = vault.extractEntry(session, 'doc.txt', outDir);
  assert.equal(fs.readFileSync(result.path, 'utf8'), 'document body');
  assert.equal(path.dirname(result.path), fs.realpathSync(outDir));
  throwsCode(() => vault.extractEntry(session, 'doc.txt', outDir), 'EXISTS');
  assert.equal(fs.readFileSync(result.path, 'utf8'), 'document body', 'not overwritten');
  const again = vault.extractEntry(session, 'doc.txt', outDir, { overwrite: true });
  assert.equal(again.size, 13);
  // Symlink at destination must not be followed.
  fs.unlinkSync(result.path);
  const victim = path.join(dir, 'victim.txt');
  fs.writeFileSync(victim, 'victim');
  fs.symlinkSync(victim, result.path);
  throwsCode(() => vault.extractEntry(session, 'doc.txt', outDir, { overwrite: true }), 'UNSAFE_PATH');
  assert.equal(fs.readFileSync(victim, 'utf8'), 'victim');
  throwsCode(() => vault.extractEntry(session, 'doc.txt', path.join(dir, 'missing-dir')), 'BAD_PATH');
  throwsCode(() => vault.extractEntry(session, 'nope.txt', outDir), 'NOT_FOUND');
  vault.lockVault(session);
});

test('versioning: replace keeps up to 3 earlier versions, extractable', t => {
  const { dir, session } = makeVault(t);
  for (let v = 1; v <= 6; v++) vault.addData(session, 'file.txt', Buffer.from(`version-${v}`));
  const [entry] = vault.listEntries(session);
  assert.equal(entry.version, 6);
  assert.deepEqual(entry.history.map(h => h.version), [5, 4, 3]);
  assert.equal(vault.extractData(session, 'file.txt').data.toString(), 'version-6');
  assert.equal(vault.extractData(session, 'file.txt', 4).data.toString(), 'version-4');
  throwsCode(() => vault.extractData(session, 'file.txt', 2), 'NOT_FOUND');
  throwsCode(() => vault.extractData(session, 'file.txt', 99), 'NOT_FOUND');
  const outDir = path.join(dir, 'out');
  fs.mkdirSync(outDir);
  const old = vault.extractEntry(session, 'file.txt', outDir, { version: 3 });
  assert.equal(fs.readFileSync(old.path, 'utf8'), 'version-3');
  // Case-insensitive replace keeps one entry.
  vault.addData(session, 'FILE.TXT', Buffer.from('version-7'));
  assert.equal(vault.listEntries(session).length, 1);
  assert.equal(vault.listEntries(session)[0].name, 'FILE.TXT');
  vault.lockVault(session);
});

test('delete and rename persist across lock/unlock; rename clash refused', t => {
  const { vaultPath, session } = makeVault(t);
  vault.addData(session, 'a.txt', Buffer.from('a'));
  vault.addData(session, 'b.txt', Buffer.from('b'));
  throwsCode(() => vault.renameEntry(session, 'a.txt', 'B.TXT'), 'EXISTS');
  vault.renameEntry(session, 'a.txt', 'renamed.txt');
  vault.deleteEntry(session, 'b.txt');
  throwsCode(() => vault.deleteEntry(session, 'b.txt'), 'NOT_FOUND');
  vault.lockVault(session);
  const reopened = vault.unlockVault(vaultPath, PW);
  assert.deepEqual(vault.listEntries(reopened).map(e => e.name), ['renamed.txt']);
  vault.lockVault(reopened);
});

test('search is case-insensitive substring; empty query lists all', t => {
  const { session } = makeVault(t);
  vault.addData(session, 'Tax-2026.pdf', Buffer.from('1'));
  vault.addData(session, 'photo.png', Buffer.from('2'));
  vault.addData(session, 'tax-notes.txt', Buffer.from('3'));
  assert.equal(vault.searchEntries(session, 'TAX').length, 2);
  assert.equal(vault.searchEntries(session, '').length, 3);
  assert.equal(vault.searchEntries(session, 'zzz').length, 0);
  assert.equal(vault.searchEntries(session, null).length, 3);
  vault.lockVault(session);
});

test('integrity check passes clean vault and detects in-memory corruption', t => {
  const { vaultPath, session } = makeVault(t);
  vault.addData(session, 'a.txt', Buffer.from('alpha'));
  vault.addData(session, 'a.txt', Buffer.from('alpha-v2'));
  vault.addData(session, 'b.txt', Buffer.from('beta'));
  const report = vault.integrityCheck(session);
  assert.equal(report.ok, true);
  assert.equal(report.checkedEntries, 2);
  assert.equal(report.checkedVersions, 3);
  session.entries[0].data[0] ^= 0xff; // simulate corruption
  const bad = vault.integrityCheck(session);
  assert.equal(bad.ok, false);
  assert.ok(bad.problems.length >= 1);
  vault.lockVault(session);
  assert.equal(vault.verifyContainerFile(vaultPath, PW).ok, true);
  throwsCode(() => vault.verifyContainerFile(vaultPath, 'nope-nope-nope'), 'WRONG_PASSWORD_OR_CORRUPT');
});

test('change password: old stops working, new works, wrong old refused', t => {
  const { vaultPath, session } = makeVault(t);
  vault.addData(session, 'a.txt', Buffer.from('data'));
  throwsCode(() => vault.changePassword(session, 'not-the-password', 'New-Password-99!'), 'WRONG_PASSWORD_OR_CORRUPT');
  throwsCode(() => vault.changePassword(session, PW, PW), 'BAD_PASSWORD');
  throwsCode(() => vault.changePassword(session, PW, 'short'), 'WEAK_PASSWORD');
  vault.changePassword(session, PW, 'New-Password-99!');
  vault.lockVault(session);
  throwsCode(() => vault.unlockVault(vaultPath, PW), 'WRONG_PASSWORD_OR_CORRUPT');
  const reopened = vault.unlockVault(vaultPath, 'New-Password-99!');
  assert.equal(vault.extractData(reopened, 'a.txt').data.toString(), 'data');
  vault.lockVault(reopened);
});

test('export backup is a verified, independently openable copy', t => {
  const { dir, vaultPath, session } = makeVault(t);
  vault.addData(session, 'a.txt', Buffer.from('backup-me'));
  const backupPath = path.join(dir, 'backup.arjvault');
  const result = vault.exportBackup(session, backupPath);
  assert.equal(result.bytes, fs.statSync(backupPath).size);
  throwsCode(() => vault.exportBackup(session, backupPath), 'EXISTS');
  throwsCode(() => vault.exportBackup(session, vaultPath, { overwrite: true }), 'BAD_PATH');
  vault.lockVault(session);
  const fromBackup = vault.unlockVault(backupPath, PW);
  assert.equal(vault.extractData(fromBackup, 'a.txt').data.toString(), 'backup-me');
  vault.lockVault(fromBackup);
});

test('lock wipes key and blocks all operations', t => {
  const { session } = makeVault(t);
  vault.addData(session, 'a.txt', Buffer.from('x'));
  vault.lockVault(session);
  assert.equal(session.key, null);
  assert.equal(session.entries.length, 0);
  throwsCode(() => vault.listEntries(session), 'LOCKED');
  throwsCode(() => vault.addData(session, 'b.txt', Buffer.from('y')), 'LOCKED');
  throwsCode(() => vault.integrityCheck(session), 'LOCKED');
  vault.lockVault(session); // double lock is harmless
  vault.lockVault(null);
});

test('caps: per-file limit enforced without partial writes', t => {
  const { session } = makeVault(t);
  const tooBig = Buffer.alloc(vault.LIMITS.maxFileBytes + 1);
  throwsCode(() => vault.addData(session, 'huge.bin', tooBig), 'TOO_LARGE');
  assert.equal(vault.listEntries(session).length, 0);
  vault.lockVault(session);
});

test('caps: entry count limit enforced', t => {
  const { session } = makeVault(t);
  // Seed entries directly to avoid 1000 re-encryptions, then try one more add.
  for (let i = 0; i < vault.LIMITS.maxEntries; i++) {
    session.entries.push({
      id: crypto.randomUUID(), name: `f${i}.txt`, data: Buffer.from('x'),
      sha256: crypto.createHash('sha256').update('x').digest('hex'),
      addedAt: null, modifiedAt: null, version: 1, history: [],
    });
  }
  throwsCode(() => vault.addData(session, 'one-more.txt', Buffer.from('y')), 'TOO_MANY');
  vault.lockVault(session);
});

test('failed save rolls back in-memory state (no false success)', t => {
  const { dir, vaultPath, session } = makeVault(t);
  vault.addData(session, 'kept.txt', Buffer.from('kept'));
  // Replace the vault file with a directory so the atomic rename fails
  // (chmod read-only does not stop root, so simulate failure structurally).
  const backup = path.join(dir, 'vault-backup-copy');
  fs.renameSync(vaultPath, backup);
  fs.mkdirSync(vaultPath);
  try {
    assert.throws(() => vault.addData(session, 'new.txt', Buffer.from('new')), vault.VaultError);
    assert.deepEqual(vault.listEntries(session).map(e => e.name), ['kept.txt']);
    assert.throws(() => vault.deleteEntry(session, 'kept.txt'), vault.VaultError);
    assert.deepEqual(vault.listEntries(session).map(e => e.name), ['kept.txt']);
  } finally {
    fs.rmdirSync(vaultPath);
    fs.renameSync(backup, vaultPath);
  }
  vault.lockVault(session);
  const reopened = vault.unlockVault(vaultPath, PW);
  assert.deepEqual(vault.listEntries(reopened).map(e => e.name), ['kept.txt']);
  vault.lockVault(reopened);
});

test('password strength scoring and generator', () => {
  assert.equal(vault.passwordStrength('').score, 0);
  assert.ok(vault.passwordStrength('password').score <= 1);
  assert.ok(vault.passwordStrength('aaaaaaaaaaaa').issues.length > 0);
  const strong = vault.passwordStrength('Tr0ub4dor&3xtra-Long-Phrase!');
  assert.ok(strong.score >= 3, JSON.stringify(strong));
  assert.ok(strong.entropyBits > 60);
  for (let i = 0; i < 25; i++) {
    const pw = vault.generatePassword(20);
    assert.equal(pw.length, 20);
    assert.match(pw, /[a-z]/); assert.match(pw, /[A-Z]/);
    assert.match(pw, /[0-9]/); assert.match(pw, /[^A-Za-z0-9]/);
  }
  assert.equal(vault.generatePassword(4).length, 12);
  assert.notEqual(vault.generatePassword(20), vault.generatePassword(20));
});

test('secure wipe overwrites and deletes; refuses symlink/dir; missing ok', t => {
  const dir = tmpDir(t);
  const p = path.join(dir, 'wipe-me.txt');
  fs.writeFileSync(p, Buffer.alloc(10000, 0x41));
  const result = vault.secureWipeFile(p);
  assert.equal(result.wiped, true);
  assert.equal(result.bytes, 10000);
  assert.ok(!fs.existsSync(p));
  assert.deepEqual(vault.secureWipeFile(p), { wiped: false, reason: 'missing' });
  throwsCode(() => vault.secureWipeFile(dir), 'BAD_PATH');
  const target = path.join(dir, 'target.txt');
  fs.writeFileSync(target, 'keep');
  const link = path.join(dir, 'link.txt');
  fs.symlinkSync(target, link);
  throwsCode(() => vault.secureWipeFile(link), 'UNSAFE_PATH');
  assert.equal(fs.readFileSync(target, 'utf8'), 'keep');
});

test('auto-lock timer fires, activity postpones, disarm cancels', async () => {
  let fired = 0;
  const timer = new vault.AutoLockTimer(() => { fired++; });
  timer.arm(60);
  assert.equal(timer.armed, true);
  await new Promise(r => setTimeout(r, 30));
  timer.activity();
  await new Promise(r => setTimeout(r, 40));
  assert.equal(fired, 0, 'activity postponed auto-lock');
  await new Promise(r => setTimeout(r, 60));
  assert.equal(fired, 1, 'auto-lock fired after idle period');
  timer.arm(40);
  timer.disarm();
  assert.equal(timer.armed, false);
  await new Promise(r => setTimeout(r, 60));
  assert.equal(fired, 1, 'disarmed timer did not fire');
  assert.equal(timer.arm(0), 0);
  assert.equal(timer.armed, false);
});

test('unicode names and content round-trip', t => {
  const { vaultPath, session } = makeVault(t);
  vault.addData(session, 'گزارش-نهایی.txt', Buffer.from('محتوای فارسی ✓', 'utf8'));
  vault.addData(session, 'emoji-🔐.txt', Buffer.from('🔑'));
  vault.lockVault(session);
  const reopened = vault.unlockVault(vaultPath, PW);
  assert.equal(vault.extractData(reopened, 'گزارش-نهایی.txt').data.toString('utf8'), 'محتوای فارسی ✓');
  assert.equal(vault.searchEntries(reopened, 'EMOJI').length, 1);
  vault.lockVault(reopened);
});

test('default KDF parameters are strong and used when not overridden', t => {
  const dir = tmpDir(t);
  const p = path.join(dir, 'default.arjvault');
  const s = vault.createVault(p, PW);
  vault.lockVault(s);
  const env = JSON.parse(fs.readFileSync(p, 'utf8'));
  assert.equal(env.kdf.N, 65536);
  assert.equal(env.kdf.r, 8);
  assert.equal(env.kdf.p, 1);
  assert.equal(Buffer.from(env.kdf.salt, 'base64').length, 32);
  assert.equal(Buffer.from(env.cipher.iv, 'base64').length, 12);
  const reopened = vault.unlockVault(p, PW);
  vault.lockVault(reopened);
});

test('each save uses a fresh IV (ciphertext changes for same content)', t => {
  const { vaultPath, session } = makeVault(t);
  vault.addData(session, 'a.txt', Buffer.from('same'));
  const first = fs.readFileSync(vaultPath, 'utf8');
  vault.saveVault(session);
  const second = fs.readFileSync(vaultPath, 'utf8');
  assert.notEqual(JSON.parse(first).cipher.iv, JSON.parse(second).cipher.iv);
  assert.notEqual(JSON.parse(first).ciphertext, JSON.parse(second).ciphertext);
  vault.lockVault(session);
});
