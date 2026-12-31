'use strict';
/* Self bug-hunt regression tests (2026-12-30): every test here covers a bug
   probe-verified against the pre-fix code before the fix was applied. */
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const vault = require('../vault');

const PW = 'Self-Hunt-Password-42!';
const FAST = { kdf: { N: 1024 } };
const ROOT = path.join(__dirname, '..');

function makeVault(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'arjo-vault-hunt-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const vaultPath = path.join(dir, 'test.arjvault');
  const session = vault.createVault(vaultPath, PW, FAST);
  return { dir, vaultPath, session };
}
function throwsCode(fn, code) {
  assert.throws(fn, err => err instanceof vault.VaultError && err.code === code);
}

test('extract refuses to overwrite the open vault file itself', t => {
  const { dir, vaultPath, session } = makeVault(t);
  vault.addData(session, 'test.arjvault', Buffer.from('PLAINTEXT'));
  throwsCode(() => vault.extractEntry(session, 'test.arjvault', dir, { overwrite: true }), 'BAD_PATH');
  // Vault container untouched and still unlockable with its entry intact.
  const reopened = vault.unlockVault(vaultPath, PW);
  assert.deepEqual(vault.listEntries(reopened).map(e => e.name), ['test.arjvault']);
  vault.lockVault(reopened);
});

test('extract refuses a hard link to the open vault file', t => {
  const { dir, vaultPath, session } = makeVault(t);
  vault.addData(session, 'linked.bin', Buffer.from('x'));
  fs.linkSync(vaultPath, path.join(dir, 'linked.bin'));
  throwsCode(() => vault.extractEntry(session, 'linked.bin', dir, { overwrite: true }), 'BAD_PATH');
  assert.ok(vault.unlockVault(vaultPath, PW));
});

test('secure wipe refuses a hard link to the open vault file', t => {
  const { dir, vaultPath, session } = makeVault(t);
  vault.addData(session, 'a.txt', Buffer.from('kept'));
  const hard = path.join(dir, 'hardlink.bin');
  fs.linkSync(vaultPath, hard);
  throwsCode(() => vault.secureWipeFile(hard, { refuseSameFileAs: session.path }), 'BAD_PATH');
  const reopened = vault.unlockVault(vaultPath, PW);
  assert.equal(vault.extractData(reopened, 'a.txt').data.toString(), 'kept');
  vault.lockVault(reopened);
});

test('second unlocked copy cannot silently overwrite the first copy\'s save', t => {
  const { vaultPath, session } = makeVault(t);
  const second = vault.unlockVault(vaultPath, PW);
  vault.addData(session, 'from-first.txt', Buffer.from('1'));
  throwsCode(() => vault.addData(second, 'from-second.txt', Buffer.from('2')), 'EXTERNAL_CHANGE');
  // Rolled back in memory too, and the first save is intact on disk.
  assert.deepEqual(vault.listEntries(second).map(e => e.name), []);
  const reopened = vault.unlockVault(vaultPath, PW);
  assert.deepEqual(vault.listEntries(reopened).map(e => e.name), ['from-first.txt']);
  vault.lockVault(second);
  vault.lockVault(reopened);
});

test('external tampering while open blocks the next save, writes nothing', t => {
  const { vaultPath, session } = makeVault(t);
  fs.writeFileSync(vaultPath, 'tampered-by-other-process');
  throwsCode(() => vault.addData(session, 'a.txt', Buffer.from('x')), 'EXTERNAL_CHANGE');
  assert.equal(fs.readFileSync(vaultPath, 'utf8'), 'tampered-by-other-process');
  assert.deepEqual(vault.listEntries(session), []);
});

test('file names are capped at 255 UTF-8 bytes, not just characters', t => {
  const { dir, session } = makeVault(t);
  // 100 lock emoji = 200 UTF-16 units but 400 UTF-8 bytes: unextractable.
  throwsCode(() => vault.addData(session, '\u{1F510}'.repeat(100) + '.txt', Buffer.from('x')), 'BAD_NAME');
  // Exactly 255 bytes is accepted and extracts cleanly.
  const okName = 'a'.repeat(251) + '.txt';
  vault.addData(session, okName, Buffer.from('ok'));
  const out = vault.extractEntry(session, okName, dir, {});
  assert.equal(fs.readFileSync(out.path, 'utf8'), 'ok');
});

test('failed rename rolls back name and modifiedAt', t => {
  const { dir, session } = makeVault(t);
  vault.addData(session, 'a.txt', Buffer.from('x'));
  const before = vault.listEntries(session)[0].modifiedAt;
  fs.rmSync(dir, { recursive: true, force: true });
  assert.throws(() => vault.renameEntry(session, 'a.txt', 'b.txt'), vault.VaultError);
  const after = vault.listEntries(session)[0];
  assert.equal(after.name, 'a.txt');
  assert.equal(after.modifiedAt, before);
});

test('afterPack normalizes install permissions 755/644/755 (deb umask lesson)', async () => {
  const hook = require('../scripts/after-pack.js').default;
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'arjo-vault-perm-'));
  try {
    fs.mkdirSync(path.join(root, 'resources'), { recursive: true });
    fs.writeFileSync(path.join(root, 'resources', 'app.asar'), 'x');
    fs.writeFileSync(path.join(root, 'app-bin'), 'x');
    fs.chmodSync(root, 0o2770);
    fs.chmodSync(path.join(root, 'resources'), 0o770);
    fs.chmodSync(path.join(root, 'resources', 'app.asar'), 0o660);
    fs.chmodSync(path.join(root, 'app-bin'), 0o770);
    await hook({ appOutDir: root });
    const mode = p => fs.statSync(p).mode & 0o7777;
    assert.equal(mode(root), 0o755);
    assert.equal(mode(path.join(root, 'resources')), 0o755);
    assert.equal(mode(path.join(root, 'resources', 'app.asar')), 0o644);
    assert.equal(mode(path.join(root, 'app-bin')), 0o755);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('packaging wiring: afterPack, umask 022, maintainer, current Electron', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  assert.equal(pkg.build.afterPack, 'scripts/after-pack.js');
  assert.ok(fs.existsSync(path.join(ROOT, 'scripts', 'after-pack.js')));
  assert.match(pkg.scripts['dist:linux'], /^umask 022 && electron-builder/);
  assert.match(pkg.build.linux.maintainer, /A\.R\.J/);
  assert.ok(pkg.build.linux.synopsis);
  assert.match(pkg.devDependencies.electron, /^\^45\./);
  for (const file of pkg.build.files) {
    assert.ok(!file.startsWith('../'), `build file escapes package: ${file}`);
    assert.ok(fs.existsSync(path.join(ROOT, file)), `build file missing: ${file}`);
  }
});

test('status/search/lock bypass the busy guard (auto-lock UI refresh)', () => {
  const main = fs.readFileSync(path.join(ROOT, 'main.js'), 'utf8');
  for (const channel of ['vault:status', 'vault:strength', 'vault:search', 'vault:lock']) {
    assert.match(main, new RegExp(`handleImmediate\\('${channel}'`), channel);
  }
  assert.match(main, /refuseSameFileAs: session \? session\.path : null/);
});

test('renderer keeps search filter and reports partial adds in one toast', () => {
  const app = fs.readFileSync(path.join(ROOT, 'app.js'), 'utf8');
  assert.match(app, /currentEntries\.filter\(e => e\.name\.toLowerCase\(\)\.includes\(query\)\)/);
  assert.match(app, /parts\.push\(`Added/);
  assert.match(app, /parts\.push\(`Some files were not added/);
});
