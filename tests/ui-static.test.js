'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.join(__dirname, '..');
const read = name => fs.readFileSync(path.join(ROOT, name), 'utf8');

test('all deliverable files exist', () => {
  for (const name of [
    'package.json', 'main.js', 'preload.js', 'vault.js', 'index.html',
    'style.css', 'app.js', 'guide.js', 'README.md', 'GUIDE.md', 'LICENSE',
    'icon-192.png', 'icon-512.png', 'icon-1024.png',
    'arj-home.webp', 'arj-donate.webp', 'tools/make-icon.py',
  ]) {
    assert.ok(fs.existsSync(path.join(ROOT, name)), `missing ${name}`);
  }
});

test('A.R.J link icons: three circular links in menu footer and bottom bar', () => {
  const html = read('index.html');
  for (const url of ['https://github.com/ARJ-CODEX', 'https://arj-apps.pages.dev', 'https://arj-donate.pages.dev']) {
    const occurrences = html.split(`href="${url}"`).length - 1;
    assert.equal(occurrences, 2, `${url} must appear in menu footer and bottom bar`);
  }
  assert.match(html, /class="arj-footer-bar"/);
  assert.match(html, /class="drawer-foot"/);
  assert.equal((html.match(/© A\.R\.J|&copy; A\.R\.J/g) || []).length, 2);
  assert.ok(!html.includes('By A.R.J'));
});

test('no "By A.R.J" and no copyright year anywhere in app files', () => {
  for (const name of ['index.html', 'app.js', 'main.js', 'guide.js', 'README.md', 'GUIDE.md', 'package.json']) {
    const content = read(name);
    assert.ok(!content.includes('By A.R.J'), name);
    assert.ok(!/©\s*\d{4}/.test(content), `${name} must not carry a copyright year`);
    assert.ok(!/&copy;\s*\d{4}/.test(content), name);
  }
});

test('external link allowlist covers slash and no-slash variants, denies others', () => {
  const main = read('main.js');
  for (const url of [
    'https://github.com/ARJ-CODEX', 'https://github.com/ARJ-CODEX/',
    'https://arj-apps.pages.dev', 'https://arj-apps.pages.dev/',
    'https://arj-donate.pages.dev', 'https://arj-donate.pages.dev/',
  ]) {
    assert.ok(main.includes(`'${url}'`), `allowlist missing ${url}`);
  }
  assert.match(main, /setWindowOpenHandler/);
  assert.match(main, /will-navigate/);
  assert.match(main, /action: 'deny'/);
});

test('Electron hardening: isolation, no node integration, sandbox, CSP', () => {
  const main = read('main.js');
  assert.match(main, /contextIsolation: true/);
  assert.match(main, /nodeIntegration: false/);
  assert.match(main, /sandbox: true/);
  assert.match(main, /requestSingleInstanceLock/);
  const html = read('index.html');
  assert.match(html, /Content-Security-Policy/);
  assert.match(html, /default-src 'self'/);
  assert.match(html, /object-src 'none'/);
  assert.ok(!html.includes('unsafe-inline'));
  assert.ok(!html.includes('unsafe-eval'));
});

test('renderer never uses innerHTML (no injection surface for file names)', () => {
  for (const name of ['app.js', 'guide.js']) {
    assert.ok(!read(name).includes('innerHTML'), name);
    assert.ok(!read(name).includes('eval('), name);
  }
});

test('footer bar is attached (flex child, not floating) and drawer stops above it', () => {
  const css = read('style.css');
  const footerBlock = css.match(/\.arj-footer-bar \{([^}]*)\}/)[1];
  assert.ok(!/position:\s*fixed/.test(footerBlock), 'footer must not float');
  assert.match(footerBlock, /border-top/);
  assert.match(css, /main \{[^}]*overflow-y: auto/);
  assert.match(css, /\.drawer \{[^}]*bottom: var\(--footer-h\)/);
  assert.match(css, /\.arj-links a \{[^}]*border-radius: 50%/);
  assert.match(css, /overflow-x: hidden/);
});

test('guide exists in app and repo with matching key sections', () => {
  const guideJs = read('guide.js');
  const guideMd = read('GUIDE.md');
  for (const section of ['Create a vault', 'Integrity check', 'Change password', 'Encrypted backup', 'Securely wipe']) {
    assert.ok(guideJs.includes(section), `in-app guide missing ${section}`);
    assert.ok(guideMd.includes(section), `GUIDE.md missing ${section}`);
  }
  assert.match(read('index.html'), /id="guide-view"/);
  assert.match(read('README.md'), /GUIDE\.md/);
});

test('proprietary A.R.J license, English metadata, package wiring', () => {
  const license = read('LICENSE');
  assert.match(license, /A\.R\.J Proprietary License/);
  assert.ok(!/MIT License/.test(license));
  const pkg = JSON.parse(read('package.json'));
  assert.equal(pkg.name, 'arjo-vault');
  assert.equal(pkg.main, 'main.js');
  assert.equal(pkg.author, 'A.R.J');
  assert.match(pkg.scripts.test, /node --test/);
  assert.ok(pkg.devDependencies.electron);
  assert.equal(pkg.build.appId, 'com.arj.arjovault');
  for (const file of pkg.build.files) {
    assert.ok(fs.existsSync(path.join(ROOT, file)), `build file missing: ${file}`);
  }
});

test('icons are valid PNGs with expected dimensions', () => {
  for (const [name, size] of [['icon-192.png', 192], ['icon-512.png', 512], ['icon-1024.png', 1024]]) {
    const buf = fs.readFileSync(path.join(ROOT, name));
    assert.deepEqual([...buf.subarray(0, 8)], [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a], name);
    assert.equal(buf.readUInt32BE(16), size, `${name} width`);
    assert.equal(buf.readUInt32BE(20), size, `${name} height`);
  }
});

test('core uses only standard Node crypto primitives', () => {
  const core = read('vault.js');
  assert.match(core, /aes-256-gcm/);
  assert.match(core, /scryptSync/);
  assert.match(core, /timingSafeEqual/);
  assert.match(core, /randomBytes/);
  assert.ok(!core.includes('Math.random'), 'no weak randomness');
  assert.ok(!read('app.js').includes('Math.random'));
  assert.ok(!read('main.js').includes('Math.random'));
});
