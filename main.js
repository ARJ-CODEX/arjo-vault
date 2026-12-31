'use strict';
const { app, BrowserWindow, dialog, ipcMain, shell } = require('electron');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const vault = require('./vault');

const ALLOWED_EXTERNAL = new Set([
  'https://github.com/ARJ-CODEX',
  'https://github.com/ARJ-CODEX/',
  'https://arj-apps.pages.dev',
  'https://arj-apps.pages.dev/',
  'https://arj-donate.pages.dev',
  'https://arj-donate.pages.dev/',
]);

let win = null;
let session = null;
let busy = false;
let autoLockMinutes = 5;

const autoLock = new vault.AutoLockTimer(() => {
  if (session) {
    vault.lockVault(session);
    session = null;
    if (win && !win.isDestroyed()) win.webContents.send('vault:auto-locked');
  }
});

function armAutoLock() {
  if (session && autoLockMinutes > 0) autoLock.arm(autoLockMinutes * 60 * 1000);
  else autoLock.disarm();
}
function touch() { autoLock.activity(); }

function status() {
  if (!session) return { locked: true, autoLockMinutes };
  return {
    locked: false,
    path: session.path,
    createdAt: session.createdAt,
    autoLockMinutes,
    entries: vault.listEntries(session),
    limits: {
      maxEntries: vault.LIMITS.maxEntries,
      maxFileMiB: vault.LIMITS.maxFileBytes / (1024 * 1024),
      maxTotalMiB: vault.LIMITS.maxTotalBytes / (1024 * 1024),
    },
  };
}

function ok(data) { return { ok: true, data }; }
function errResult(err) {
  if (err instanceof vault.VaultError) return { ok: false, code: err.code, error: err.message };
  return { ok: false, code: 'ERROR', error: String((err && err.message) || err) };
}

/** Serialize mutations; a second operation while one runs is refused, never queued silently. */
async function withBusy(fn) {
  if (busy) return { ok: false, code: 'BUSY', error: 'Another vault operation is still running. Wait for it to finish.' };
  busy = true;
  try { return ok(await fn()); }
  catch (err) { return errResult(err); }
  finally { busy = false; }
}

function requireSession() {
  if (!session) throw new vault.VaultError('LOCKED', 'Vault is locked. Unlock it first.');
  return session;
}

function registerIpc() {
  const handle = (channel, fn) => ipcMain.handle(channel, async (event, arg) => {
    if (!win || event.sender !== win.webContents) {
      return { ok: false, code: 'FORBIDDEN', error: 'Unknown sender.' };
    }
    touch();
    return withBusy(() => fn(arg || {}));
  });

  // Read-only queries bypass the busy guard: the auto-lock refresh and the
  // strength meter must work while a file dialog is open, otherwise the UI
  // keeps showing an unlocked vault after auto-lock fired.
  const handleImmediate = (channel, fn) => ipcMain.handle(channel, async (event, arg) => {
    if (!win || event.sender !== win.webContents) {
      return { ok: false, code: 'FORBIDDEN', error: 'Unknown sender.' };
    }
    touch();
    try { return ok(await fn(arg || {})); } catch (err) { return errResult(err); }
  });
  handleImmediate('vault:status', () => status());
  handleImmediate('vault:strength', ({ password }) => vault.passwordStrength(String(password || '')));
  handleImmediate('vault:generate-password', () => ({ password: vault.generatePassword(20) }));
  handleImmediate('vault:search', ({ query }) => ({ entries: vault.searchEntries(requireSession(), String(query || '')) }));

  handle('vault:create', async ({ password }) => {
    if (session) throw new vault.VaultError('BUSY', 'Lock the current vault before creating another.');
    const picked = await dialog.showSaveDialog(win, {
      title: 'Create ARJO Vault',
      defaultPath: path.join(os.homedir(), 'my-vault.arjvault'),
      filters: [{ name: 'ARJO Vault', extensions: ['arjvault'] }],
    });
    if (picked.canceled || !picked.filePath) return { canceled: true };
    let target = picked.filePath;
    if (!target.toLowerCase().endsWith('.arjvault')) target += '.arjvault';
    const overwrite = fs.existsSync(target)
      ? (await dialog.showMessageBox(win, {
          type: 'warning', buttons: ['Cancel', 'Overwrite'], defaultId: 0, cancelId: 0,
          title: 'Overwrite existing file?',
          message: 'A file already exists there. Overwriting destroys its current contents permanently.',
        })).response === 1
      : false;
    if (fs.existsSync(target) && !overwrite) return { canceled: true };
    session = vault.createVault(target, String(password || ''), { overwrite });
    armAutoLock();
    return status();
  });

  handle('vault:open', async ({ password }) => {
    if (session) throw new vault.VaultError('BUSY', 'Lock the current vault before opening another.');
    const picked = await dialog.showOpenDialog(win, {
      title: 'Open ARJO Vault',
      properties: ['openFile'],
      filters: [{ name: 'ARJO Vault', extensions: ['arjvault'] }, { name: 'All files', extensions: ['*'] }],
    });
    if (picked.canceled || !picked.filePaths[0]) return { canceled: true };
    session = vault.unlockVault(picked.filePaths[0], String(password || ''));
    armAutoLock();
    return status();
  });

  handleImmediate('vault:lock', () => {
    // Locking must work while a dialog is open; the pending operation then
    // fails honestly on the locked session. But while a create/open dialog
    // is pending there is no session yet, and a no-op lock would be silently
    // undone when that dialog completes, so refuse instead.
    if (busy && !session) {
      throw new vault.VaultError('BUSY', 'Wait for the current operation to finish before locking.');
    }
    if (session) vault.lockVault(session);
    session = null;
    autoLock.disarm();
    return status();
  });

  handle('vault:set-auto-lock', ({ minutes }) => {
    const m = Number(minutes);
    if (![0, 1, 5, 15, 30, 60].includes(m)) {
      throw new vault.VaultError('BAD_VALUE', 'Auto-lock must be 0, 1, 5, 15, 30, or 60 minutes.');
    }
    autoLockMinutes = m;
    armAutoLock();
    return status();
  });

  handle('vault:add-files', async () => {
    const s = requireSession();
    const picked = await dialog.showOpenDialog(win, {
      title: 'Add files to vault', properties: ['openFile', 'multiSelections'],
    });
    if (picked.canceled || picked.filePaths.length === 0) return { canceled: true, ...status() };
    const added = [];
    const failures = [];
    for (const filePath of picked.filePaths) {
      try { added.push(vault.addFile(s, filePath).name); }
      catch (err) { failures.push(`${path.basename(filePath)}: ${err.message}`); }
    }
    return { added, failures, ...status() };
  });

  handle('vault:extract', async ({ id, version }) => {
    const s = requireSession();
    const picked = await dialog.showOpenDialog(win, {
      title: 'Extract to folder', properties: ['openDirectory', 'createDirectory'],
    });
    if (picked.canceled || !picked.filePaths[0]) return { canceled: true };
    try {
      const result = vault.extractEntry(s, String(id), picked.filePaths[0], { version: version ?? undefined });
      return { extracted: result };
    } catch (err) {
      if (err instanceof vault.VaultError && err.code === 'EXISTS') {
        const confirm = await dialog.showMessageBox(win, {
          type: 'warning', buttons: ['Cancel', 'Overwrite'], defaultId: 0, cancelId: 0,
          title: 'Overwrite existing file?',
          message: err.message,
        });
        if (confirm.response !== 1) return { canceled: true };
        const result = vault.extractEntry(s, String(id), picked.filePaths[0], { version: version ?? undefined, overwrite: true });
        return { extracted: result };
      }
      throw err;
    }
  });

  handle('vault:delete', async ({ id, name }) => {
    const s = requireSession();
    const confirm = await dialog.showMessageBox(win, {
      type: 'warning', buttons: ['Cancel', 'Delete'], defaultId: 0, cancelId: 0,
      title: 'Delete from vault?',
      message: `Delete "${String(name || 'this file')}" and all its kept versions from the vault? This cannot be undone.`,
    });
    if (confirm.response !== 1) return { canceled: true, ...status() };
    vault.deleteEntry(s, String(id));
    return status();
  });

  handle('vault:rename', ({ id, newName }) => {
    vault.renameEntry(requireSession(), String(id), String(newName || ''));
    return status();
  });

  handle('vault:integrity', () => vault.integrityCheck(requireSession()));

  handle('vault:change-password', ({ oldPassword, newPassword }) => {
    vault.changePassword(requireSession(), String(oldPassword || ''), String(newPassword || ''));
    return { changed: true };
  });

  handle('vault:export-backup', async () => {
    const s = requireSession();
    const picked = await dialog.showSaveDialog(win, {
      title: 'Export encrypted backup',
      defaultPath: path.join(os.homedir(), 'vault-backup.arjvault'),
      filters: [{ name: 'ARJO Vault backup', extensions: ['arjvault'] }],
    });
    if (picked.canceled || !picked.filePath) return { canceled: true };
    let target = picked.filePath;
    if (!target.toLowerCase().endsWith('.arjvault')) target += '.arjvault';
    try {
      return { backup: vault.exportBackup(s, target) };
    } catch (err) {
      if (err instanceof vault.VaultError && err.code === 'EXISTS') {
        const confirm = await dialog.showMessageBox(win, {
          type: 'warning', buttons: ['Cancel', 'Overwrite'], defaultId: 0, cancelId: 0,
          title: 'Overwrite existing file?', message: err.message,
        });
        if (confirm.response !== 1) return { canceled: true };
        return { backup: vault.exportBackup(s, target, { overwrite: true }) };
      }
      throw err;
    }
  });

  handle('vault:wipe-file', async () => {
    const picked = await dialog.showOpenDialog(win, {
      title: 'Securely wipe a file (overwrite, then delete)', properties: ['openFile'],
    });
    if (picked.canceled || !picked.filePaths[0]) return { canceled: true };
    const target = picked.filePaths[0];
    if (session && path.resolve(target) === session.path) {
      throw new vault.VaultError('BAD_PATH', 'Refusing to wipe the currently open vault file. Lock it first.');
    }
    const confirm = await dialog.showMessageBox(win, {
      type: 'warning', buttons: ['Cancel', 'Wipe permanently'], defaultId: 0, cancelId: 0,
      title: 'Securely wipe this file?',
      message: `"${path.basename(target)}" will be overwritten with random data, then zeros, then deleted. This cannot be undone. On SSDs and copy-on-write filesystems overwriting is best-effort, not a forensic guarantee.`,
    });
    if (confirm.response !== 1) return { canceled: true };
    return { wiped: vault.secureWipeFile(target, { refuseSameFileAs: session ? session.path : null }) };
  });

  ipcMain.handle('vault:open-external', async (event, url) => {
    if (!win || event.sender !== win.webContents) return { ok: false, error: 'Unknown sender.' };
    if (typeof url === 'string' && ALLOWED_EXTERNAL.has(url)) {
      await shell.openExternal(url);
      return { ok: true };
    }
    return { ok: false, error: 'Link is not in the A.R.J allowlist.' };
  });
}

function createWindow() {
  win = new BrowserWindow({
    width: 1120,
    height: 780,
    minWidth: 720,
    minHeight: 560,
    title: 'ARJO Vault',
    icon: path.join(__dirname, 'icon-512.png'),
    backgroundColor: '#140607',
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
    },
  });
  win.setMenuBarVisibility(false);
  win.webContents.setWindowOpenHandler(({ url }) => {
    if (ALLOWED_EXTERNAL.has(url)) shell.openExternal(url);
    return { action: 'deny' };
  });
  win.webContents.on('will-navigate', (event, url) => {
    if (ALLOWED_EXTERNAL.has(url)) {
      event.preventDefault();
      shell.openExternal(url);
      return;
    }
    const indexUrl = require('node:url').pathToFileURL(path.join(__dirname, 'index.html')).href;
    if (url !== indexUrl) event.preventDefault();
  });
  win.on('closed', () => { win = null; });
  win.loadFile(path.join(__dirname, 'index.html'));
  return win;
}

async function runSmoke(window) {
  const outPath = process.env.ARJO_VAULT_SMOKE_OUT;
  const report = { smoke: true, checks: {} };
  try {
    await new Promise(resolve => window.webContents.once('did-finish-load', resolve));
    // Exercise the real crypto core end-to-end in the main process.
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'arjo-vault-smoke-'));
    const vaultPath = path.join(dir, 'smoke.arjvault');
    const s = vault.createVault(vaultPath, 'Smoke-Test-Password-42!', { kdf: { N: 1024 } });
    vault.addData(s, 'hello.txt', Buffer.from('hello vault', 'utf8'));
    vault.lockVault(s);
    const s2 = vault.unlockVault(vaultPath, 'Smoke-Test-Password-42!');
    report.checks.coreRoundTrip = vault.extractData(s2, 'hello.txt').data.toString('utf8') === 'hello vault';
    report.checks.integrity = vault.integrityCheck(s2).ok;
    vault.lockVault(s2);
    fs.rmSync(dir, { recursive: true, force: true });

    report.checks.dom = await window.webContents.executeJavaScript(`(() => {
      const footer = document.querySelector('.arj-footer-bar');
      const main = document.querySelector('main');
      const links = [...document.querySelectorAll('a[href]')].map(a => a.href);
      const fr = footer.getBoundingClientRect();
      const mr = main.getBoundingClientRect();
      return {
        title: document.title,
        hasLockedView: !!document.querySelector('#locked-view'),
        footerLinks: footer.querySelectorAll('a').length,
        menuLinks: document.querySelectorAll('.drawer .arj-links a').length,
        copyright: footer.textContent.includes('© A.R.J'),
        noByArj: !document.body.textContent.includes('By ' + 'A.R.J'),
        mainAboveFooter: mr.bottom <= fr.top + 1,
        horizontalOverflow: document.documentElement.scrollWidth > window.innerWidth + 1,
        links,
        guideButton: !!document.querySelector('#guide-btn'),
      };
    })()`);
    // Narrow window: overflow + overlap re-check.
    window.setSize(720, 560);
    await new Promise(r => setTimeout(r, 350));
    report.checks.domNarrow = await window.webContents.executeJavaScript(`(() => {
      const footer = document.querySelector('.arj-footer-bar').getBoundingClientRect();
      const main = document.querySelector('main').getBoundingClientRect();
      return {
        horizontalOverflow: document.documentElement.scrollWidth > window.innerWidth + 1,
        mainAboveFooter: main.bottom <= footer.top + 1,
      };
    })()`);
    // Drawer + guide interaction checks.
    report.checks.interactions = await window.webContents.executeJavaScript(`(async () => {
      const wait = ms => new Promise(r => setTimeout(r, ms));
      document.querySelector('#menu-btn').click();
      await wait(120);
      const drawer = document.querySelector('#drawer');
      const footer = document.querySelector('.arj-footer-bar');
      const drawerAboveFooter = drawer.getBoundingClientRect().bottom <= footer.getBoundingClientRect().top + 1;
      const drawerVisible = !drawer.hidden;
      document.querySelector('#drawer-close').click();
      document.querySelector('#guide-btn').click();
      await wait(120);
      const guideVisible = !document.querySelector('#guide-view').hidden;
      const guideSections = document.querySelectorAll('#guide-body h3').length;
      const guideOverflow = document.documentElement.scrollWidth > window.innerWidth + 1;
      document.querySelector('#guide-close').click();
      return { drawerVisible, drawerAboveFooter, guideVisible, guideSections, guideOverflow };
    })()`);

    // Unlocked view with a long file name and version history, via reload.
    const dir2 = fs.mkdtempSync(path.join(os.tmpdir(), 'arjo-vault-smoke2-'));
    const smokeVault = path.join(dir2, 'smoke.arjvault');
    session = vault.createVault(smokeVault, 'Smoke-Test-Password-42!', { kdf: { N: 1024 } });
    vault.addData(session, 'a-very-long-file-name-that-must-not-overflow-the-entry-row-0123456789.txt', Buffer.from('v1'));
    vault.addData(session, 'a-very-long-file-name-that-must-not-overflow-the-entry-row-0123456789.txt', Buffer.from('v2-longer-content'));
    vault.addData(session, 'second.bin', Buffer.from([1, 2, 3]));
    window.setSize(1120, 780);
    const reloaded = new Promise(resolve => window.webContents.once('did-finish-load', resolve));
    window.webContents.reload();
    await reloaded;
    await new Promise(r => setTimeout(r, 400));
    report.checks.unlocked = await window.webContents.executeJavaScript(`(() => {
      const footer = document.querySelector('.arj-footer-bar').getBoundingClientRect();
      const main = document.querySelector('main').getBoundingClientRect();
      return {
        vaultVisible: !document.querySelector('#vault-view').hidden,
        entries: document.querySelectorAll('.entry').length,
        versionPicker: !!document.querySelector('.version-row select'),
        horizontalOverflow: document.documentElement.scrollWidth > window.innerWidth + 1,
        mainAboveFooter: main.bottom <= footer.top + 1,
        lockState: document.querySelector('#lock-state').textContent,
      };
    })()`);
    if (process.env.ARJO_VAULT_SMOKE_SHOT) {
      const image = await window.webContents.capturePage();
      fs.writeFileSync(process.env.ARJO_VAULT_SMOKE_SHOT, image.toPNG());
    }
    // Lock from the UI and confirm the locked view returns.
    await window.webContents.executeJavaScript(`document.querySelector('#lock-btn').click()`);
    await new Promise(r => setTimeout(r, 400));
    report.checks.relocked = await window.webContents.executeJavaScript(
      `!document.querySelector('#locked-view').hidden && document.querySelector('#lock-state').textContent === 'Locked'`);
    fs.rmSync(dir2, { recursive: true, force: true });

    report.ok = report.checks.coreRoundTrip && report.checks.integrity
      && report.checks.interactions.drawerVisible && report.checks.interactions.drawerAboveFooter
      && report.checks.interactions.guideVisible && report.checks.interactions.guideSections >= 8
      && !report.checks.interactions.guideOverflow
      && report.checks.unlocked.vaultVisible && report.checks.unlocked.entries === 2
      && report.checks.unlocked.versionPicker && !report.checks.unlocked.horizontalOverflow
      && report.checks.unlocked.mainAboveFooter && report.checks.unlocked.lockState === 'Unlocked'
      && report.checks.relocked === true
      && report.checks.dom.footerLinks === 3 && report.checks.dom.menuLinks === 3
      && report.checks.dom.copyright && report.checks.dom.noByArj
      && report.checks.dom.mainAboveFooter && !report.checks.dom.horizontalOverflow
      && !report.checks.domNarrow.horizontalOverflow && report.checks.domNarrow.mainAboveFooter;
  } catch (err) {
    report.ok = false;
    report.error = String((err && err.stack) || err);
  }
  if (outPath) fs.writeFileSync(outPath, JSON.stringify(report, null, 2));
  console.log(JSON.stringify(report));
  app.exit(report.ok ? 0 : 1);
}

const gotLock = app.requestSingleInstanceLock();
if (!gotLock) {
  app.quit();
} else {
  app.on('second-instance', () => {
    if (win) { if (win.isMinimized()) win.restore(); win.focus(); }
  });
  app.whenReady().then(() => {
    registerIpc();
    const window = createWindow();
    if (process.env.ARJO_VAULT_SMOKE === '1') runSmoke(window);
    app.on('activate', () => { if (BrowserWindow.getAllWindows().length === 0) createWindow(); });
  });
  app.on('before-quit', () => {
    autoLock.disarm();
    if (session) { vault.lockVault(session); session = null; }
  });
  app.on('window-all-closed', () => { app.quit(); });
}
