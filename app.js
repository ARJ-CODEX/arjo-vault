'use strict';
/* ARJO Vault renderer. All user/file data is rendered with textContent and
   createElement only; HTML-string insertion is never used with dynamic data. */
const api = window.arjoVault;
const $ = id => document.getElementById(id);

let currentEntries = [];
let modalResolve = null;
let previousView = 'locked';
let wasUnlocked = false;

function toast(message, isError = false) {
  const el = $('toast');
  el.textContent = message;
  el.className = isError ? 'toast error' : 'toast';
  el.hidden = false;
}
function clearToast() { $('toast').hidden = true; }

function formatBytes(n) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MiB`;
}
function formatDate(iso) {
  if (!iso) return 'unknown date';
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? 'unknown date' : d.toLocaleString();
}

async function call(fn, { busyButtons = true } = {}) {
  const buttons = busyButtons ? [...document.querySelectorAll('button')] : [];
  buttons.forEach(b => { b.disabled = true; });
  try {
    const result = await fn();
    if (!result || result.ok !== true) {
      toast((result && result.error) || 'Operation failed.', true);
      return null;
    }
    return result.data;
  } catch (err) {
    toast(`Operation failed: ${err.message}`, true);
    return null;
  } finally {
    buttons.forEach(b => { b.disabled = false; });
  }
}

function showView(name) {
  $('locked-view').hidden = name !== 'locked';
  $('vault-view').hidden = name !== 'vault';
  $('guide-view').hidden = name !== 'guide';
  if (name !== 'guide') previousView = name;
}

function renderStatus(status) {
  if (!status) return;
  const locked = status.locked;
  $('lock-state').textContent = locked ? 'Locked' : 'Unlocked';
  $('lock-state').className = locked ? 'lock-state' : 'lock-state unlocked';
  $('lock-btn').hidden = locked;
  const minutes = String(status.autoLockMinutes ?? 5);
  $('auto-lock-select').value = minutes;
  $('auto-lock-select-open').value = minutes;
  if (locked) {
    currentEntries = [];
    $('search').value = '';
    if (wasUnlocked) {
      $('password').value = '';
      updateStrength('');
    }
    wasUnlocked = false;
    showView('locked');
    return;
  }
  wasUnlocked = true;
  $('vault-path').textContent = status.path;
  const total = status.entries.reduce((sum, e) => sum + e.size, 0);
  $('vault-summary').textContent =
    `${status.entries.length} file(s), ${formatBytes(total)} sealed. `
    + `Limits: ${status.limits.maxEntries} files, ${status.limits.maxFileMiB} MiB per file, ${status.limits.maxTotalMiB} MiB total. `
    + `Vault created ${formatDate(status.createdAt)}.`;
  currentEntries = status.entries;
  const query = $('search').value.trim().toLowerCase();
  renderEntries(query
    ? currentEntries.filter(e => e.name.toLowerCase().includes(query))
    : currentEntries);
  showView('vault');
}

function renderEntries(entries) {
  const container = $('entries');
  container.replaceChildren();
  $('entries-empty').hidden = entries.length > 0;
  for (const entry of entries) {
    const row = document.createElement('div');
    row.className = 'entry';
    row.setAttribute('role', 'listitem');

    const info = document.createElement('div');
    info.className = 'entry-info';
    const name = document.createElement('div');
    name.className = 'entry-name';
    name.textContent = entry.name;
    const meta = document.createElement('div');
    meta.className = 'entry-meta';
    meta.textContent =
      `${formatBytes(entry.size)} · version ${entry.version} · added ${formatDate(entry.addedAt)}`
      + ` · modified ${formatDate(entry.modifiedAt)} · SHA-256 ${entry.sha256.slice(0, 16)}…`;
    info.append(name, meta);

    if (entry.history.length > 0) {
      const versionRow = document.createElement('div');
      versionRow.className = 'version-row';
      const label = document.createElement('span');
      label.textContent = 'Extract version:';
      const select = document.createElement('select');
      select.setAttribute('aria-label', `Version of ${entry.name}`);
      const current = document.createElement('option');
      current.value = String(entry.version);
      current.textContent = `v${entry.version} (current, ${formatBytes(entry.size)})`;
      select.append(current);
      for (const h of entry.history) {
        const opt = document.createElement('option');
        opt.value = String(h.version);
        opt.textContent = `v${h.version} (${formatBytes(h.size)}, replaced ${formatDate(h.replacedAt)})`;
        select.append(opt);
      }
      const extractVersionBtn = document.createElement('button');
      extractVersionBtn.className = 'btn btn-ghost btn-small';
      extractVersionBtn.textContent = 'Extract selected';
      extractVersionBtn.addEventListener('click', () => extractEntry(entry, Number(select.value)));
      versionRow.append(label, select, extractVersionBtn);
      info.append(versionRow);
    }

    const actions = document.createElement('div');
    actions.className = 'entry-actions';
    const extractBtn = document.createElement('button');
    extractBtn.className = 'btn btn-gold btn-small';
    extractBtn.textContent = 'Extract';
    extractBtn.addEventListener('click', () => extractEntry(entry, undefined));
    const renameBtn = document.createElement('button');
    renameBtn.className = 'btn btn-ghost btn-small';
    renameBtn.textContent = 'Rename';
    renameBtn.addEventListener('click', () => renameEntry(entry));
    const deleteBtn = document.createElement('button');
    deleteBtn.className = 'btn btn-ghost btn-small';
    deleteBtn.textContent = 'Delete';
    deleteBtn.addEventListener('click', () => deleteEntry(entry));
    actions.append(extractBtn, renameBtn, deleteBtn);

    row.append(info, actions);
    container.append(row);
  }
}

async function refresh() {
  const status = await call(() => api.status());
  renderStatus(status);
  return status;
}

async function extractEntry(entry, version) {
  const data = await call(() => api.extract(entry.id, version));
  if (!data || data.canceled) return;
  toast(`Extracted "${data.extracted.name}" (${formatBytes(data.extracted.size)}) to ${data.extracted.path}. Hash verified.`);
}

async function deleteEntry(entry) {
  const data = await call(() => api.deleteEntry(entry.id, entry.name));
  if (!data) return;
  if (data.canceled) { toast('Delete canceled.'); return; }
  renderStatus(data);
  toast(`Deleted "${entry.name}" from the vault.`);
}

function openModal(title, buildBody, confirmLabel) {
  return new Promise(resolve => {
    modalResolve = resolve;
    $('modal-title').textContent = title;
    $('modal-confirm').textContent = confirmLabel;
    const body = $('modal-body');
    body.replaceChildren();
    buildBody(body);
    $('modal-scrim').hidden = false;
    const firstInput = body.querySelector('input');
    if (firstInput) firstInput.focus();
  });
}
function closeModal(value) {
  $('modal-scrim').hidden = true;
  $('modal-body').replaceChildren();
  if (modalResolve) { modalResolve(value); modalResolve = null; }
}
$('modal-cancel').addEventListener('click', () => closeModal(null));
$('modal-scrim').addEventListener('click', event => {
  if (event.target === $('modal-scrim')) closeModal(null);
});
document.addEventListener('keydown', event => {
  if (event.key === 'Escape') {
    if (!$('modal-scrim').hidden) closeModal(null);
    else if (!$('drawer').hidden) toggleDrawer(false);
    else if (!$('guide-view').hidden) showView(previousView);
  }
});

function textField(body, labelText, type = 'text', value = '') {
  const label = document.createElement('label');
  label.className = 'field';
  const span = document.createElement('span');
  span.textContent = labelText;
  const input = document.createElement('input');
  input.type = type;
  input.value = value;
  input.maxLength = type === 'password' ? 1024 : 255;
  label.append(span, input);
  body.append(label);
  return input;
}

async function renameEntry(entry) {
  let input;
  const promise = openModal('Rename vault file', body => {
    input = textField(body, 'New name', 'text', entry.name);
  }, 'Rename');
  $('modal-confirm').onclick = () => {
    const value = input.value;
    closeModal(value);
  };
  const newName = await promise;
  $('modal-confirm').onclick = null;
  if (!newName || newName.trim() === entry.name) return;
  const data = await call(() => api.rename(entry.id, newName));
  if (data) { renderStatus(data); toast(`Renamed to "${newName.trim()}".`); }
}
async function changePasswordFlow() {
  let oldInput; let newInput; let confirmInput;
  const promise = openModal('Change vault password', body => {
    oldInput = textField(body, 'Current password', 'password');
    newInput = textField(body, 'New password (at least 8 characters)', 'password');
    confirmInput = textField(body, 'Repeat new password', 'password');
  }, 'Change password');
  $('modal-confirm').onclick = () => {
    const values = { old: oldInput.value, next: newInput.value, repeat: confirmInput.value };
    closeModal(values);
  };
  const values = await promise;
  $('modal-confirm').onclick = null;
  if (!values) return;
  if (values.next !== values.repeat) { toast('New passwords do not match. Nothing was changed.', true); return; }
  const data = await call(() => api.changePassword(values.old, values.next));
  if (data) toast('Password changed. The vault now opens only with the new password.');
}

async function updateStrength(password) {
  const result = await api.strength(password).catch(() => null);
  const bar = $('strength-bar');
  if (!result || !result.ok) return;
  const { score, label, entropyBits, issues } = result.data;
  bar.style.width = `${(score / 4) * 100}%`;
  bar.style.background = ['#c8102e', '#c8102e', '#d4a017', '#7fae2e', '#4d9e57'][score];
  $('strength-label').textContent = password
    ? `${label} · about ${entropyBits} bits of entropy`
    : 'Password strength';
  const list = $('strength-issues');
  list.replaceChildren();
  if (password) {
    for (const issue of issues) {
      const li = document.createElement('li');
      li.textContent = issue;
      list.append(li);
    }
  }
}

function toggleDrawer(open) {
  $('drawer').hidden = !open;
  $('drawer-scrim').hidden = !open;
  $('menu-btn').setAttribute('aria-expanded', String(open));
}

function renderGuide() {
  const body = $('guide-body');
  body.replaceChildren();
  for (const section of window.ARJO_VAULT_GUIDE || []) {
    const h = document.createElement('h3');
    h.textContent = section.title;
    body.append(h);
    for (const paragraph of section.paragraphs || []) {
      const p = document.createElement('p');
      p.textContent = paragraph;
      body.append(p);
    }
    if (section.list) {
      const ul = document.createElement('ul');
      for (const item of section.list) {
        const li = document.createElement('li');
        li.textContent = item;
        ul.append(li);
      }
      body.append(ul);
    }
  }
}

async function integrityFlow() {
  const data = await call(() => api.integrity());
  if (!data) return;
  if (data.ok) {
    toast(`Integrity check passed: ${data.checkedEntries} file(s), ${data.checkedVersions} version(s), ${formatBytes(data.totalBytes)} verified.`);
  } else {
    toast(`Integrity problems found: ${data.problems.join(' ')}`, true);
  }
}

async function exportFlow() {
  const data = await call(() => api.exportBackup());
  if (!data || data.canceled) return;
  toast(`Encrypted backup written to ${data.backup.path} (${formatBytes(data.backup.bytes)}). Copy verified by hash.`);
}

async function wipeFlow() {
  const data = await call(() => api.wipeFile());
  if (!data || data.canceled) return;
  toast(`Wiped ${formatBytes(data.wiped.bytes)}: overwritten with random data, then zeros, then deleted.`);
}

async function lockFlow() {
  const data = await call(() => api.lock());
  if (data) { renderStatus(data); toast('Vault locked. Key and decrypted data wiped from memory.'); }
}

function bind() {
  $('menu-btn').addEventListener('click', () => toggleDrawer($('drawer').hidden));
  $('drawer-close').addEventListener('click', () => toggleDrawer(false));
  $('drawer-scrim').addEventListener('click', () => toggleDrawer(false));
  document.querySelectorAll('.drawer-item').forEach(item => {
    item.addEventListener('click', async () => {
      toggleDrawer(false);
      const action = item.dataset.action;
      if (action === 'guide') { renderGuide(); showView('guide'); }
      else if (action === 'integrity') integrityFlow();
      else if (action === 'export') exportFlow();
      else if (action === 'change-password') changePasswordFlow();
      else if (action === 'wipe') wipeFlow();
      else if (action === 'lock') lockFlow();
    });
  });

  $('guide-btn').addEventListener('click', () => { renderGuide(); showView('guide'); });
  $('guide-close').addEventListener('click', () => showView(previousView));
  $('lock-btn').addEventListener('click', lockFlow);

  $('password').addEventListener('input', event => updateStrength(event.target.value));
  $('toggle-password').addEventListener('click', () => {
    const input = $('password');
    const showing = input.type === 'text';
    input.type = showing ? 'password' : 'text';
    $('toggle-password').textContent = showing ? 'Show' : 'Hide';
  });
  $('generate-password').addEventListener('click', async () => {
    const data = await call(() => api.generatePassword(), { busyButtons: false });
    if (!data) return;
    $('password').value = data.password;
    $('password').type = 'text';
    $('toggle-password').textContent = 'Hide';
    updateStrength(data.password);
    toast('Generated a random password. Save it somewhere safe before creating the vault.');
  });

  const autoLockChanged = async event => {
    const data = await call(() => api.setAutoLock(Number(event.target.value)));
    if (data) {
      renderStatus(data);
      toast(Number(event.target.value) === 0
        ? 'Auto-lock disabled.'
        : `Auto-lock set to ${event.target.value} minute(s) idle.`);
    }
  };
  $('auto-lock-select').addEventListener('change', autoLockChanged);
  $('auto-lock-select-open').addEventListener('change', autoLockChanged);

  $('create-btn').addEventListener('click', async () => {
    clearToast();
    const password = $('password').value;
    if (password.length < 8) { toast('Password must be at least 8 characters to create a vault.', true); return; }
    const data = await call(() => api.create(password));
    if (!data || data.canceled) return;
    renderStatus(data);
    toast('Vault created and unlocked. Add files to seal them inside.');
  });
  $('open-btn').addEventListener('click', async () => {
    clearToast();
    const password = $('password').value;
    if (!password) { toast('Enter the vault password first.', true); return; }
    const data = await call(() => api.open(password));
    if (!data || data.canceled) return;
    renderStatus(data);
    toast('Vault unlocked.');
  });
  $('password').addEventListener('keydown', event => {
    if (event.key === 'Enter') $('open-btn').click();
  });

  $('add-btn').addEventListener('click', async () => {
    const data = await call(() => api.addFiles());
    if (!data || data.canceled) return;
    renderStatus(data);
    const parts = [];
    if (data.added.length > 0) parts.push(`Added ${data.added.length} file(s): ${data.added.join(', ')}.`);
    if (data.failures.length > 0) parts.push(`Some files were not added: ${data.failures.join(' · ')}`);
    if (parts.length > 0) toast(parts.join(' '), data.failures.length > 0);
  });
  $('integrity-btn').addEventListener('click', integrityFlow);
  $('export-btn').addEventListener('click', exportFlow);
  $('change-password-btn').addEventListener('click', changePasswordFlow);

  let searchTimer = null;
  $('search').addEventListener('input', event => {
    clearTimeout(searchTimer);
    const query = event.target.value;
    searchTimer = setTimeout(async () => {
      const data = await call(() => api.search(query), { busyButtons: false });
      if (data) renderEntries(data.entries);
    }, 120);
  });

  api.onAutoLocked(() => {
    refresh();
    toast('Vault auto-locked after inactivity.', true);
  });
}

bind();
refresh();
