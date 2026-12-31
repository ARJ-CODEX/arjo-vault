'use strict';
/**
 * ARJO Vault core: encrypted file container.
 * AES-256-GCM (Node crypto) with scrypt KDF. No home-grown cryptography:
 * only standard primitives from node:crypto are used.
 *
 * Container format (JSON envelope, base64 fields):
 *   { magic, formatVersion, kdf:{name,N,r,p,keyLen,salt},
 *     cipher:{name,iv,tag}, ciphertext }
 * The header (magic, formatVersion, kdf params, salt) is bound as GCM
 * additional authenticated data, so tampering with KDF parameters or the
 * salt fails authentication instead of silently changing derivation.
 * The decrypted payload is JSON:
 *   { payloadVersion, createdAt, modifiedAt, entries:[...] }
 * Each entry: { id, name, size, sha256, addedAt, modifiedAt, version,
 *               data(base64), history:[{version,size,sha256,replacedAt,data}] }
 */
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const MAGIC = 'ARJO-VAULT';
const FORMAT_VERSION = 1;
const PAYLOAD_VERSION = 1;

const LIMITS = Object.freeze({
  maxEntries: 1000,
  maxFileBytes: 64 * 1024 * 1024, // per file version
  maxTotalBytes: 256 * 1024 * 1024, // all entries incl. history, plaintext
  maxContainerBytes: 512 * 1024 * 1024, // on-disk envelope
  maxNameLength: 255,
  maxHistoryVersions: 3,
  minPasswordLength: 8,
  maxPasswordLength: 1024,
});

const DEFAULT_KDF = Object.freeze({ N: 65536, r: 8, p: 1, keyLen: 32 });
const SCRYPT_MAXMEM = 512 * 1024 * 1024;

class VaultError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'VaultError';
    this.code = code;
  }
}
function fail(code, message) { throw new VaultError(code, message); }

function isPowerOfTwo(n) { return Number.isInteger(n) && n > 0 && (n & (n - 1)) === 0; }

function validateKdfParams(kdf) {
  if (!kdf || typeof kdf !== 'object') fail('CORRUPT', 'Vault header is missing KDF parameters.');
  const { N, r, p, keyLen } = kdf;
  if (kdf.name !== undefined && kdf.name !== 'scrypt') fail('CORRUPT', 'Unsupported KDF in vault header.');
  if (!isPowerOfTwo(N) || N < 1024 || N > 1048576) fail('CORRUPT', 'Invalid scrypt cost parameter in vault header.');
  if (!Number.isInteger(r) || r < 1 || r > 32) fail('CORRUPT', 'Invalid scrypt block size in vault header.');
  if (!Number.isInteger(p) || p < 1 || p > 16) fail('CORRUPT', 'Invalid scrypt parallelisation in vault header.');
  if (keyLen !== 32) fail('CORRUPT', 'Invalid key length in vault header.');
  // Refuse crafted headers that would force huge allocations (DoS guard).
  const estimated = 128 * N * r * p;
  if (estimated > SCRYPT_MAXMEM) fail('CORRUPT', 'Vault KDF parameters exceed the safety limit.');
  return { N, r, p, keyLen };
}

function validatePassword(password, { forCreate = false } = {}) {
  if (typeof password !== 'string' || password.length === 0) {
    fail('BAD_PASSWORD', 'Password must not be empty.');
  }
  if (password.length > LIMITS.maxPasswordLength) {
    fail('BAD_PASSWORD', `Password must be at most ${LIMITS.maxPasswordLength} characters.`);
  }
  if (forCreate && password.length < LIMITS.minPasswordLength) {
    fail('WEAK_PASSWORD', `Password must be at least ${LIMITS.minPasswordLength} characters.`);
  }
}

/** Password strength estimate. Advisory only; never blocks unlock. */
function passwordStrength(password) {
  const pw = typeof password === 'string' ? password : '';
  const issues = [];
  let pool = 0;
  if (/[a-z]/.test(pw)) pool += 26;
  if (/[A-Z]/.test(pw)) pool += 26;
  if (/[0-9]/.test(pw)) pool += 10;
  if (/[^A-Za-z0-9]/.test(pw)) pool += 33;
  if (pw.length < 8) issues.push('Use at least 8 characters.');
  if (pw.length < 12) issues.push('12 or more characters is stronger.');
  if (!/[a-z]/.test(pw) || !/[A-Z]/.test(pw)) issues.push('Mix lower-case and upper-case letters.');
  if (!/[0-9]/.test(pw)) issues.push('Add a digit.');
  if (!/[^A-Za-z0-9]/.test(pw)) issues.push('Add a symbol.');
  if (/(.)\1{2,}/.test(pw)) issues.push('Avoid repeating the same character.');
  if (/^(password|qwerty|123456|letmein|admin)/i.test(pw)) issues.push('Avoid common passwords.');
  let entropyBits = pool > 0 ? Math.round(pw.length * Math.log2(pool)) : 0;
  if (/(.)\1{2,}/.test(pw)) entropyBits = Math.round(entropyBits * 0.7);
  if (/^(password|qwerty|123456|letmein|admin)/i.test(pw)) entropyBits = Math.min(entropyBits, 20);
  let score = 0;
  if (entropyBits >= 28) score = 1;
  if (entropyBits >= 45) score = 2;
  if (entropyBits >= 65) score = 3;
  if (entropyBits >= 90) score = 4;
  const labels = ['Very weak', 'Weak', 'Fair', 'Strong', 'Very strong'];
  return { score, label: labels[score], entropyBits, issues };
}

function generatePassword(length = 20) {
  const len = Math.min(128, Math.max(12, Math.floor(length) || 20));
  const sets = ['abcdefghijkmnpqrstuvwxyz', 'ABCDEFGHJKLMNPQRSTUVWXYZ', '23456789', '!@#$%^&*()-_=+'];
  const all = sets.join('');
  const chars = sets.map(s => s[crypto.randomInt(s.length)]);
  while (chars.length < len) chars.push(all[crypto.randomInt(all.length)]);
  // Fisher-Yates with crypto randomness.
  for (let i = chars.length - 1; i > 0; i--) {
    const j = crypto.randomInt(i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join('');
}

function deriveKey(password, salt, params) {
  return crypto.scryptSync(password, salt, params.keyLen, {
    N: params.N, r: params.r, p: params.p, maxmem: SCRYPT_MAXMEM,
  });
}

function headerAad(params, salt) {
  return Buffer.from(JSON.stringify({
    magic: MAGIC, formatVersion: FORMAT_VERSION,
    kdf: { name: 'scrypt', N: params.N, r: params.r, p: params.p, keyLen: params.keyLen, salt: salt.toString('base64') },
    cipher: 'aes-256-gcm',
  }), 'utf8');
}

function sha256Hex(buf) { return crypto.createHash('sha256').update(buf).digest('hex'); }

function sanitizeEntryName(rawName) {
  if (typeof rawName !== 'string') fail('BAD_NAME', 'File name must be text.');
  // Take only the final component so directory parts can never traverse.
  const base = rawName.split(/[\\/]+/).filter(Boolean).pop() || '';
  const name = base.trim();
  if (!name || name === '.' || name === '..') fail('BAD_NAME', 'File name is empty or invalid.');
  if (name.length > LIMITS.maxNameLength || Buffer.byteLength(name, 'utf8') > LIMITS.maxNameLength) {
    fail('BAD_NAME', `File name exceeds ${LIMITS.maxNameLength} bytes when encoded as UTF-8.`);
  }
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u001f\u007f]/.test(name)) fail('BAD_NAME', 'File name contains control characters.');
  if (name.includes('/') || name.includes('\\')) fail('BAD_NAME', 'File name must not contain path separators.');
  return name;
}

function totalPlaintextBytes(entries) {
  let total = 0;
  for (const e of entries) {
    total += e.data.length;
    for (const h of e.history) total += h.data.length;
  }
  return total;
}

function serializePayload(session) {
  return Buffer.from(JSON.stringify({
    payloadVersion: PAYLOAD_VERSION,
    createdAt: session.createdAt,
    modifiedAt: session.modifiedAt,
    entries: session.entries.map(e => ({
      id: e.id, name: e.name, size: e.data.length, sha256: e.sha256,
      addedAt: e.addedAt, modifiedAt: e.modifiedAt, version: e.version,
      data: e.data.toString('base64'),
      history: e.history.map(h => ({
        version: h.version, size: h.data.length, sha256: h.sha256,
        replacedAt: h.replacedAt, data: h.data.toString('base64'),
      })),
    })),
  }), 'utf8');
}

function encryptEnvelope(session) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', session.key, iv);
  cipher.setAAD(headerAad(session.kdf, session.salt));
  const plaintext = serializePayload(session);
  let ciphertext;
  try {
    ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  } finally {
    plaintext.fill(0);
  }
  const tag = cipher.getAuthTag();
  return Buffer.from(JSON.stringify({
    magic: MAGIC,
    formatVersion: FORMAT_VERSION,
    kdf: { name: 'scrypt', ...session.kdf, salt: session.salt.toString('base64') },
    cipher: { name: 'aes-256-gcm', iv: iv.toString('base64'), tag: tag.toString('base64') },
    ciphertext: ciphertext.toString('base64'),
  }), 'utf8');
}

function fsyncDir(dir) {
  let fd;
  try { fd = fs.openSync(dir, 'r'); fs.fsyncSync(fd); }
  catch { /* directory fsync is best-effort on some filesystems */ }
  finally { if (fd !== undefined) try { fs.closeSync(fd); } catch { /* already closed */ } }
}

/** Atomic write: temp file in same directory, fsync, rename, chmod 0600. */
function atomicWriteFile(destPath, data) {
  const dir = path.dirname(path.resolve(destPath));
  const tmp = path.join(dir, `.arjvault-tmp-${crypto.randomBytes(8).toString('hex')}`);
  let fd;
  try {
    fd = fs.openSync(tmp, 'wx', 0o600);
    fs.writeFileSync(fd, data);
    fs.fsyncSync(fd);
    fs.closeSync(fd); fd = undefined;
    fs.renameSync(tmp, destPath);
    try { fs.chmodSync(destPath, 0o600); } catch { /* permissions best-effort */ }
    fsyncDir(dir);
  } catch (err) {
    if (fd !== undefined) try { fs.closeSync(fd); } catch { /* ignore */ }
    try { fs.unlinkSync(tmp); } catch { /* temp may not exist */ }
    throw err;
  }
}

function assertSessionOpen(session) {
  if (!session || session.locked || !session.key) fail('LOCKED', 'Vault is locked.');
}

function saveVault(session) {
  assertSessionOpen(session);
  const parentDir = path.dirname(session.path);
  let parentStat;
  try { parentStat = fs.statSync(parentDir); }
  catch { fail('WRITE_FAILED', 'Vault folder no longer exists; nothing was written.'); }
  if (!parentStat.isDirectory()) fail('WRITE_FAILED', 'Vault folder is not a directory; nothing was written.');
  // Refuse to silently overwrite a container changed by another process
  // (or a second unlocked copy) since this session loaded/last saved it.
  if (session.diskSha256) {
    let current = null;
    try { current = fs.readFileSync(session.path); } catch { current = null; }
    if (!current || sha256Hex(current) !== session.diskSha256) {
      fail('EXTERNAL_CHANGE', 'The vault file changed on disk since it was opened; nothing was written. Lock and reopen it to see the current contents.');
    }
  }
  const previousModifiedAt = session.modifiedAt;
  session.modifiedAt = new Date().toISOString();
  const envelope = encryptEnvelope(session);
  if (envelope.length > LIMITS.maxContainerBytes) {
    session.modifiedAt = previousModifiedAt;
    fail('TOO_LARGE', 'Vault container would exceed the size limit; nothing was written.');
  }
  try {
    atomicWriteFile(session.path, envelope);
  } catch (err) {
    session.modifiedAt = previousModifiedAt;
    if (err instanceof VaultError) throw err;
    fail('WRITE_FAILED', `Could not write vault file: ${err.message}`);
  }
  // Read-back verification: never report success unless the exact envelope
  // bytes are on disk (hash comparison, not just size).
  let written;
  try { written = fs.readFileSync(session.path); } catch { fail('WRITE_FAILED', 'Vault file missing after write.'); }
  if (written.length !== envelope.length || sha256Hex(written) !== sha256Hex(envelope)) {
    fail('WRITE_FAILED', 'Vault file verification failed after write.');
  }
  session.diskSha256 = sha256Hex(envelope);
  return { bytes: envelope.length };
}

function parseEnvelope(raw) {
  let env;
  try { env = JSON.parse(raw.toString('utf8')); }
  catch { fail('CORRUPT', 'Vault file is not a valid ARJO Vault container (damaged or wrong file).'); }
  if (!env || typeof env !== 'object' || env.magic !== MAGIC) {
    fail('CORRUPT', 'File is not an ARJO Vault container.');
  }
  if (env.formatVersion !== FORMAT_VERSION) {
    fail('UNSUPPORTED', `Unsupported vault format version: ${String(env.formatVersion)}`);
  }
  const params = validateKdfParams(env.kdf);
  const b64 = (value, expectedLen, label) => {
    if (typeof value !== 'string' || value.length === 0) fail('CORRUPT', `Vault header is missing ${label}.`);
    const buf = Buffer.from(value, 'base64');
    if (expectedLen !== null && buf.length !== expectedLen) fail('CORRUPT', `Vault header has an invalid ${label}.`);
    return buf;
  };
  const salt = b64(env.kdf && env.kdf.salt, null, 'salt');
  if (salt.length < 16 || salt.length > 64) fail('CORRUPT', 'Vault header has an invalid salt length.');
  if (!env.cipher || env.cipher.name !== 'aes-256-gcm') fail('CORRUPT', 'Unsupported cipher in vault header.');
  const iv = b64(env.cipher.iv, 12, 'IV');
  const tag = b64(env.cipher.tag, 16, 'authentication tag');
  const ciphertext = b64(env.ciphertext, null, 'ciphertext');
  return { params, salt, iv, tag, ciphertext };
}

function parsePayload(plaintext) {
  let payload;
  try { payload = JSON.parse(plaintext.toString('utf8')); }
  catch { fail('CORRUPT', 'Vault contents are damaged.'); }
  if (!payload || payload.payloadVersion !== PAYLOAD_VERSION || !Array.isArray(payload.entries)) {
    fail('CORRUPT', 'Vault contents have an unsupported structure.');
  }
  if (payload.entries.length > LIMITS.maxEntries) fail('CORRUPT', 'Vault contains too many entries.');
  const seenIds = new Set();
  const seenNames = new Set();
  const entries = payload.entries.map(raw => {
    if (!raw || typeof raw !== 'object') fail('CORRUPT', 'Vault entry is damaged.');
    const name = sanitizeEntryName(raw.name);
    if (name !== raw.name) fail('CORRUPT', 'Vault entry has an unsafe name.');
    if (typeof raw.id !== 'string' || !/^[a-f0-9-]{36}$/.test(raw.id)) fail('CORRUPT', 'Vault entry has an invalid id.');
    if (seenIds.has(raw.id)) fail('CORRUPT', 'Vault contains duplicate entry ids.');
    seenIds.add(raw.id);
    const lower = name.toLowerCase();
    if (seenNames.has(lower)) fail('CORRUPT', 'Vault contains duplicate file names.');
    seenNames.add(lower);
    if (typeof raw.data !== 'string') fail('CORRUPT', 'Vault entry data is damaged.');
    const data = Buffer.from(raw.data, 'base64');
    if (data.length > LIMITS.maxFileBytes) fail('CORRUPT', 'Vault entry exceeds the per-file size limit.');
    if (raw.size !== data.length) fail('CORRUPT', 'Vault entry size does not match its data.');
    if (raw.sha256 !== sha256Hex(data)) fail('CORRUPT', `Integrity check failed for "${name}".`);
    if (!Number.isInteger(raw.version) || raw.version < 1) fail('CORRUPT', 'Vault entry has an invalid version.');
    const historyRaw = Array.isArray(raw.history) ? raw.history : fail('CORRUPT', 'Vault entry history is damaged.');
    if (historyRaw.length > LIMITS.maxHistoryVersions) fail('CORRUPT', 'Vault entry history exceeds the limit.');
    const seenHistoryVersions = new Set();
    const history = historyRaw.map(h => {
      if (h && Number.isInteger(h.version)) {
        if (seenHistoryVersions.has(h.version) || h.version >= raw.version) {
          fail('CORRUPT', 'Vault entry history has duplicate or out-of-order versions.');
        }
        seenHistoryVersions.add(h.version);
      }
      if (!h || typeof h.data !== 'string' || !Number.isInteger(h.version) || h.version < 1) {
        fail('CORRUPT', 'Vault entry history is damaged.');
      }
      const hData = Buffer.from(h.data, 'base64');
      if (hData.length > LIMITS.maxFileBytes || h.size !== hData.length || h.sha256 !== sha256Hex(hData)) {
        fail('CORRUPT', `Integrity check failed for an earlier version of "${name}".`);
      }
      return { version: h.version, sha256: h.sha256, replacedAt: h.replacedAt || null, data: hData };
    });
    return {
      id: raw.id, name, sha256: raw.sha256, data,
      addedAt: raw.addedAt || null, modifiedAt: raw.modifiedAt || null,
      version: raw.version, history,
    };
  });
  if (totalPlaintextBytes(entries) > LIMITS.maxTotalBytes) fail('CORRUPT', 'Vault contents exceed the total size limit.');
  return { createdAt: payload.createdAt || null, modifiedAt: payload.modifiedAt || null, entries };
}


/** Read a regular file without following a symlink swapped in after lstat. */
function readFileNoFollow(filePath) {
  const fd = fs.openSync(filePath, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0));
  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile()) fail('BAD_PATH', 'Path is not a regular file.');
    return fs.readFileSync(fd);
  } finally {
    fs.closeSync(fd);
  }
}

function readContainerFile(vaultPath) {
  let stat;
  try { stat = fs.lstatSync(vaultPath); }
  catch (err) {
    if (err.code === 'ENOENT') fail('NOT_FOUND', 'Vault file does not exist.');
    fail('READ_FAILED', `Could not read vault file: ${err.message}`);
  }
  if (stat.isSymbolicLink()) fail('UNSAFE_PATH', 'Refusing to open a vault through a symbolic link.');
  if (!stat.isFile()) fail('NOT_FOUND', 'Vault path is not a file.');
  if (stat.size > LIMITS.maxContainerBytes) fail('TOO_LARGE', 'Vault file exceeds the size limit.');
  if (stat.size === 0) fail('CORRUPT', 'Vault file is empty.');
  try { return readFileNoFollow(vaultPath); }
  catch (err) { fail('READ_FAILED', `Could not read vault file: ${err.message}`); }
}

function createVault(vaultPath, password, opts = {}) {
  validatePassword(password, { forCreate: true });
  if (typeof vaultPath !== 'string' || !vaultPath) fail('BAD_PATH', 'Choose a vault file path.');
  const resolved = path.resolve(vaultPath);
  const dir = path.dirname(resolved);
  let dirStat;
  try { dirStat = fs.statSync(dir); } catch { fail('BAD_PATH', 'Vault folder does not exist.'); }
  if (!dirStat.isDirectory()) fail('BAD_PATH', 'Vault folder does not exist.');
  let existing = null;
  try { existing = fs.lstatSync(resolved); } catch (err) { if (err.code !== 'ENOENT') throw err; }
  if (existing && !opts.overwrite) fail('EXISTS', 'A file already exists at that path. Choose another name or confirm overwrite.');
  if (existing && existing.isSymbolicLink()) fail('UNSAFE_PATH', 'Refusing to overwrite a symbolic link.');
  if (existing && existing.isDirectory()) fail('BAD_PATH', 'That path is a folder.');
  const params = validateKdfParams({ name: 'scrypt', ...DEFAULT_KDF, ...(opts.kdf || {}) });
  const salt = crypto.randomBytes(32);
  const session = {
    path: resolved, key: deriveKey(password, salt, params), salt, kdf: params,
    entries: [], createdAt: new Date().toISOString(), modifiedAt: null, locked: false, diskSha256: null,
  };
  try {
    saveVault(session);
  } catch (err) {
    lockVault(session);
    throw err;
  }
  return session;
}

function unlockVault(vaultPath, password) {
  validatePassword(password);
  if (typeof vaultPath !== 'string' || !vaultPath) fail('BAD_PATH', 'Choose a vault file.');
  const resolved = path.resolve(vaultPath);
  const raw = readContainerFile(resolved);
  const { params, salt, iv, tag, ciphertext } = parseEnvelope(raw);
  const key = deriveKey(password, salt, params);
  let plaintext;
  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAAD(headerAad(params, salt));
    decipher.setAuthTag(tag);
    plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  } catch {
    key.fill(0);
    fail('WRONG_PASSWORD_OR_CORRUPT', 'Wrong password, or the vault file is damaged or tampered with.');
  }
  let parsed;
  try {
    parsed = parsePayload(plaintext);
  } catch (err) {
    key.fill(0);
    throw err;
  } finally {
    plaintext.fill(0);
  }
  return {
    path: resolved, key, salt, kdf: params,
    entries: parsed.entries, createdAt: parsed.createdAt,
    modifiedAt: parsed.modifiedAt, locked: false, diskSha256: sha256Hex(raw),
  };
}

function lockVault(session) {
  if (!session) return;
  if (session.key) session.key.fill(0);
  session.key = null;
  for (const e of session.entries || []) {
    if (e.data) e.data.fill(0);
    for (const h of e.history || []) if (h.data) h.data.fill(0);
  }
  session.entries = [];
  session.diskSha256 = null;
  session.locked = true;
}

function publicEntry(e) {
  return {
    id: e.id, name: e.name, size: e.data.length, sha256: e.sha256,
    addedAt: e.addedAt, modifiedAt: e.modifiedAt, version: e.version,
    history: e.history.map(h => ({
      version: h.version, size: h.data.length, sha256: h.sha256, replacedAt: h.replacedAt,
    })),
  };
}

function listEntries(session) {
  assertSessionOpen(session);
  return session.entries.map(publicEntry).sort((a, b) => a.name.localeCompare(b.name));
}

function searchEntries(session, query) {
  assertSessionOpen(session);
  const q = typeof query === 'string' ? query.trim().toLowerCase() : '';
  const all = listEntries(session);
  if (!q) return all;
  return all.filter(e => e.name.toLowerCase().includes(q));
}

function findEntry(session, idOrName) {
  assertSessionOpen(session);
  const entry = session.entries.find(e => e.id === idOrName)
    || session.entries.find(e => e.name.toLowerCase() === String(idOrName).toLowerCase());
  if (!entry) fail('NOT_FOUND', 'That file is not in the vault.');
  return entry;
}

function checkCaps(session, additionalBytes, isNewEntry) {
  if (isNewEntry && session.entries.length >= LIMITS.maxEntries) {
    fail('TOO_MANY', `Vault already holds the maximum of ${LIMITS.maxEntries} files.`);
  }
  if (totalPlaintextBytes(session.entries) + additionalBytes > LIMITS.maxTotalBytes) {
    fail('TOO_LARGE', 'Vault total size limit would be exceeded; nothing was added.');
  }
}

/**
 * Add data. Same name (case-insensitive) replaces the current version and
 * keeps up to LIMITS.maxHistoryVersions earlier versions. On any save
 * failure the in-memory change is rolled back so UI state never claims a
 * file was stored when the container on disk does not contain it.
 */
function addData(session, rawName, data) {
  assertSessionOpen(session);
  const name = sanitizeEntryName(rawName);
  if (!Buffer.isBuffer(data)) fail('BAD_DATA', 'File data must be bytes.');
  if (data.length > LIMITS.maxFileBytes) {
    fail('TOO_LARGE', `"${name}" exceeds the per-file limit of ${LIMITS.maxFileBytes / (1024 * 1024)} MiB.`);
  }
  const existing = session.entries.find(e => e.name.toLowerCase() === name.toLowerCase());
  const now = new Date().toISOString();
  const snapshot = existing ? {
    data: existing.data, sha256: existing.sha256, version: existing.version,
    modifiedAt: existing.modifiedAt, history: existing.history, name: existing.name,
  } : null;
  // Net growth accounts for history trimming.
  let net = data.length;
  if (existing && existing.history.length >= LIMITS.maxHistoryVersions) {
    net -= existing.history[existing.history.length - 1].data.length;
  }
  checkCaps(session, net, !existing);
  let entry;
  if (existing) {
    const history = [{
      version: existing.version, sha256: existing.sha256, replacedAt: now, data: existing.data,
    }, ...existing.history].slice(0, LIMITS.maxHistoryVersions);
    existing.name = name;
    existing.data = Buffer.from(data);
    existing.sha256 = sha256Hex(existing.data);
    existing.version += 1;
    existing.modifiedAt = now;
    existing.history = history;
    entry = existing;
  } else {
    entry = {
      id: crypto.randomUUID(), name, data: Buffer.from(data),
      sha256: sha256Hex(data), addedAt: now, modifiedAt: now, version: 1, history: [],
    };
    session.entries.push(entry);
  }
  try {
    saveVault(session);
  } catch (err) {
    if (snapshot) Object.assign(existing, snapshot);
    else session.entries = session.entries.filter(e => e !== entry);
    throw err;
  }
  return publicEntry(entry);
}

function addFile(session, srcPath, rawName) {
  assertSessionOpen(session);
  if (typeof srcPath !== 'string' || !srcPath) fail('BAD_PATH', 'Choose a file to add.');
  let stat;
  try { stat = fs.lstatSync(srcPath); }
  catch { fail('NOT_FOUND', 'Source file does not exist.'); }
  if (stat.isSymbolicLink()) fail('UNSAFE_PATH', 'Refusing to add a symbolic link; add the real file instead.');
  if (!stat.isFile()) fail('BAD_PATH', 'Only regular files can be added (folders are not supported).');
  if (stat.size > LIMITS.maxFileBytes) {
    fail('TOO_LARGE', `File exceeds the per-file limit of ${LIMITS.maxFileBytes / (1024 * 1024)} MiB.`);
  }
  if (path.resolve(srcPath) === session.path) fail('BAD_PATH', 'A vault cannot contain itself.');
  let data;
  try { data = readFileNoFollow(srcPath); }
  catch (err) { fail('READ_FAILED', `Could not read source file: ${err.message}`); }
  try {
    return addData(session, rawName || path.basename(srcPath), data);
  } finally {
    data.fill(0);
  }
}

function extractData(session, idOrName, version) {
  const entry = findEntry(session, idOrName);
  let buf; let expected;
  if (version === undefined || version === null || version === entry.version) {
    buf = entry.data; expected = entry.sha256;
  } else {
    const h = entry.history.find(item => item.version === version);
    if (!h) fail('NOT_FOUND', `Version ${String(version)} of "${entry.name}" is not kept in the vault.`);
    buf = h.data; expected = h.sha256;
  }
  if (sha256Hex(buf) !== expected) fail('CORRUPT', `Integrity check failed for "${entry.name}"; nothing was extracted.`);
  return { name: entry.name, version: version ?? entry.version, data: Buffer.from(buf), sha256: expected };
}

function sameFile(statA, pathB) {
  try {
    const statB = fs.statSync(pathB);
    return statA.dev === statB.dev && statA.ino === statB.ino;
  } catch { return false; }
}

/** Extract into a directory. The entry name is sanitized, the destination
 *  directory is realpath-resolved, and the final path must stay inside it. */
function extractEntry(session, idOrName, destDir, opts = {}) {
  assertSessionOpen(session);
  if (typeof destDir !== 'string' || !destDir) fail('BAD_PATH', 'Choose an extraction folder.');
  let realDir;
  try { realDir = fs.realpathSync(destDir); }
  catch { fail('BAD_PATH', 'Extraction folder does not exist.'); }
  if (!fs.statSync(realDir).isDirectory()) fail('BAD_PATH', 'Extraction destination is not a folder.');
  const { name, data, sha256 } = extractData(session, idOrName, opts.version);
  const size = data.length;
  const safeName = sanitizeEntryName(name);
  const dest = path.join(realDir, safeName);
  if (path.dirname(dest) !== realDir) fail('UNSAFE_PATH', 'Extraction path escapes the chosen folder.');
  let existing = null;
  try { existing = fs.lstatSync(dest); } catch (err) { if (err.code !== 'ENOENT') throw err; }
  if (path.resolve(dest) === path.resolve(session.path) || (existing && sameFile(existing, session.path))) {
    data.fill(0);
    fail('BAD_PATH', 'Refusing to extract over the open vault file itself. Choose another folder or rename the entry.');
  }
  if (existing && !opts.overwrite) {
    data.fill(0);
    fail('EXISTS', `"${safeName}" already exists in that folder. Confirm overwrite to replace it.`);
  }
  if (existing && existing.isSymbolicLink()) { data.fill(0); fail('UNSAFE_PATH', 'Refusing to overwrite a symbolic link.'); }
  if (existing && existing.isDirectory()) { data.fill(0); fail('BAD_PATH', 'A folder with that name already exists.'); }
  try {
    atomicWriteFile(dest, data);
  } catch (err) {
    fail('WRITE_FAILED', `Could not extract "${safeName}": ${err.message}`);
  } finally {
    data.fill(0);
  }
  // Read-back hash verification before claiming success.
  const written = fs.readFileSync(dest);
  const ok = sha256Hex(written) === sha256;
  written.fill(0);
  if (!ok) fail('WRITE_FAILED', `Extracted file "${safeName}" failed verification.`);
  return { path: dest, name: safeName, size, sha256 };
}

function deleteEntry(session, idOrName) {
  const entry = findEntry(session, idOrName);
  const index = session.entries.indexOf(entry);
  session.entries.splice(index, 1);
  try {
    saveVault(session);
  } catch (err) {
    session.entries.splice(index, 0, entry); // rollback: disk still has it
    throw err;
  }
  entry.data.fill(0);
  for (const h of entry.history) h.data.fill(0);
  return { deleted: entry.name };
}

function renameEntry(session, idOrName, rawNewName) {
  const entry = findEntry(session, idOrName);
  const name = sanitizeEntryName(rawNewName);
  const clash = session.entries.find(e => e !== entry && e.name.toLowerCase() === name.toLowerCase());
  if (clash) fail('EXISTS', `Another vault file is already named "${clash.name}".`);
  const old = entry.name;
  const oldModifiedAt = entry.modifiedAt;
  entry.name = name;
  entry.modifiedAt = new Date().toISOString();
  try { saveVault(session); }
  catch (err) { entry.name = old; entry.modifiedAt = oldModifiedAt; throw err; }
  return publicEntry(entry);
}

function integrityCheck(session) {
  assertSessionOpen(session);
  const problems = [];
  const ids = new Set(); const names = new Set();
  for (const e of session.entries) {
    if (ids.has(e.id)) problems.push(`Duplicate id for "${e.name}".`);
    ids.add(e.id);
    const lower = e.name.toLowerCase();
    if (names.has(lower)) problems.push(`Duplicate name "${e.name}".`);
    names.add(lower);
    try { if (sanitizeEntryName(e.name) !== e.name) problems.push(`Unsafe name "${e.name}".`); }
    catch { problems.push(`Unsafe name "${e.name}".`); }
    if (sha256Hex(e.data) !== e.sha256) problems.push(`Hash mismatch for "${e.name}" v${e.version}.`);
    for (const h of e.history) {
      if (sha256Hex(h.data) !== h.sha256) problems.push(`Hash mismatch for "${e.name}" v${h.version}.`);
    }
  }
  if (session.entries.length > LIMITS.maxEntries) problems.push('Too many entries.');
  if (totalPlaintextBytes(session.entries) > LIMITS.maxTotalBytes) problems.push('Total size limit exceeded.');
  return {
    ok: problems.length === 0,
    checkedEntries: session.entries.length,
    checkedVersions: session.entries.reduce((n, e) => n + 1 + e.history.length, 0),
    totalBytes: totalPlaintextBytes(session.entries),
    problems,
  };
}

/** Verify a container file end-to-end (decrypt + integrity) without keeping it open. */
function verifyContainerFile(vaultPath, password) {
  const session = unlockVault(vaultPath, password);
  try { return integrityCheck(session); }
  finally { lockVault(session); }
}

function changePassword(session, oldPassword, newPassword) {
  assertSessionOpen(session);
  validatePassword(oldPassword);
  validatePassword(newPassword, { forCreate: true });
  if (oldPassword === newPassword) fail('BAD_PASSWORD', 'New password must differ from the current password.');
  const derived = deriveKey(oldPassword, session.salt, session.kdf);
  const matches = derived.length === session.key.length && crypto.timingSafeEqual(derived, session.key);
  derived.fill(0);
  if (!matches) fail('WRONG_PASSWORD_OR_CORRUPT', 'Current password is incorrect; password was not changed.');
  const oldSalt = session.salt; const oldKey = session.key;
  const newSalt = crypto.randomBytes(32);
  session.salt = newSalt;
  session.key = deriveKey(newPassword, newSalt, session.kdf);
  try {
    saveVault(session);
  } catch (err) {
    session.key.fill(0);
    session.salt = oldSalt; session.key = oldKey; // rollback: disk still uses old password
    throw err;
  }
  oldKey.fill(0);
  return { changed: true };
}

/** Export an encrypted backup copy of the container. Verified by hash. */
function exportBackup(session, destPath, opts = {}) {
  assertSessionOpen(session);
  if (typeof destPath !== 'string' || !destPath) fail('BAD_PATH', 'Choose a backup destination.');
  const resolved = path.resolve(destPath);
  if (resolved === session.path) fail('BAD_PATH', 'Backup destination must differ from the vault file itself.');
  const dir = path.dirname(resolved);
  try { if (!fs.statSync(dir).isDirectory()) fail('BAD_PATH', 'Backup folder does not exist.'); }
  catch (err) { if (err instanceof VaultError) throw err; fail('BAD_PATH', 'Backup folder does not exist.'); }
  let existing = null;
  try { existing = fs.lstatSync(resolved); } catch (err) { if (err.code !== 'ENOENT') throw err; }
  if (existing && !opts.overwrite) fail('EXISTS', 'A file already exists at the backup destination. Confirm overwrite.');
  if (existing && existing.isSymbolicLink()) fail('UNSAFE_PATH', 'Refusing to overwrite a symbolic link.');
  if (existing && existing.isDirectory()) fail('BAD_PATH', 'Backup destination is a folder.');
  saveVault(session); // ensure disk copy is current before copying
  const raw = fs.readFileSync(session.path);
  try {
    atomicWriteFile(resolved, raw);
  } catch (err) {
    fail('WRITE_FAILED', `Could not write backup: ${err.message}`);
  }
  const copied = fs.readFileSync(resolved);
  const ok = copied.length === raw.length && sha256Hex(copied) === sha256Hex(raw);
  if (!ok) fail('WRITE_FAILED', 'Backup copy failed verification.');
  return { path: resolved, bytes: raw.length, sha256: sha256Hex(raw) };
}

/** Overwrite a regular file with random bytes, then zeros, then unlink.
 *  Refuses directories and symlinks. Best-effort on SSDs / copy-on-write
 *  filesystems; callers must not claim forensic erasure. */
function secureWipeFile(filePath, opts = {}) {
  let stat;
  try { stat = fs.lstatSync(filePath); }
  catch (err) { if (err.code === 'ENOENT') return { wiped: false, reason: 'missing' }; throw err; }
  if (stat.isSymbolicLink()) fail('UNSAFE_PATH', 'Refusing to wipe a symbolic link.');
  if (opts.refuseSameFileAs && sameFile(stat, opts.refuseSameFileAs)) {
    fail('BAD_PATH', 'Refusing to wipe the currently open vault file (same file, possibly a hard link). Lock it first.');
  }
  if (!stat.isFile()) fail('BAD_PATH', 'Only regular files can be wiped.');
  const size = stat.size;
  const fd = fs.openSync(filePath, fs.constants.O_RDWR | (fs.constants.O_NOFOLLOW || 0));
  try {
    const chunk = 64 * 1024;
    for (const fill of ['random', 'zero']) {
      let offset = 0;
      while (offset < size) {
        const n = Math.min(chunk, size - offset);
        const buf = fill === 'random' ? crypto.randomBytes(n) : Buffer.alloc(n);
        fs.writeSync(fd, buf, 0, n, offset);
        offset += n;
      }
      fs.fsyncSync(fd);
    }
  } finally {
    fs.closeSync(fd);
  }
  fs.unlinkSync(filePath);
  fsyncDir(path.dirname(path.resolve(filePath)));
  return { wiped: true, bytes: size };
}

/** Auto-lock timer: fires onLock after idleMs without activity() calls. */
class AutoLockTimer {
  constructor(onLock) {
    this.onLock = typeof onLock === 'function' ? onLock : () => {};
    this.idleMs = 0;
    this.timer = null;
  }
  arm(idleMs) {
    this.disarm();
    const ms = Math.floor(Number(idleMs) || 0);
    this.idleMs = ms > 0 ? Math.min(ms, 24 * 60 * 60 * 1000) : 0;
    if (this.idleMs > 0) this._schedule();
    return this.idleMs;
  }
  _schedule() {
    this.timer = setTimeout(() => { this.timer = null; this.onLock(); }, this.idleMs);
  }
  activity() {
    if (this.idleMs > 0 && this.timer) {
      clearTimeout(this.timer);
      this._schedule();
    }
  }
  disarm() {
    if (this.timer) clearTimeout(this.timer);
    this.timer = null;
    this.idleMs = 0;
  }
  get armed() { return this.timer !== null; }
}

module.exports = {
  MAGIC, FORMAT_VERSION, LIMITS, DEFAULT_KDF, VaultError,
  passwordStrength, generatePassword, sanitizeEntryName,
  createVault, unlockVault, lockVault, saveVault,
  listEntries, searchEntries, addData, addFile,
  extractData, extractEntry, deleteEntry, renameEntry,
  integrityCheck, verifyContainerFile, changePassword,
  exportBackup, secureWipeFile, AutoLockTimer,
};
