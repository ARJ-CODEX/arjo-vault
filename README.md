# ARJO Vault

Encrypted file vault for Linux. Seal files inside a single `.arjvault`
container protected by your password — no account, no cloud, no tracking.

![ARJO Vault icon](icon-512.png)

## Features

- **AES-256-GCM encryption** with authenticated integrity: tampering with the
  container makes unlocking fail instead of returning altered files.
- **scrypt key derivation** (N=65536, r=8, p=1, 32-byte salt) so password
  guessing is expensive. Header parameters are bound as authenticated data.
- **Add / extract / list / delete / rename** files inside the container, with
  search by name.
- **Versioning**: replacing a file keeps up to 3 earlier versions, each with
  size, date, and SHA-256; extract any kept version.
- **Lock / unlock** with an **auto-lock timer** (1–60 minutes idle, or never).
- **Password strength meter** with entropy estimate and hints, plus a
  cryptographically random password generator.
- **Integrity check** that re-hashes every current and historical version.
- **Change password** with full re-encryption under a fresh salt and key, and
  rollback if writing fails.
- **Export encrypted backup**: a hash-verified copy of the container, safe to
  store anywhere.
- **Secure wipe** for original files: random overwrite, zero overwrite, then
  delete (best-effort on SSD / copy-on-write filesystems).
- Hard limits with honest errors: 1000 files, 64 MiB per file, 256 MiB total.
  Path-traversal, symlink, corrupt-container, and crafted-header guards.
  Atomic writes with read-back verification — success is only reported after
  the bytes on disk check out.

## Security model

- The password and derived key exist only in memory while the vault is
  unlocked; locking zeroes them.
- A wrong password and a damaged/tampered container produce the same error.
- There is no password recovery, by design. A long, unique password is the
  main defence against offline guessing.
- The vault file is written with owner-only permissions (`0600`) on Linux.
- The renderer runs sandboxed with context isolation and a strict CSP; the
  key and decrypted data never leave the main process. External links are
  limited to an exact A.R.J allowlist.

## Usage

See [GUIDE.md](GUIDE.md) for the full user guide. The same guide is available
inside the app from the **Guide** button or the menu.

## Development

```sh
npm install
npm test          # node --test behavioral + security + UI-static suites
npm start         # run the Electron app
npm run smoke     # headless self-check (core round-trip + DOM layout checks)
npm run dist:linux
```

The crypto core (`vault.js`) is plain Node.js with no dependencies and is
tested directly; `main.js` / `preload.js` / `app.js` are the Electron shell.

## Links

- GitHub: https://github.com/ARJ-CODEX
- Apps: https://arj-apps.pages.dev
- Support: https://arj-donate.pages.dev

## License

Proprietary — see [LICENSE](LICENSE).

© A.R.J
