'use strict';
/* In-app guide content. Rendered with textContent only (no HTML injection). */
window.ARJO_VAULT_GUIDE = [
  {
    title: 'What ARJO Vault does',
    paragraphs: [
      'ARJO Vault seals your files inside a single encrypted container file (.arjvault). '
      + 'Everything inside is encrypted with AES-256-GCM, an authenticated cipher: if anyone '
      + 'changes even one byte of the container, unlocking fails instead of returning altered files.',
      'Your password is turned into the encryption key with scrypt, a deliberately slow key '
      + 'derivation function that makes guessing passwords expensive. The password and the key '
      + 'are never stored in the container or on disk.',
    ],
  },
  {
    title: 'Create a vault',
    list: [
      'Type a strong password (at least 8 characters; longer is much better). The strength meter and hints update as you type, or press Generate for a random 20-character password.',
      'Choose an auto-lock time. The vault locks itself after that much inactivity.',
      'Press "Create new vault" and choose where the .arjvault file lives.',
      'There is no password recovery. If you forget the password, nobody can open the vault. Store the password in a safe place separate from the vault file.',
    ],
  },
  {
    title: 'Open and lock',
    list: [
      'Enter the password and press "Open existing vault", then pick the .arjvault file.',
      'A wrong password and a damaged or tampered file produce the same message on purpose, so an attacker learns nothing from the difference.',
      'Press "Lock now" (or use the menu) when you finish. Locking wipes the key and decrypted file data from memory.',
      'Closing the app also locks the vault.',
    ],
  },
  {
    title: 'Add, extract, delete, rename',
    list: [
      'Add files: pick one or more files. Each file can be up to 64 MiB; the vault holds up to 1000 files and 256 MiB in total. Folders and symbolic links are refused.',
      'Adding a file whose name already exists replaces it and keeps the previous versions (up to 3 earlier versions) so you can extract an older version later.',
      'Extract: choose a folder. If a file with that name already exists there, you are asked before anything is overwritten. The extracted copy is hash-verified before success is reported.',
      'Rename changes only the name inside the vault. Delete removes the file and all its kept versions after confirmation, and cannot be undone.',
      'Search filters the list by file name as you type.',
    ],
  },
  {
    title: 'Versions',
    paragraphs: [
      'Every entry shows its current version number. When a file is replaced, the old version '
      + 'moves into its history with its size, date, and SHA-256 hash. Use the version picker on '
      + 'an entry to extract an earlier version. Only the 3 most recent earlier versions are kept; '
      + 'older ones are dropped when a new version is added.',
    ],
  },
  {
    title: 'Integrity check',
    paragraphs: [
      'The integrity check re-hashes every current and historical version inside the open vault '
      + 'and compares each SHA-256 with the value recorded when the file was added. It also checks '
      + 'for duplicate names, unsafe names, and size-limit violations. Run it after copying a vault '
      + 'between disks or restoring a backup.',
    ],
  },
  {
    title: 'Change password',
    paragraphs: [
      'Change password asks for the current password and the new one. The whole container is '
      + 're-encrypted under a fresh salt and key. If anything fails while writing, the vault on '
      + 'disk keeps working with the old password; the app never reports a change that did not happen.',
    ],
  },
  {
    title: 'Encrypted backup',
    paragraphs: [
      'Export backup writes a verified copy of the encrypted container. The backup needs the same '
      + 'password to open, so it is safe to store on another disk or cloud drive. Keep at least one '
      + 'backup separate from the original: encryption protects confidentiality, not availability.',
    ],
  },
  {
    title: 'Securely wipe a file',
    paragraphs: [
      'The menu item "Securely wipe a file" overwrites a chosen file with random data, then zeros, '
      + 'then deletes it. Use it for the original copy of a file after sealing it in the vault. '
      + 'On SSDs and copy-on-write filesystems, overwriting is best-effort: the drive may keep old '
      + 'blocks elsewhere, so treat wiping as strong hygiene, not a forensic guarantee.',
    ],
  },
  {
    title: 'Safety notes',
    list: [
      'Anyone with the vault file can try passwords offline. A long, unique password is your main defence.',
      'The vault file itself is created with owner-only permissions (0600) on Linux.',
      'Extracted files are plain copies. Wipe them when you no longer need them outside the vault.',
      'Auto-lock protects an unattended, unlocked vault; it does not replace locking your screen.',
    ],
  },
];
