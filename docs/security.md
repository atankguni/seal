# Seal Security Notes

What Seal protects, what it doesn't, and how it works. The exact file format is in [spec.md](spec.md) §4.

## What Seal protects

When a file or folder is encrypted with Seal, someone who gets the `.seal` file but not the password (and keyfile, if used) cannot:

- **read the contents**, or the original file or folder name;
- **change it undetected:** any modification, truncation, reordering or added data makes decryption fail, and Seal then writes nothing;
- **guess the password cheaply:** each guess costs a deliberately slow, memory-hungry key derivation (Argon2id, 256 MiB).

## What a `.seal` file still reveals

- **That it is a Seal file** (it starts with the bytes `SEAL`), the format version, the key-derivation settings, and **whether a keyfile is needed** (not which one). `seal info` shows all of this without the password.
- **The approximate size of the original:** the `.seal` file is the original size plus about 1.1 KB, plus 16 bytes per 64 KiB.
- **File-system details** of the `.seal` file itself: when it was created or modified, and its name (use **Hide the file name** for a random one).

The original name is stored inside, encrypted, in a fixed-size block, so the length of the name isn't revealed either.

## What Seal does not protect against

- **A compromised computer.** Malware or a keylogger on the machine where you type the password can capture it, or read files while they're decrypted.
- **Weak passwords.** Seal warns about weak or short passwords but lets you use them. A password that appears in leaked-password lists, or is short, can be guessed no matter how slow each guess is. Use a passphrase of four or more random words.
- **Copies you still have.** Encrypting doesn't remove the original (unless you ask it to move it to the Trash), and doesn't touch copies in backups, cloud sync folders, email attachments, or other apps' caches and recent-file lists.
- **Leftovers on disk.** See below.
- **Losing the password or keyfile.** There is no recovery, back door or master key.

## Leftovers and the Trash

Deleting or trashing a file does not reliably erase it:

- A file in the Trash is fully readable until the Trash is emptied.
- After that, on SSDs and modern file systems (APFS, NTFS), the data can remain on the disk until it happens to be overwritten. No app can reliably prevent this; "secure delete" tools don't work on SSDs.
- Time Machine, iCloud Drive, Dropbox, OneDrive and similar keep their own copies and history.

The real protection against leftovers is **full-disk encryption**: FileVault on macOS (on by default on recent Macs), BitLocker on Windows, LUKS on Linux. With it, leftovers are encrypted too.

Seal's own temporary files are hidden (`.seal-….tmp`), created readable only by you, and deleted on errors and Cancel. A temporary file is left only if Seal is killed or the power fails mid-operation; Seal removes such leftovers older than an hour the next time it writes to that folder.

## Passwords and keyfiles

- **Use a passphrase**, for example four or more random words. Seal's strength rating is a guide, not a guarantee.
- **Each file has its own salt**, so encrypting two files with the same password doesn't link them or make cracking easier.
- **A keyfile adds a second factor:** the file key is derived from both, so the password alone is useless. Any file works, but its exact bytes matter: an edited, re-saved or re-compressed copy no longer works. Keep an untouched backup.
- **The command line never takes the password as an argument** (other users can see process arguments, and shells keep history). Use the prompt or `--password-stdin`.
- **Python can't wipe strings from memory.** Seal keeps the password's lifetime short and clears the password fields after each operation, but it may remain in the process's memory until it's reused. This matters only if an attacker can read your computer's memory, in which case they could also capture the password as you type it.

## Decrypted files

- A decrypted file is created readable only by you (permissions `600` on macOS and Linux). A restored folder is accessible only by you (`700`); files inside it keep the permissions and modification times they had when encrypted.
- Restoring folders uses Python's `tarfile` "data" filter: entries can't escape the output folder (`..`, absolute paths, links pointing outside), device files are refused, and set-user-ID bits are dropped. A stored name that isn't a plain file name is replaced with a safe one.
- Decryption never overwrites in the app (it numbers the name instead); on the command line, replacing a file needs `--force`, and an existing folder is never merged into.

## How it works

| Part | Choice |
|---|---|
| Encryption | AES-256-GCM (authenticated), via the `cryptography` library. No hand-written cryptography. |
| Key derivation | Argon2id: 256 MiB, 3 iterations, 4 lanes. scrypt (N = 2^17, r = 8, p = 1) where Argon2id isn't available, and for files from Seal 1.0. |
| With a keyfile | Key derivation input = HMAC-SHA256(SHA-256(keyfile), password). |
| Salt, nonces | 16-byte random salt and 7-byte random nonce prefix per file, from the OS random generator. |
| Streaming | 64 KiB chunks. Each chunk's nonce is the prefix + a chunk counter + a "last chunk" flag, so reordering, dropping or appending chunks is detected. The whole header is authenticated with every chunk. |
| Name | The original name and kind (file or folder) in a 1024-byte encrypted block, checked first, which is where a wrong password is detected. |
| Folders | A tar archive streamed straight into the encryption; never written unencrypted. |
| Untrusted input | Key-derivation settings, flags and sizes in a file's header are checked against fixed limits before any expensive work, so a crafted file can't make Seal use gigabytes of memory. |
| Output | Written to a hidden temporary file next to the target and renamed into place only after every chunk is authenticated. |

Version 1 files (Seal 1.0) are still read; sample files in `tests/fixtures/` are decrypted by the test suite so that this keeps working.

## Reporting a security problem

Please report security problems privately to the maintainer (contact details in `pyproject.toml`) rather than in a public issue, with steps to reproduce if possible.
