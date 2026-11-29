# Seal User Guide

Seal locks files and folders with a password. The result is one `.seal` file that can only be opened with that password (and keyfile, if you chose one). This guide covers the app, the command line, and what to do when something goes wrong.

- [Quick start](#quick-start)
- [The four modes](#the-four-modes)
- [Options](#options)
- [The command line](#the-command-line)
- [Everyday recipes](#everyday-recipes)
- [Troubleshooting](#troubleshooting)

## Quick start

1. Open Seal and drop a file or folder onto the window (or click **File…** / **Folder…**).
2. Type a password twice. A long passphrase of several words is best.
3. Click **Encrypt**. You get `name.seal` next to the original.

To open it again, drop the `.seal` file onto Seal (it switches to **Decrypt** by itself), type the password and click **Decrypt**. On a Mac you can also double-click the `.seal` file once Seal is installed in Applications.

> **There is no password recovery.** If you forget the password, or lose the keyfile, nobody can open the file, including you. Write the password down somewhere safe if you might forget it.

## The four modes

Choose the mode at the top of the window. Seal picks Encrypt or Decrypt for you when you select something: Seal files go to Decrypt, everything else to Encrypt.

### Encrypt

Turns a file or folder into one `.seal` file.

- **Save as:** where the `.seal` file goes. By default `report.pdf.seal` next to the original; **Change…** picks another place.
- The original name is stored *inside* the encrypted file, so you can rename the `.seal` file freely: decrypting restores the real name.
- The original is kept unless you tick **Move the original to the Trash** (see [Options](#options)).
- Symbolic links inside a folder are skipped (Seal tells you how many).

### Decrypt

Turns a `.seal` file back into the original file or folder.

- **Save to:** the folder to restore into (by default, where the `.seal` file is).
- The result gets its original name. If that name is taken, Seal adds a number (`report (1).pdf`) instead of overwriting anything.
- Nothing is written unless the whole file checks out: a wrong password or a damaged file never leaves a half-decrypted file behind.

### Verify

Checks that the password is right and that every part of the file is intact, **without writing anything**. Use it to test backups: if Verify succeeds today, Decrypt will work too (as long as the file isn't changed).

### Change Password

Gives a `.seal` file a new password, in place.

- Enter the **current password**, then the **new password** twice.
- If the file uses a keyfile, **Keep the current keyfile** is ticked. Untick it to pick a **New keyfile**, or leave that empty so the file needs only the password from now on.
- The decrypted contents never touch the disk, and the file is replaced only after it has been fully checked. A wrong password or a damaged file changes nothing.
- Files made by Seal 1.0 are upgraded to the current format as a side effect.

After the change, **only the new password works**. Copies of the file made before the change still open with the old password, so delete old copies if the old password might be known to someone.

## Options

### Keyfile

A keyfile is any file (a photo, a document, random bytes) that is needed **in addition to** the password. Someone who learns your password still can't open the file without the keyfile.

- Choose it under **Keyfile** when encrypting. When decrypting, Seal tells you if a file needs one.
- The exact bytes matter: if the keyfile is edited, re-saved, resized or re-compressed (as photo apps and messengers often do), it no longer works. Keep an untouched copy somewhere safe.
- Seal refuses a keyfile inside the folder you're encrypting, or the file you're encrypting itself: it would end up locked inside the very file it unlocks.
- Seal never remembers which keyfile you used.

### Hide the file name

Saves the encrypted file under a random name like `k7m2xq9fhd.seal`, so the name gives nothing away. Decrypting still restores the real name. Seal remembers this choice between launches.

### Move the original to the Trash (Encrypt)

After encrypting, Seal checks that the new `.seal` file decrypts correctly with your password, and that the original didn't change in the meantime. Only then does it move the original to the Trash. If any check fails, the original stays and Seal tells you why. You confirm this each time, and the box is never ticked by default.

The Trash is **not** secure deletion: the original is still readable in the Trash until you empty it, and even then traces can remain on the disk and in backups. See [security.md](security.md#leftovers-and-the-trash).

### Move the encrypted file to the Trash (Decrypt)

After a successful decrypt, Seal moves the `.seal` file to the Trash (only encrypted data goes there). Be careful if that `.seal` file was your only backup.

### Remembered preferences

Seal remembers the "Hide the file name" choice, the last folder you picked from, and the window size. It never stores passwords, keyfile locations or file names. The settings file lives in `~/Library/Application Support/Seal/` on macOS, `%APPDATA%\Seal\` on Windows and `~/.config/seal/` on Linux; deleting it resets everything.

## The command line

Everything the app does also works in a terminal, which is handy for scripts and servers (no Tk needed). Run `seal COMMAND --help` for every option.

The `seal` command comes with a Python install (`pip install .`). The built app works the same way, so you can use it without installing Python:

```sh
# macOS: make `seal` run the app's own program (once)
sudo ln -s /Applications/Seal.app/Contents/MacOS/Seal /usr/local/bin/seal

# Windows: use seal-cli.exe from the Seal folder (Seal.exe has no console)
seal-cli.exe info backup.seal

# Linux: the built dist/Seal/Seal program
ln -s ~/Apps/Seal/Seal ~/.local/bin/seal
```

With no command (or just a file), it opens the app, as before.

| Command | What it does |
|---|---|
| `seal encrypt PATH` | Encrypt a file or folder to `PATH.seal`. Options: `-o OUT`, `--hide-name`, `--trash-original`, `-k KEYFILE`, `-f` (replace an existing output). |
| `seal decrypt FILE` | Restore the original name next to `FILE`. Options: `-o OUT`, `--trash-encrypted`, `-k KEYFILE`, `-f`. Never merges into an existing folder. |
| `seal verify FILE` | Check the password and the whole file; write nothing. |
| `seal rekey FILE` | Change the password in place. Options: `-o OUT`, `-k OLD_KEYFILE`, `--new-keyfile K` or `--remove-keyfile` (default: keep the keyfile it has). |
| `seal info FILE` | Format version, key derivation settings, whether a keyfile is needed. No password. |
| `seal` / `seal PATH` | Open the app (with `PATH` selected). |

Common options: `--password-stdin` reads the password from the first line of standard input (`rekey`: current password on line 1, new one on line 2), and `-q` silences messages.

The password is never accepted as a command-line argument: other users could see it in the process list, and it would end up in your shell history.

**Exit codes**

| Code | Meaning |
|---|---|
| 0 | Success |
| 1 | Error (missing file, output exists, empty password, …) |
| 2 | Bad arguments |
| 3 | Wrong password or keyfile, or the file is damaged or was modified |
| 4 | Done, but the input wasn't moved to the Trash (`--trash-original` / `--trash-encrypted`) |
| 130 | Interrupted with Ctrl-C (nothing is left behind) |

## Everyday recipes

**Send a file to someone.** Encrypt it with **Hide the file name**, send the `.seal` file by email or chat, and tell them the password another way (a phone call, a different app). They need Seal, or any computer with Python and `pip install` of this project, to open it.

**Encrypt a folder before uploading it to the cloud.**

```sh
seal encrypt ~/Documents/Taxes --hide-name --trash-original
```

**Check your backups once in a while.**

```sh
seal verify /Volumes/Backup/k7m2xq9fhd.seal
```

**Encrypt from a script.** Read the password from a file only you can read, never from an argument:

```sh
seal encrypt data.csv --password-stdin -q < ~/.config/backup-password
echo $?   # 0 on success
```

**Use a keyfile on a USB stick.** Encrypt with `-k /Volumes/USB/key.jpg`. Without the stick, the file can't be opened, even with the password. Keep a second copy of the keyfile somewhere else.

## Troubleshooting

**"Wrong password, or the file is damaged or has been modified."**
Seal can't tell these apart, by design. Check Caps Lock and the keyboard layout, and try **Show** to see what you typed. If the file needs a keyfile, make sure it's the exact, unmodified file. If you're sure the password is right, the file was damaged (a bad disk, an incomplete download or copy): try another copy.

**"This file needs its keyfile."**
The file was encrypted with a keyfile. Choose it under **Keyfile** (or `-k` on the command line).

**"Not enough free memory: this needs about 256 MiB."**
Unlocking a file deliberately uses a lot of memory, to make password guessing expensive. Close some apps and try again.

**"This file was made by a newer version of Seal."**
Update Seal.

**"This file uses Argon2id, which this installation doesn't support."**
The `cryptography` package is too old (or built without Argon2id). Update it: `pip install -U cryptography`. The prebuilt Seal app always supports it.

**"Folders need Python 3.10.12, 3.11.4 or newer."**
Restoring folders safely relies on a Python security feature. Update Python.

**macOS says the app "can't be verified" or "is damaged".**
This happens with apps from the internet that aren't signed by an Apple developer account. Open it once, then go to **System Settings → Privacy & Security** and click **Open Anyway**. If you built Seal yourself on this Mac, this doesn't happen.

**A hidden `.seal-….tmp` file or folder appeared.**
Seal writes to a hidden temporary file first and renames it at the end. If Seal was force-quit or the computer lost power mid-operation, the temporary file stays. It may contain part of a decrypted file. Seal removes such leftovers (once they're an hour old) the next time it writes to that folder; you can also delete them yourself.

**The decrypted file is named `report (1).pdf`.**
A `report.pdf` already existed in that folder, and the app never overwrites. Pick another **Save to** folder, or rename afterwards.
