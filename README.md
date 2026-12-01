# VaultKey 🔐

[![Latest release](https://img.shields.io/github/v/release/dhruvkulkarni02/vaultkey)](https://github.com/dhruvkulkarni02/vaultkey/releases/latest)
[![Tests](https://github.com/dhruvkulkarni02/vaultkey/actions/workflows/tests.yml/badge.svg)](https://github.com/dhruvkulkarni02/vaultkey/actions/workflows/tests.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)

**Local, offline password manager with Argon2id key derivation and AES-256-GCM encryption**

VaultKey keeps your passwords in a single encrypted file on your own machine and never sends them to any server. Your master password is never stored, and nothing in the vault file lets anyone check a guess faster than running Argon2id.

> [!WARNING]
> **There is no password reset and no recovery.** If you forget your master password, or lose your vault file without a backup, your passwords are gone for good. Nobody, including the VaultKey authors, can get them back. Write the master password down somewhere safe, run `vk backup` regularly, and keep the backup somewhere other than this computer. See [Backup and Recovery](#-backup-and-recovery).

## ✨ What's New

### 2.2.2: security hardening, backups you can count on

- **Backup reminders**: VaultKey remembers when you last ran `vk backup`, and `vk add`, `vk audit` and the app's top bar remind you if you never have, or not for 30 days.
- **Safer restores**: `vk restore` keeps your vault as it was as `<vault>.before-restore-<date>`.
- **Clear warnings** that a forgotten master password can't be recovered, and that old backups keep the old password after `vk passwd`. See [Backup and Recovery](#-backup-and-recovery).
- **Copied passwords stay out of clipboard history** and cross-device sync on macOS and Windows.
- **Imported entries can't send escape sequences** to your terminal.
- **Exports are always private** (0600, never written through an existing file or symlink) and leave out old passwords.
- **`--password-stdin`** for `vk backup` and `vk restore` in scripts; `-p/--password` now warns.
- **[Threat model](THREAT_MODEL.md)** and a rewritten **[security policy](SECURITY.md)**.

### 2.2.1: security fixes

- **Sessions keep the key in memory only**: `vk unlock` now hands the vault key to a background agent instead of writing it to disk. If you used `vk unlock` with 2.2.0, run `vk lock` once to remove the old session file.
- **`vk init` no longer deletes an existing vault** before the new one is created; the old vault is renamed aside.
- **The clipboard helper ignores the current directory**, so a stray `pyperclip.py` or `click.py` where you run `vk cp` can't run code.
- **Release downloads come with `SHA256SUMS.txt` and signed build provenance** (see [Verifying a download](#verifying-a-download)).

### 2.2: a full-screen app

- **Run `vk` on its own** to open a full-screen terminal app: entries on the left, details on the right, a live search box, and one-key shortcuts for everything.
- **Everything in one place**: add, edit, rename, delete, password history, generator, **import and export**, backups and changing the master password, all as dialogs.
- **See what needs fixing**: weak, reused and old passwords are flagged in the list, and `f` shows only those.
- **Locks itself** after 5 idle minutes (`vk interactive --lock-after N` to change).

### 2.1: a friendlier interface

- **Redesigned interactive mode**: arrow-key menus, type-to-filter search, an entry screen with copy, edit, history, rename and delete, and a security check that covers every entry.
- **Stay unlocked**: `eval "$(vk unlock)"` keeps the vault open for your shell session until it has been idle for 15 minutes, or until `vk lock`.
- **New commands**: `vk edit`, `vk rename` and `vk history`, plus `vk status` and `vk completion` for shell tab-completion of entry names.
- **Scriptable output**: `--json` on `get`, `list`, `search`, `audit` and `generate`; status messages go to stderr so the JSON can be piped.
- **Clearer output everywhere**: consistent colours and symbols, readable tables, and non-zero exit codes on every error.

### 2.0: security and reliability overhaul

- **New vault format**: AES-256-GCM encryption with an Argon2id key. The salt and KDF settings live in the vault file's header, so there is no separate `salt.bin` to lose.
- **Fast offline guessing removed**: the old format stored a check value derived from a plain SHA-256 of the master password. Anyone with a copy of the vault could test guesses at SHA-256 speed and skip Argon2. That value is gone.
- **Automatic migration**: older vaults are converted the first time you unlock them. See [Upgrading from 1.0.x](#-upgrading-from-10x).
- **Crash-safe saves**: the vault is written to a temporary file and then swapped in. A crash or full disk can no longer corrupt it.
- **Self-contained backups**: `vk backup` writes one file that is all you need, and `vk restore` now works on a new machine with no vault yet.
- **Clipboard auto-clear that works**: `vk cp` and `vk get --copy` now clear the clipboard after the timeout, even though the command has already exited.
- **New `vk passwd` command** to change the master password, also available from interactive mode.
- **Smarter imports**: CSV columns are matched by header name, and several accounts for the same site are all kept.
- **Honest breach checks**: network errors are reported as errors, not as "no breaches found".
- **Test suite and CI**: 100+ tests run on Linux, macOS and Windows.

## 🚀 Features

- **🔒 Strong Encryption**: AES-256-GCM with a 256-bit key derived by Argon2id (64 MB memory cost)
- **🛡️ Local Only**: Your passwords never leave your device
- **✅ Tamper Detection**: Authenticated encryption detects any modification of the vault
- **💥 Crash-Safe Writes**: The vault is replaced atomically, so it is never half-written
- **💾 Secure Backups**: Single-file encrypted backups with their own password
- **📋 Secure Clipboard**: Copied passwords are cleared after a timeout, and your previous clipboard content is restored
- **🔍 Breach Detection**: Check passwords against known data breaches (HaveIBeenPwned, k-anonymity)
- **📊 Security Auditing**: Strength scoring, reused and old password detection
- **🎲 Password Generator**: Guarantees every selected character type appears
- **📁 Import/Export**: CSV, JSON, LastPass, Bitwarden, 1Password, Chrome/Edge and KeePass
- **🖥️ Full-Screen App**: Search, browse and edit everything with one-key shortcuts; locks itself when idle
- **🔓 Session Unlock**: Unlock once per shell instead of for every command
- **🤖 Scriptable**: `--json` output and shell tab-completion of entry names

## 📸 Screenshots

### The app (`vk`)
![VaultKey app](assets/screenshots/app.svg)

![Adding an entry](assets/screenshots/app-new-entry.svg)

### Password List
![Password List](assets/screenshots/password-list.svg)

### Security Audit
![Security Audit](assets/screenshots/security-audit.svg)

## 📦 Installation

### macOS and Linux: Homebrew (recommended)
```bash
brew install dhruvkulkarni02/vaultkey/vaultkey
```

This installs the `vk` and `vaultkey` commands. Upgrade later with `brew upgrade vaultkey`. Apple Silicon Macs and Linux get a prebuilt package; Intel Macs build from source, which is slow, so pip is the better choice there.

### Any platform: pip
```bash
pip install "vaultkey-cli @ https://github.com/dhruvkulkarni02/vaultkey/releases/download/v2.2.2/vaultkey_cli-2.2.2-py3-none-any.whl"
```

Or install the latest source:

```bash
pip install git+https://github.com/dhruvkulkarni02/vaultkey.git
```

Both need Python 3.11 or newer, and install the `vaultkey` and `vk` commands. You can also run `python -m vaultkey`. [pipx](https://pipx.pypa.io/) keeps VaultKey in its own environment: run `pipx install` with the same URL.

### Windows: standalone executable
Download `VaultKey-Windows.zip` from the [latest release](https://github.com/dhruvkulkarni02/vaultkey/releases/latest), [verify it](#verifying-a-download), unzip it and run `VaultKey.bat`. Python is not required. The executable isn't code-signed, so SmartScreen may ask you to confirm the first time (**More info → Run anyway**).

### macOS: standalone executable (Apple Silicon)
Download `VaultKey-Mac.zip` from the [latest release](https://github.com/dhruvkulkarni02/vaultkey/releases/latest), [verify it](#verifying-a-download) and unzip it. The app isn't signed by Apple, so macOS blocks it the first time. Either right-click `VaultKey.command` and choose **Open**, or clear the download flag in Terminal:

```bash
xattr -dr com.apple.quarantine ~/Downloads/VaultKey-Mac
```

### Verifying a download
Because the executables aren't signed, check that a download is the one GitHub built before you run it. Releases after 2.2.0 come with `SHA256SUMS.txt` and signed build provenance. In the folder you downloaded to:

```bash
shasum -a 256 -c SHA256SUMS.txt --ignore-missing
```

With the [GitHub CLI](https://cli.github.com/), this also confirms that the file was built by this repository's release workflow:

```bash
gh attestation verify VaultKey-Mac.zip --repo dhruvkulkarni02/vaultkey
```

Homebrew checks the checksum of everything it installs, so there's nothing extra to do there.

## 🚀 Quick Start

```bash
# Create your vault (first time only)
vk init

# Add a password (VaultKey generates a strong one)
vk add -s github.com -u developer@email.com -g

# Copy it to the clipboard; it is cleared after 30 seconds
vk cp github

# Tired of typing the master password? Stay unlocked in this shell
eval "$(vk unlock)"

# Or open the full-screen app
vk

# Back up, then copy the .vkbak file somewhere other than this computer
vk backup -o ~/vaultkey-backup.vkbak
```

## 📖 Usage Examples

### Basic Password Management
```bash
# Add passwords
vk add -s github.com -u developer@email.com -g    # Generate password
vk add -s gmail.com -u myemail@gmail.com          # Enter manually

# Retrieve passwords
vk get -s github --show                           # Show password
vk get -s gmail --copy                            # Copy to clipboard
vk cp github                                      # Quick copy to clipboard
vk cp github -t 10                                # Clear the clipboard after 10 seconds

# Search passwords
vk search github                                  # Search site, username and notes
vk search --type weak                             # Find weak passwords (query is optional)
vk search --type old                              # Passwords older than 90 days

# List all passwords
vk list                                           # Basic list
vk list -f git                                    # Filter by 'git'
vk list -v                                        # Verbose with details
vk list --weak-only                               # Show only weak passwords

# Change entries
vk edit github.com -g                             # New generated password (old one goes to history)
vk edit github.com -u new-username -n "work"      # Change username and notes
vk edit github.com                                # Asks for each field
vk rename github.com GitHub
vk history github.com                             # Previous passwords (add --show to reveal)

# Delete passwords
vk delete github.com                              # Delete with confirmation
vk delete github.com -f                           # Skip the confirmation
```

Commands that take an entry name accept part of it when only one entry matches: `vk cp git` copies the password for `github.com`. `vk delete` always needs the full name.

### Staying Unlocked
```bash
eval "$(vk unlock)"                               # Unlock for this shell (prompts once)
vk unlock -t 60                                   # Lock after 60 idle minutes instead of 15
vk status                                         # Is the vault unlocked, and for how long?
vk lock                                           # End the session for every shell
```

`vk unlock` prints a line that sets `VAULTKEY_SESSION`; the `eval` runs it in your shell. Commands in that shell then work without the master password until the session has been idle for the timeout. In fish use `vk unlock | source`; in PowerShell, `vk unlock | Invoke-Expression`, which keeps the token out of your PowerShell history.

Every program you start from that shell inherits `VAULTKEY_SESSION` and can use the vault while the session lasts, so run `vk lock` before running code you don't trust.

### Scripting and Shell Completion
```bash
vk get -s github.com --json | jq -r .password     # Entry as JSON, password included
vk list --json | jq -r '.[].site'                 # All entries (no passwords)
vk audit --json > audit.json
vk generate -c 3 --json

eval "$(vk completion zsh)"                       # Add to ~/.zshrc (also: bash, fish)
```

JSON goes to stdout, and status messages to stderr. Every error exits with a non-zero status. Entry names tab-complete while a `vk unlock` session is active; without one there is nothing to complete from, because the names are encrypted too.

### Master Password and Backups
```bash
vk passwd                                         # Change the master password
vk backup                                         # Back up (asks for a backup password)
vk backup -o ~/vault.vkbak                        # Back up to a specific file
vk restore ~/vault.vkbak                          # Restore, also onto a new machine
```

When you restore onto a machine with no vault, VaultKey asks for a master password for the restored vault. When a vault exists, the restored data keeps its current master password. Backups keep the password they were made with, even after you run `vk passwd`. Read [Backup and Recovery](#-backup-and-recovery) before you rely on a backup.

> In scripts, pass the backup password on stdin with `--password-stdin` (`vk restore` also takes `-y` to skip its confirmation). The old `-p/--password` option still works but warns: a password on the command line is visible to other programs and saved in your shell history.

### Security Features
```bash
# Security audit
vk audit                                          # Basic strength audit
vk audit -v                                       # Verbose with details
vk audit -b                                       # Include breach checking
vk audit -w                                       # Show only weak passwords
vk audit -o                                       # Show only old passwords

# Check for breached passwords
vk breaches                                       # Check all passwords
vk breaches -s github.com                         # Check a specific site
vk breaches -v                                    # Verbose breach details

# Password generation
vk generate                                       # 16 characters, all types
vk generate -l 24                                 # 24 characters
vk generate --no-symbols                          # No special characters
vk generate --no-ambiguous                        # Avoid look-alikes: 0 O 1 l I | `
vk generate -c 5                                  # Generate 5 passwords
```

Breach checks send only the first 5 characters of each password's SHA-1 hash, and request padded responses so that response size reveals nothing either. If the service can't be reached, VaultKey says so instead of reporting your passwords as clean.

### Import and Export
```bash
vk import-passwords ~/passwords.csv                         # Generic CSV (default)
vk import-passwords ~/chrome.csv --format chrome
vk import-passwords ~/lastpass.csv --format lastpass
vk import-passwords ~/backup.json --format json             # VaultKey JSON export

vk export-passwords --format csv                            # Passwords hidden
vk export-passwords --format json -o export.json --include-passwords
```

- **Formats:** `csv`, `json`, `lastpass`, `bitwarden`, `1password`, `chrome`, `keepass`.
- **Generic CSV:** if the file has a header row, columns are matched by name in any order (`name`/`title`/`url`, `username`/`login`/`email`, `password`, `notes`). Without a header, the columns must be `site,username,password[,notes]`.
- **Duplicates:** several accounts for one site are all kept, as `Gmail`, `Gmail (bob)`, and so on. An import is saved in one step, and entries that already exist in your vault are skipped.
- **Exports:** files are created readable by you only (mode 0600). Passwords are left out unless you pass `--include-passwords`. Delete plaintext exports as soon as you're done with them.

### The App
```bash
vk                                                # Open the full-screen app
vk interactive --lock-after 15                    # Lock after 15 idle minutes (0 = never)
```

Entries are listed on the left with a coloured strength dot and any problems; the selected entry's details are on the right. Everything is a key away:

| Key | Action | Key | Action |
|-----|--------|-----|--------|
| `/` | Search | `n` | New entry |
| `↑` `↓` | Move through entries | `e` | Edit (rename, new password, notes) |
| `Enter` or `c` | Copy password | `d` | Delete |
| `u` | Copy username | `h` | Password history |
| `r` | Show / hide password | `g` | Password generator |
| `f` | Only entries that need attention | `i` / `x` | Import / export |
| `b` | Backup | `p` | Change master password |
| `l` | Lock | `?` | All shortcuts |

`Ctrl+P` opens the command palette, which also lets you change the colour theme. The app uses your `vk unlock` session if there is one, and goes back to the lock screen after 5 idle minutes.

## 💾 Backup and Recovery

VaultKey has no account, no server and no reset. That keeps your passwords away from everyone else, and it also means **you are the only recovery plan**.

### What can't be recovered

| If… | Then… |
|-----|-------|
| you forget the master password | **every entry is lost**. Nobody can decrypt the vault: there is no reset, recovery key or support team. |
| you forget a backup's password | that backup can't be opened |
| the vault file is deleted or corrupted, the disk fails, or the computer is lost | everything since your last backup is lost |
| you change the master password | old backups **still open with the old password**. If it may be known to someone, make a new backup and delete the old ones. `vk passwd` re-encrypts the copies `vk restore` kept, and lists any other old copies beside the vault and offers to delete them. |
| you restore an older backup | entries added or changed since that backup are replaced. VaultKey keeps your vault as it was before as `<vault>.before-restore-<date>`. |
| you run `vk init` when a vault exists | the old vault is renamed `<vault>.replaced-<date>`, not deleted |

### Making backups

```bash
vk backup -o ~/vaultkey-backup.vkbak     # one encrypted file with every entry, its history and notes
```

- **Keep the master password somewhere safe outside the computer**, such as written down at home. A backup is useless without it, or without the backup's own password.
- **Copy backups off the computer**: another drive, a USB stick, or cloud storage. The file is encrypted, so it's safe to store in the cloud, as long as your master password is strong.
- **Back up after important changes**, and at least monthly. VaultKey reminds you (in `vk add`, `vk audit` and the app's top bar) if the vault has never been backed up, or not for 30 days.
- **Keep a few older backups too**, in case the newest one has a problem.
- **The vault file is also a backup**: a copy of `~/.vaultkey/passwords.encrypted` opens with your master password anywhere.
- **Exports aren't backups.** `--include-passwords` exports are unencrypted, so delete them once you've used them.

### Check that a backup restores

Do this once after your first backup, and after changing your setup. It restores into a throwaway vault and leaves your real one alone:

```bash
VAULTKEY_VAULT=/tmp/restore-test.vault vk restore ~/vaultkey-backup.vkbak   # asks for the backup password, then a master password for the test vault
VAULTKEY_VAULT=/tmp/restore-test.vault vk list                              # your entries should be there
rm /tmp/restore-test.vault
```

### Restoring

- **On a new computer**: install VaultKey and run `vk restore <file>`. You'll be asked for the backup password, then a master password for the restored vault.
- **Over an existing vault**: `vk restore <file>` asks for confirmation and your current master password, replaces the contents, and keeps the previous vault as `<vault>.before-restore-<date>`.

## 📂 Where Your Data Lives

| What | Location |
|------|----------|
| Vault | `~/.vaultkey/passwords.encrypted` |
| Custom vault | Set `VAULTKEY_VAULT=/path/to/vault` |
| Backups | Where you choose with `-o`; by default `vaultkey_backup_<timestamp>.vkbak` in the current directory |
| Session | `~/.vaultkey/passwords.encrypted.session` while `vk unlock` is active. It holds only the address of the session agent, nothing secret |
| Replaced vaults | `~/.vaultkey/passwords.encrypted.replaced-<date>` after `vk init`, and `.before-restore-<date>` after `vk restore`. Encrypted; delete them once you don't need them. |
| Lock file | `~/.vaultkey/passwords.encrypted.lock`: empty. It stops two VaultKeys (the app and a `vk` command, say) from saving at the same moment. |

The vault is a single file. Copying it, together with your master password, is enough to open it anywhere.

On Windows, `~` is your user folder (`C:\Users\<you>`), and the files get their permissions from the folder they're in, not from Unix modes. Your user folder is private to you by default; if you keep the vault or exports elsewhere, check who can read that folder.

## 🔒 Security Overview

What VaultKey protects against, and what it doesn't, is in the **[threat model](THREAT_MODEL.md)**. To report a vulnerability, see **[SECURITY.md](SECURITY.md)**.

- **Key derivation**: Argon2id with 3 iterations, 64 MB of memory and 4 lanes, and a random 32-byte salt per vault
- **Encryption**: AES-256-GCM with a fresh random nonce on every save
- **Self-describing header**: the KDF settings and salt are stored in the vault and authenticated with the ciphertext, so changing them is detected. Absurd settings in a crafted file are rejected before any work is done.
- **Nothing to check guesses against**: the only way to test a master password is to run Argon2id and attempt decryption
- **Atomic, private files**: the vault and backups are written to a temporary file with mode 0600, flushed to disk, and renamed into place
- **Safe with several VaultKeys open**: each save takes a lock and starts from the latest saved vault, so the app and `vk` commands running at the same time don't overwrite each other's changes
- **Clipboard**: clearing is handed to a small background process, which receives only a keyed fingerprint of the password, never the password itself. On macOS and Windows, copied passwords are marked as secret, so clipboard history (Win+V), clipboard managers and syncing to your other devices skip them. On Linux, clipboard managers may still keep a copy.
- **Safe output**: control characters in entry names, usernames and notes are shown as `�`, so an imported file can't send escape sequences to your terminal
- **Private exports**: export files are created owner-only (0600), replacing any existing file or symlink rather than writing through it, and never include old passwords
- **Sessions**: `vk unlock` hands the vault key to a background agent that keeps it in memory only; nothing secret is written to disk. Commands get the key from the agent by proving they know the token in your shell's environment, without sending it. When the session ends (after the idle timeout, on `vk lock`, on `vk passwd`, or at restart) the agent exits and the key is gone.
- **Lockout**: in the app, 5 wrong passwords lock you out for 5 minutes. Single `vk` commands don't count failures across runs: a lockout counter on disk could simply be deleted by anyone able to run `vk` as you, and offline guessing is limited by the cost of Argon2id either way.

### File format

```
VAULTKEY_V3:  |  header length (2 bytes)  |  header (JSON: kdf, kdf_params, salt, cipher)  |  nonce (12 bytes)  |  ciphertext + tag
```

Backups and encrypted exports use the same envelope.

## ⬆️ Upgrading from 1.0.x

- **Vaults** created by VaultKey 1.0.x are converted to the new format the first time you unlock them. After that, `salt.bin` is no longer needed.
- **Backups** (`.vkbak` with a `.salt` file next to them) and **encrypted exports** from 1.0.x can still be restored and imported.
- **Change your master password** with `vk passwd` after upgrading if old copies of your vault file might exist, for example in Time Machine, a synced folder or an old backup. Those copies still contain the 1.0.x check value that allows fast offline guessing.
- If `salt.bin` is missing for a 1.0.x vault, VaultKey tells you which file it needs, instead of reporting a wrong password.

## 📚 Command Reference

### Core Commands
| Command | Description |
|---------|-------------|
| `vk init` | Create a new password vault (an existing one is renamed, not deleted) |
| `vk add` | Add a new password entry |
| `vk get` | Retrieve a password by site name |
| `vk list` | Display all stored passwords |
| `vk search` | Search by site, username or notes, optionally filtered by type |
| `vk cp` | Copy a password to the clipboard without showing it |
| `vk edit` | Change an entry's username, password or notes |
| `vk rename` | Rename an entry |
| `vk history` | Show an entry's previous passwords |
| `vk delete` | Remove a password entry |
| `vk passwd` | Change the master password |

### Session and Shell
| Command | Description |
|---------|-------------|
| `vk unlock` | Stay unlocked in this shell (`eval "$(vk unlock)"`) |
| `vk lock` | End the session |
| `vk status` | Show the vault location and session state |
| `vk completion` | Print a bash, zsh or fish completion script |

### Security Commands
| Command | Description |
|---------|-------------|
| `vk audit` | Security audit: strength, age, reuse, optional breach check |
| `vk breaches` | Check passwords against the breach database |
| `vk generate` | Generate secure passwords without saving them |

### Data Management
| Command | Description |
|---------|-------------|
| `vk import-passwords` | Import from other password managers |
| `vk export-passwords` | Export passwords to a file |
| `vk backup` | Create an encrypted backup file |
| `vk restore` | Restore the vault from a backup |
| `vk` / `vk interactive` | Open the full-screen app |
| `vk version` | Show version information |

## 🐍 Python API

```python
from vaultkey import PasswordManager, generate_password
from vaultkey.errors import VaultError

# Uses ~/.vaultkey/passwords.encrypted (or $VAULTKEY_VAULT) by default
pm = PasswordManager()

if not pm.unlock("your-master-password"):
    raise SystemExit("Wrong master password")

# Add a password
pm.add_password("github.com", "username", "password123")

# Generate and store a secure password
pm.add_password("example.com", "user@example.com", generate_password(length=20))

# Retrieve a password
creds = pm.get_password("github.com")
print(f"Username: {creds['username']}")

# Back up and change the master password
pm.create_secure_backup("backup-password", "vault.vkbak")
pm.change_master_password("your-master-password", "new-master-password")
```

`unlock()` returns `False` for a wrong password. Other problems raise subclasses of `vaultkey.errors.VaultError`:

- `LockoutError`
- `VaultNotFoundError`
- `VaultFormatError`
- `DecryptionError`
- `VaultLockedError`

## 📁 Project Structure

```
vaultkey/
├── vaultkey/
│   ├── __init__.py
│   ├── __main__.py        # python -m vaultkey
│   ├── cli.py             # Command-line interface
│   ├── app.py             # Full-screen app (Textual)
│   ├── ui.py              # Shared terminal output (tables, colours, JSON)
│   ├── session.py         # vk unlock / vk lock sessions (in-memory agent)
│   ├── manager.py         # Vault operations, migration, backup/restore
│   ├── crypto.py          # Argon2id + AES-256-GCM envelope, 1.0.x decryption
│   ├── storage.py         # Atomic, versioned file storage
│   ├── clipboard.py       # Copy with auto-clear via a background helper
│   ├── helpers.py         # Starts the detached helper processes
│   ├── errors.py          # Exception types
│   ├── generator.py       # Password generation
│   ├── strength.py        # Password strength analysis
│   ├── breach.py          # Breach detection with HIBP
│   └── portability.py     # Import/export
├── tests/                 # pytest suite
├── scripts/               # Download statistics
├── .github/workflows/     # Tests, executable builds, release packages, daily stats
├── pyproject.toml
├── requirements.txt
└── README.md
```

## 🛠️ Development

### Running Tests

```bash
pip install -e ".[dev]"
pytest
```

Tests run with low Argon2 settings so they finish in seconds. CI runs them on Ubuntu, macOS and Windows with Python 3.11, 3.13 and 3.14.

### Download Statistics

Homebrew's analytics don't cover third-party taps, so GitHub release downloads stand in for installs: bottles on [homebrew-vaultkey](https://github.com/dhruvkulkarni02/homebrew-vaultkey/releases) (Apple Silicon and Linux) and the sdist, wheel and executables here (the sdist also counts Intel Homebrew builds). To print the current totals per repository (the traffic rows need push access to both repositories):

```bash
scripts/download-stats.sh | awk -F, '{sum[$2" "$3] += $5} END {for (k in sum) print k, sum[k]}' | sort
```

The [Download Stats](.github/workflows/stats.yml) workflow records the download counts daily in `stats/downloads.csv` on the [`stats`](https://github.com/dhruvkulkarni02/vaultkey/tree/stats) branch. It uses only the workflow's own short-lived token, so no secret is stored. That token can't read clone and view counts, which GitHub keeps for only 14 days, so run the script above yourself to see those.

### Contributing

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Add tests for your change and make sure `pytest` passes
4. Commit your changes (`git commit -m 'Add amazing feature'`)
5. Push to the branch (`git push origin feature/amazing-feature`)
6. Open a Pull Request

### Security Vulnerabilities

If you discover a security vulnerability, please report it privately through a GitHub security advisory (see [SECURITY.md](SECURITY.md)) instead of opening a public issue.

## 🗺️ Roadmap

### Completed ✅
- [x] Argon2id key derivation with 64 MB memory cost
- [x] Authenticated AES-256-GCM encryption with a self-describing vault header
- [x] Automatic migration of 1.0.x vaults
- [x] Crash-safe, atomic vault writes
- [x] Self-contained backups and restore onto a new machine
- [x] Master password change (`vk passwd`)
- [x] Clipboard auto-clear that outlives the command
- [x] Password generation, strength analysis and breach detection
- [x] Import/export (CSV, JSON, LastPass, Bitwarden, 1Password, Chrome, KeePass)
- [x] Full-screen app with search, shortcuts, import/export and auto-lock
- [x] Session unlock (`vk unlock` / `vk lock`)
- [x] `vk edit`, `vk rename` and `vk history`
- [x] JSON output and shell completion
- [x] Test suite with cross-platform CI

### Planned 📋
- [ ] Automatic rolling backups
- [ ] TOTP (2FA) codes
- [ ] Passphrases from a full diceware word list
- [ ] File locking against concurrent writers
- [ ] Desktop GUI and browser extension

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## 🙏 Acknowledgments

- [cryptography](https://cryptography.io/) - Encryption library
- [argon2-cffi](https://argon2-cffi.readthedocs.io/) - Argon2 key derivation
- [HaveIBeenPwned](https://haveibeenpwned.com/) - Breach detection API
- [Click](https://click.palletsprojects.com/) - CLI framework
- [Rich](https://github.com/Textualize/rich) - Terminal formatting
- [Textual](https://github.com/Textualize/textual) - Full-screen terminal app

---

**⚠️ Security Notice**: VaultKey has not had an independent security audit. For mission-critical use, consider an established, audited password manager.

**🔑 Remember**: Use a strong master password and never share it with anyone. It cannot be recovered if you forget it.
