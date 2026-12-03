# VaultKey

[![Latest release](https://img.shields.io/github/v/release/dhruvkulkarni02/vaultkey)](https://github.com/dhruvkulkarni02/vaultkey/releases/latest)
[![Tests](https://github.com/dhruvkulkarni02/vaultkey/actions/workflows/tests.yml/badge.svg)](https://github.com/dhruvkulkarni02/vaultkey/actions/workflows/tests.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)

A local, offline password manager for the terminal. VaultKey stores every entry in one file encrypted with AES-256-GCM under an Argon2id-derived key. There is no account and no server, and nothing leaves your machine except optional k-anonymity breach lookups.

![VaultKey demo: unlocking the vault, browsing entries, filtering problem passwords, generating a password and running an audit](assets/demo.gif)

<sub>Recorded against a throwaway demo vault with fake entries.</sub>

> [!WARNING]
> **There is no password reset.** If you forget your master password, or lose the vault without a backup, the data cannot be recovered by anyone. Keep the master password somewhere safe and run `vk backup` regularly. See [Backup and recovery](#backup-and-recovery).

## Contents

- [Why VaultKey](#why-vaultkey)
- [Installation](#installation)
- [Quick start](#quick-start)
- [Usage](#usage)
- [Backup and recovery](#backup-and-recovery)
- [Security design](#security-design)
- [Files and locations](#files-and-locations)
- [Command reference](#command-reference)
- [Python API](#python-api)
- [Development](#development)

## Why VaultKey

VaultKey is for people who work in a terminal and want their passwords in a single encrypted file they control. It has a scriptable CLI (`vk get`, `vk cp`, `--json` output) and a full-screen terminal app (`vk`) for browsing and editing.

| | VaultKey | [pass](https://www.passwordstore.org/) / [gopass](https://www.gopass.pw/) | [KeePassXC](https://keepassxc.org/) | [Bitwarden](https://bitwarden.com/) |
|---|---|---|---|---|
| Storage | One encrypted file | One GPG file per entry | One KDBX file | Hosted server |
| Entry names encrypted | Yes | No (file names) | Yes | Yes |
| Setup | Master password only | GPG keys | Master password | Account |
| Interface | CLI and terminal app | CLI | Desktop app and CLI | Apps, browser, CLI |
| Sync and mobile | Bring your own sync | Git | Many third-party apps | Built in |

Pick KeePassXC or Bitwarden if you need phone access, browser autofill or an independently audited product. Pick VaultKey if you want a small, terminal-first tool with a documented [threat model](THREAT_MODEL.md).

**Highlights**

- AES-256-GCM with a 256-bit key from Argon2id (64 MB, 3 iterations); tampering with the vault is detected
- Crash-safe atomic saves, and file locking so the app and CLI can run at the same time
- Single-file encrypted backups with their own password
- Clipboard copies that clear themselves and stay out of clipboard history on macOS and Windows
- Strength, reuse and age audits, plus breach checks against Have I Been Pwned
- Import from and export to CSV, JSON, LastPass, Bitwarden, 1Password, Chrome/Edge and KeePass
- Unlock once per shell session with `vk unlock`; `--json` output and shell completion for scripting

## Installation

VaultKey needs Python 3.11 or newer, except for the standalone executables.

**Homebrew (macOS and Linux)**

```bash
brew install dhruvkulkarni02/vaultkey/vaultkey
```

Apple Silicon and Linux get a prebuilt package. Intel Macs build from source, which is slow; use pip there.

**pip (any platform)**

```bash
pip install "vaultkey-cli @ https://github.com/dhruvkulkarni02/vaultkey/releases/download/v2.2.3/vaultkey_cli-2.2.3-py3-none-any.whl"
```

To install the latest source instead, use `pip install git+https://github.com/dhruvkulkarni02/vaultkey.git`. Both work with [pipx](https://pipx.pypa.io/) too, and install the `vk` and `vaultkey` commands.

> [!NOTE]
> VaultKey is not on PyPI. The `vaultkey` package there is an unrelated project.

**Standalone executables (Windows, Apple Silicon Mac)**

Download `VaultKey-Windows.zip` or `VaultKey-Mac.zip` from the [latest release](https://github.com/dhruvkulkarni02/vaultkey/releases/latest) and [verify it](#verifying-a-download) before running it. The executables are not code-signed:

- **Windows:** run `VaultKey.bat`. If SmartScreen warns you, choose **More info → Run anyway**.
- **macOS:** right-click `VaultKey.command` and choose **Open**, or clear the quarantine flag with `xattr -dr com.apple.quarantine ~/Downloads/VaultKey-Mac`.

### Verifying a download

Releases since 2.2.1 ship `SHA256SUMS.txt` and signed build provenance. From the download folder:

```bash
shasum -a 256 -c SHA256SUMS.txt --ignore-missing
gh attestation verify VaultKey-Mac.zip --repo dhruvkulkarni02/vaultkey   # confirms it was built by this repo's release workflow
```

Homebrew verifies checksums itself.

## Quick start

```bash
vk init                                         # create a vault
vk add -s github.com -u you@example.com -g      # add an entry with a generated password
vk cp github                                    # copy it; the clipboard clears after 30 s
eval "$(vk unlock)"                             # stay unlocked in this shell
vk                                              # open the full-screen app
vk backup -o ~/vaultkey-backup.vkbak            # back up, then copy the file off this machine
```

## Usage

### Entries

```bash
vk add -s gmail.com -u you@gmail.com            # prompt for the password
vk get -s github --show                         # print the password
vk get -s github --copy                         # copy instead of printing
vk cp github -t 10                              # copy, clear after 10 s
vk list -f git -v                               # filtered, with details
vk search --type weak                           # also: old (over 90 days)
vk edit github.com -g                           # new password; the old one goes to history
vk edit github.com -u new-name -n "work"        # change username and notes
vk rename github.com GitHub
vk history github.com --show
vk delete github.com
```

Commands that take an entry name accept a unique prefix, so `vk cp git` copies `github.com`. `vk delete` requires the full name.

### Sessions

```bash
eval "$(vk unlock)"                             # fish: vk unlock | source
                                                # PowerShell: vk unlock | Invoke-Expression
vk unlock -t 60                                 # idle timeout in minutes (default 15)
vk status
vk lock
```

`vk unlock` sets `VAULTKEY_SESSION` in your shell. Any program started from that shell inherits it and can read the vault until the session ends, so run `vk lock` before running untrusted code.

### Scripting

```bash
vk get -s github.com --json | jq -r .password
vk list --json | jq -r '.[].site'               # no passwords
vk audit --json > audit.json
eval "$(vk completion zsh)"                     # also bash and fish
```

JSON goes to stdout and messages to stderr. Errors exit non-zero. Entry names tab-complete only while a session is active, because they are encrypted on disk.

### Audits, breach checks and the generator

```bash
vk audit -v                                     # strength, reuse and age
vk audit -b                                     # include breach checks
vk breaches -s github.com
vk generate -l 24 --no-ambiguous -c 5
```

Breach checks send only the first five characters of each password's SHA-1 hash and request padded responses. If the service cannot be reached, VaultKey reports an error rather than a clean result.

### Import and export

```bash
vk import-passwords ~/chrome.csv --format chrome
vk export-passwords --format json -o export.json --include-passwords
```

Formats: `csv`, `json`, `lastpass`, `bitwarden`, `1password`, `chrome`, `keepass`. Generic CSV columns are matched by header name; without a header the order must be `site,username,password[,notes]`. Multiple accounts for one site are kept as separate entries, and entries already in the vault are skipped. Exports are created with mode 0600 and omit passwords unless you pass `--include-passwords`. Delete plaintext exports when you are done with them.

### Terminal app

Run `vk` (or `vk interactive --lock-after 15`). Entries are on the left with a strength indicator; details are on the right.

| Key | Action | Key | Action |
|-----|--------|-----|--------|
| `/` | Search | `n` | New entry |
| `↑` `↓` | Move | `e` | Edit |
| `Enter` / `c` | Copy password | `d` | Delete |
| `u` | Copy username | `h` | Password history |
| `r` | Show or hide password | `g` | Generator |
| `f` | Show entries that need attention | `i` / `x` | Import / export |
| `b` | Backup | `p` | Change master password |
| `l` | Lock | `?` | All shortcuts |

`Ctrl+P` opens the command palette, including theme selection. The app reuses an active `vk unlock` session and locks after 5 idle minutes.

## Backup and recovery

VaultKey has no recovery mechanism. You are responsible for keeping the master password and a recent backup.

```bash
vk backup -o ~/vaultkey-backup.vkbak            # one encrypted file: entries, history and notes
vk restore ~/vaultkey-backup.vkbak              # works on a new machine too
```

| Situation | Result |
|-----------|--------|
| Master password forgotten | All entries are lost. |
| Backup password forgotten | That backup cannot be opened. |
| Vault file or disk lost | Changes since the last backup are lost. |
| Master password changed | Older backups still open with the old password. Make a new backup and delete the old ones. `vk passwd` re-encrypts the copies kept by `vk restore` and offers to delete other old copies. |
| Older backup restored | Newer changes are replaced. The previous vault is kept as `<vault>.before-restore-<date>`. |
| `vk init` run over an existing vault | The old vault is renamed `<vault>.replaced-<date>`, not deleted. |

Recommendations:

- Store the master password somewhere off the computer.
- Keep backups on another device or in cloud storage, and keep a few older ones. The file is encrypted.
- Back up after important changes and at least monthly. VaultKey reminds you after 30 days.
- Exports made with `--include-passwords` are plaintext and are not backups.

Test a backup without touching your real vault:

```bash
VAULTKEY_VAULT=/tmp/restore-test.vault vk restore ~/vaultkey-backup.vkbak
VAULTKEY_VAULT=/tmp/restore-test.vault vk list
rm /tmp/restore-test.vault
```

In scripts, pass backup passwords with `--password-stdin`; `vk restore -y` skips confirmation. The `-p/--password` option still works but prints a warning, because command-line arguments are visible to other processes and saved in shell history.

## Security design

The full analysis, including what VaultKey does not protect against, is in [THREAT_MODEL.md](THREAT_MODEL.md). Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md). VaultKey has not had an independent security audit.

- **Key derivation:** Argon2id, 3 iterations, 64 MB, 4 lanes, random 32-byte salt per vault.
- **Encryption:** AES-256-GCM with a fresh random nonce on every save.
- **Authenticated header:** KDF parameters and salt are stored in the vault and bound to the ciphertext. Out-of-range parameters in a crafted file are rejected before any work is done.
- **No verifier:** the only way to test a master password is to run Argon2id and attempt decryption.
- **Atomic, private writes:** files are written to a 0600 temporary file, flushed and renamed into place. Saves take a lock and merge from the latest vault on disk.
- **Clipboard:** a background helper clears the clipboard and receives only a keyed fingerprint of the password. On macOS and Windows copies are marked as secret so clipboard history and sync skip them; Linux clipboard managers may keep a copy.
- **Sessions:** `vk unlock` holds the key in a background agent's memory only. Commands prove knowledge of the session token without sending it. The key is discarded on timeout, `vk lock`, `vk passwd` or restart.
- **Output sanitising:** control characters in entry fields are replaced, so imported data cannot inject terminal escape sequences.
- **Lockout:** the app locks for 5 minutes after 5 wrong passwords. Single CLI commands do not keep an on-disk counter, since anyone running as you could delete it; Argon2id cost limits offline guessing either way.

Vault format (also used for backups and encrypted exports):

```
VAULTKEY_V3: | header length (2 bytes) | header (JSON: kdf, kdf_params, salt, cipher) | nonce (12 bytes) | ciphertext + tag
```

## Files and locations

| File | Location |
|------|----------|
| Vault | `~/.vaultkey/passwords.encrypted`, or `$VAULTKEY_VAULT` |
| Session pointer | `<vault>.session` while unlocked; contains only the agent's address |
| Lock file | `<vault>.lock`; empty, prevents simultaneous saves |
| Replaced vaults | `<vault>.replaced-<date>` and `<vault>.before-restore-<date>`; encrypted |
| Backups | The path given with `-o`, otherwise `vaultkey_backup_<timestamp>.vkbak` in the current directory |

On Windows, `~` is `C:\Users\<you>` and permissions come from the containing folder rather than Unix modes.

**Multiple computers.** VaultKey has no built-in sync. You can keep the vault in a synced folder (Syncthing, Dropbox, iCloud Drive, OneDrive) and point `VAULTKEY_VAULT` at it. Locking only works within one machine, so avoid editing on two computers before they sync. Old file versions kept by sync services still open with the master password they had at the time.

**Upgrading from 1.0.x.** Vaults are converted to the current format on first unlock, after which `salt.bin` is no longer needed. 1.0.x backups and encrypted exports can still be restored. If old copies of a 1.0.x vault may exist (Time Machine, synced folders), run `vk passwd`: the old format allowed fast offline guessing.

## Command reference

| Command | Description |
|---------|-------------|
| `vk init` | Create a vault |
| `vk add` / `get` / `cp` / `list` / `search` | Add, read, copy, list and search entries |
| `vk edit` / `rename` / `history` / `delete` | Change entries and view previous passwords |
| `vk passwd` | Change the master password |
| `vk unlock` / `lock` / `status` | Manage shell sessions |
| `vk audit` / `breaches` / `generate` | Audit, breach-check and generate passwords |
| `vk import-passwords` / `export-passwords` | Move data in and out |
| `vk backup` / `restore` | Encrypted backups |
| `vk completion` | Print a bash, zsh or fish completion script |
| `vk`, `vk interactive` | Open the terminal app |
| `vk version` | Show the version |

Run `vk <command> --help` for options.

## Python API

```python
from vaultkey import PasswordManager, generate_password

pm = PasswordManager()                          # ~/.vaultkey/passwords.encrypted or $VAULTKEY_VAULT
if not pm.unlock("master-password"):
    raise SystemExit("Wrong master password")

pm.add_password("example.com", "user@example.com", generate_password(length=20))
creds = pm.get_password("example.com")

pm.create_secure_backup("backup-password", "vault.vkbak")
pm.change_master_password("master-password", "new-master-password")
```

`unlock()` returns `False` for a wrong password. Other failures raise subclasses of `vaultkey.errors.VaultError`: `LockoutError`, `VaultNotFoundError`, `VaultFormatError`, `DecryptionError` and `VaultLockedError`.

## Development

```bash
pip install -e ".[dev]"
pytest
```

Tests use reduced Argon2 parameters and finish in seconds. CI runs them on Ubuntu, macOS and Windows with Python 3.11, 3.13 and 3.14. `python scripts/screenshots.py` regenerates the images in `assets/screenshots/` from a throwaway demo vault.

```
vaultkey/
├── cli.py           # command-line interface
├── app.py           # terminal app (Textual)
├── manager.py       # vault operations, migration, backup and restore
├── crypto.py        # Argon2id + AES-256-GCM envelope
├── storage.py       # atomic, locked file storage
├── session.py       # in-memory unlock agent
├── clipboard.py     # copy with auto-clear
├── breach.py        # Have I Been Pwned lookups
├── portability.py   # import and export
└── ...              # generator, strength, ui, errors, helpers
```

Release download counts are recorded daily on the [`stats`](https://github.com/dhruvkulkarni02/vaultkey/tree/stats) branch by [a workflow](.github/workflows/stats.yml); `scripts/download-stats.sh` prints current totals.

**Contributing.** Open an issue to discuss larger changes first. Pull requests should include tests and pass `pytest`. Report security issues privately through a GitHub security advisory, not a public issue.

**Roadmap.** Automatic rolling backups, TOTP codes, diceware passphrases, and a desktop GUI with a browser extension. Release history is in the [changelog](CHANGELOG.md).

## License

[MIT](LICENSE). Built on [cryptography](https://cryptography.io/), [argon2-cffi](https://argon2-cffi.readthedocs.io/), [Click](https://click.palletsprojects.com/), [Rich](https://github.com/Textualize/rich) and [Textual](https://github.com/Textualize/textual). Breach data from [Have I Been Pwned](https://haveibeenpwned.com/).
