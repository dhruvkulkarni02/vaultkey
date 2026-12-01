# Changelog

Security fixes are also listed, with what each one protected against, in [SECURITY.md](SECURITY.md#security-fixes).

## 2.2.3: safe with several VaultKeys open

- **No more lost changes** when the app and a `vk` command (or two apps) save at the same time. Each save holds `<vault>.lock` and starts from the latest saved vault; the app shows changes saved elsewhere within a few seconds.
- **No vault re-saved under an old master password**: if the master password was changed in another VaultKey, the others refuse to save and ask you to unlock again.
- **Old copies follow a password change**: `vk passwd` and the app re-encrypt the copies `vk restore` keeps, and `vk passwd` lists other old copies beside the vault and offers to delete them.
- **Windows** is covered in the [threat model](THREAT_MODEL.md#6-windows), and saves retry briefly when another program has the vault open.
- **Python 3.11 or newer** is required: 3.9 and 3.10 no longer get security fixes. The standalone executables are built with Python 3.13.
- **No stored CI secrets**: the download-stats workflow no longer uses a personal access token.

## 2.2.2: security hardening, backups you can count on

- **Backup reminders**: VaultKey remembers when you last ran `vk backup`, and `vk add`, `vk audit` and the app's top bar remind you if you never have, or not for 30 days.
- **Safer restores**: `vk restore` keeps your vault as it was as `<vault>.before-restore-<date>`.
- **Clear warnings** that a forgotten master password can't be recovered, and that old backups keep the old password after `vk passwd`. See [Backup and Recovery](README.md#-backup-and-recovery).
- **Copied passwords stay out of clipboard history** and cross-device sync on macOS and Windows.
- **Imported entries can't send escape sequences** to your terminal.
- **Exports are always private** (0600, never written through an existing file or symlink) and leave out old passwords.
- **`--password-stdin`** for `vk backup` and `vk restore` in scripts; `-p/--password` now warns.
- **[Threat model](THREAT_MODEL.md)** and a rewritten **[security policy](SECURITY.md)**.

## 2.2.1: security fixes

- **Sessions keep the key in memory only**: `vk unlock` now hands the vault key to a background agent instead of writing it to disk. If you used `vk unlock` with 2.2.0, run `vk lock` once to remove the old session file.
- **`vk init` no longer deletes an existing vault** before the new one is created; the old vault is renamed aside.
- **The clipboard helper ignores the current directory**, so a stray `pyperclip.py` or `click.py` where you run `vk cp` can't run code.
- **Release downloads come with `SHA256SUMS.txt` and signed build provenance** (see [Verifying a download](README.md#verifying-a-download)).

## 2.2: a full-screen app

- **Run `vk` on its own** to open a full-screen terminal app: entries on the left, details on the right, a live search box, and one-key shortcuts for everything.
- **Everything in one place**: add, edit, rename, delete, password history, generator, **import and export**, backups and changing the master password, all as dialogs.
- **See what needs fixing**: weak, reused and old passwords are flagged in the list, and `f` shows only those.
- **Locks itself** after 5 idle minutes (`vk interactive --lock-after N` to change).

## 2.1: a friendlier interface

- **Redesigned interactive mode**: arrow-key menus, type-to-filter search, an entry screen with copy, edit, history, rename and delete, and a security check that covers every entry.
- **Stay unlocked**: `eval "$(vk unlock)"` keeps the vault open for your shell session until it has been idle for 15 minutes, or until `vk lock`.
- **New commands**: `vk edit`, `vk rename` and `vk history`, plus `vk status` and `vk completion` for shell tab-completion of entry names.
- **Scriptable output**: `--json` on `get`, `list`, `search`, `audit` and `generate`; status messages go to stderr so the JSON can be piped.
- **Clearer output everywhere**: consistent colours and symbols, readable tables, and non-zero exit codes on every error.

## 2.0: security and reliability overhaul

- **New vault format**: AES-256-GCM encryption with an Argon2id key. The salt and KDF settings live in the vault file's header, so there is no separate `salt.bin` to lose.
- **Fast offline guessing removed**: the old format stored a check value derived from a plain SHA-256 of the master password. Anyone with a copy of the vault could test guesses at SHA-256 speed and skip Argon2. That value is gone.
- **Automatic migration**: older vaults are converted the first time you unlock them. See [Upgrading from 1.0.x](README.md#-upgrading-from-10x).
- **Crash-safe saves**: the vault is written to a temporary file and then swapped in. A crash or full disk can no longer corrupt it.
- **Self-contained backups**: `vk backup` writes one file that is all you need, and `vk restore` now works on a new machine with no vault yet.
- **Clipboard auto-clear that works**: `vk cp` and `vk get --copy` now clear the clipboard after the timeout, even though the command has already exited.
- **New `vk passwd` command** to change the master password, also available from interactive mode.
- **Smarter imports**: CSV columns are matched by header name, and several accounts for the same site are all kept.
- **Honest breach checks**: network errors are reported as errors, not as "no breaches found".
- **Test suite and CI**: 100+ tests run on Linux, macOS and Windows.
