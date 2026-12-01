# Security Policy

VaultKey is a password manager, so security problems in it matter. Thank you for helping keep it safe.

- **What VaultKey protects against, and what it doesn't:** [THREAT_MODEL.md](THREAT_MODEL.md)
- **Backing up, and what can't be recovered:** [README: Backup and Recovery](README.md#-backup-and-recovery)

## Supported Versions

| Version | Supported |
|---------|-----------|
| 2.2.x   | ✅ Security fixes |
| 2.0 – 2.1 | ❌ Upgrade to 2.2.x, which fixes the issues listed under [Security Fixes](#security-fixes) |
| 1.0.x   | ❌ Upgrade to 2.x: the 1.0.x vault format allows fast offline guessing of the master password |

Upgrade with `brew upgrade vaultkey`, or reinstall with pip from the [latest release](https://github.com/dhruvkulkarni02/vaultkey/releases/latest). VaultKey needs Python 3.11 or newer: older versions no longer get security fixes from Python itself.

## Reporting a Vulnerability

**Please report vulnerabilities privately, not in a public issue.** Use [Report a vulnerability](https://github.com/dhruvkulkarni02/vaultkey/security/advisories/new) in this repository's **Security** tab, which opens a private GitHub security advisory.

Please include:

- the VaultKey version (`vk --version`), your OS, and how you installed it
- what an attacker can do, and what they need first (a copy of the vault file, an account on the same computer, a crafted file you open, …)
- steps or a proof of concept to reproduce it

Never include your real vault, master password or other passwords. Reproduce with a throwaway vault: `VAULTKEY_VAULT=/tmp/test.vault vk init`.

What happens next:

- You'll get a reply within a week.
- The fix is developed in the private advisory, and you're welcome to review it.
- A release ships the fix, and the advisory is published with credit to you, unless you'd rather not be named.

Please give us a chance to release a fix before you disclose the issue publicly.

### In scope

Anything that breaks a protection described in [THREAT_MODEL.md](THREAT_MODEL.md), for example:

- reading or changing a vault, backup or encrypted export without its password
- guessing a master password faster than a full Argon2id derivation per guess
- secrets written to disk, logs, the network or another user's view when the documentation says they aren't
- a crafted vault, backup, export or import file that runs code, escapes to the terminal, or hangs VaultKey beyond the documented limits
- using a session after it has ended, or without its token
- tampering with releases, the Homebrew tap or CI

### Out of scope

The threat model lists these as not protected:

- malware or anyone else running code as your user
- weak master passwords
- someone using a computer you left unlocked while a session or the app was open
- no recovery after a forgotten master password (this is deliberate)

## Using VaultKey Safely

- **Choose a strong master password:** four or more random words. It cannot be reset or recovered.
- **Back up, off this computer:** run `vk backup` and keep the file on another device or in cloud storage. Check that you can restore it. See [Backup and Recovery](README.md#-backup-and-recovery).
- **Lock sessions** with `vk lock` when you're done, and always before running code you don't trust: programs started from that shell can use the session.
- **Treat plaintext exports as passwords:** delete `--include-passwords` exports as soon as you've used them.
- **Turn on full-disk encryption** (FileVault, BitLocker, LUKS), so a lost laptop doesn't also hand over a copy of the vault to guess against.
- **On Windows, keep the vault and exports in your user folder** (the default), not in a folder other users can read, and keep plaintext exports out of OneDrive. Use `vk unlock | Invoke-Expression` so the session token stays out of your PowerShell history.
- **Verify downloads** of the standalone executables, as described in the README under [Verifying a download](README.md#verifying-a-download).
- **After upgrading from 1.0.x**, change your master password with `vk passwd` if old copies of the vault may exist.

## Security Design

The details, and the reasoning behind them, are in [THREAT_MODEL.md](THREAT_MODEL.md). In brief:

- **Key derivation:** Argon2id (3 passes, 64 MiB, 4 lanes) with a random 32-byte salt per vault, backup and export. The parameters and salt are stored in the file header. Parameters read from a file are capped at 1 GiB, 16 passes and 16 lanes.
- **Encryption:** AES-256-GCM with a random 96-bit nonce per write. The header is authenticated as associated data.
- **Storage:** atomic writes (a 0600 temporary file, fsync, then rename). Each save holds a lock and starts from the latest saved vault, so the app and `vk` commands running at once don't lose each other's changes. Exports replace their target rather than writing through existing files or symlinks, and never contain old passwords.
- **Changing the master password** re-encrypts the copies `vk restore` keeps, and `vk passwd` offers to delete other old copies beside the vault.
- **Sessions (`vk unlock`):** the vault key is held in memory by a background agent, never written to disk. Clients authenticate with an HMAC challenge-response keyed by a 256-bit token from `VAULTKEY_SESSION`; the token is never sent. The agent exits on idle timeout, `vk lock`, `vk passwd` or restart.
- **Clipboard:** cleared after 30 s by a detached helper that only gets a keyed fingerprint of the password. On macOS and Windows, copies are marked to stay out of clipboard history, clipboard managers and cross-device sync.
- **Breach checks:** only the first 5 hex characters of a password's SHA-1 go to the HaveIBeenPwned range API, with response padding. This is VaultKey's only network access, and only when you ask for it.
- **Output:** control characters and bidirectional overrides in entry data are replaced before printing.
- **Releases:** Homebrew verifies checksums. Release files come with `SHA256SUMS.txt` and signed build provenance. GitHub Actions are pinned to commit SHAs, with read-only tokens by default, and no workflow stores a long-lived secret: PyPI uses trusted publishing. The standalone executables aren't code-signed.

## Security Fixes

| Version | Fixed |
|---------|-------|
| Unreleased | Changes lost when two VaultKeys (the app and a `vk` command) saved at the same time, and a vault re-saved under the old master password after it was changed elsewhere; copies kept by `vk restore` still opening with the old master password; a personal access token stored for the download-stats workflow; Python 3.9 and 3.10, which no longer get security fixes, no longer supported; standalone executables built with Python 3.13 instead of 3.10 |
| 2.2.2 | Terminal escape sequences from imported entry data; exports keeping an existing file's permissions or following a symlink; old passwords included in JSON exports; copied passwords reaching clipboard history and sync (macOS, Windows); backup passwords on the command line; excessive KDF limits for crafted files |
| 2.2.1 | Clipboard helper loading Python modules from the current directory; `vk init` deleting the existing vault before the new one was created; session key stored on disk and usable after the session expired; release downloads without checksums or provenance |
| 2.0.0 | 1.0.x vault format replaced: it allowed fast offline guessing of the master password |

## Audit Status

VaultKey has not had an independent security audit. The design is documented in [THREAT_MODEL.md](THREAT_MODEL.md), and the test suite covers the protections it describes.
