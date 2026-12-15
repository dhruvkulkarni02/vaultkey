# VaultKey Threat Model

This document describes what VaultKey protects, who it protects it from, how, and where those protections stop. It covers VaultKey 2.2.3 and later on macOS, Linux and Windows; where Windows differs, see section 6. For how to report a vulnerability, see [SECURITY.md](SECURITY.md).

**In one sentence:** VaultKey keeps your passwords safe from anyone who gets a copy of your vault file but not your master password. It does not protect you from malware running as you, and nobody, including VaultKey, can get your passwords back if you lose the master password or every copy of the vault.

## 1. System overview

VaultKey is a local, offline password manager for the terminal: a Python command-line tool (`vk`) and a full-screen terminal app (`vk` with no arguments). There is no server, account or sync service. Everything lives in files you control.

```mermaid
flowchart LR
    user([You]) -- master password --> vk[vk CLI / app]
    vk -- Argon2id + AES-256-GCM --> vault[(Vault file<br/>~/.vaultkey/passwords.encrypted)]
    vk -- encrypted copy --> backup[(Backup .vkbak)]
    vk -- plaintext only if asked --> export[(Export CSV / JSON)]
    vk -- vault key --> agent[Session agent<br/>memory only]
    agent -- key, after challenge-response --> vk
    vk -- copied password --> clip[System clipboard]
    clear[Clipboard clearer] -- clears after 30 s --> clip
    vk -- 5 hex chars of SHA-1 --> hibp[(HaveIBeenPwned API)]
    imports[(Files you import)] --> vk
```

| Component | What it is |
|-----------|------------|
| Vault file | `~/.vaultkey/passwords.encrypted` (or `$VAULTKEY_VAULT`): every entry, its password history, usernames, notes and site names, encrypted as one blob. Mode 0600. |
| Backup | `.vkbak` file written by `vk backup`: the whole vault, encrypted under a backup password (which may be the master password). |
| Export | `vk export-passwords`: CSV or JSON, with passwords only if you pass `--include-passwords`, or an encrypted `.vkexport` from the app. |
| Session agent | Background process started by `vk unlock` that holds the vault key in memory so later commands don't prompt. |
| Session file | `<vault>.session`: the agent's address, nothing secret. Mode 0600. |
| Lock file | `<vault>.lock`: empty. Held while a VaultKey process saves, so two processes can't overwrite each other's changes. |
| Clipboard clearer | Background process that clears a copied password after the timeout (30 s by default). |
| Breach check | `vk breaches` and `vk audit -b` query the HaveIBeenPwned range API. This is the only network access. |

## 2. Assets

| Asset | Why it matters |
|-------|----------------|
| Stored passwords, including old ones kept in each entry's history | The thing being protected |
| Usernames, site names and notes | Reveal which accounts you have; notes may hold recovery codes |
| Master password | Opens the vault and every backup that uses it |
| Derived vault key | Opens the vault without the master password, until the master password changes |
| Session token (`VAULTKEY_SESSION`) | Gets the vault key from the session agent while the session lasts |
| Backup passwords | Open their backups |
| **Availability of your data** | A single vault file with no recovery service: losing it, or forgetting the master password, loses everything that isn't backed up |

## 3. Trust boundaries and assumptions

VaultKey trusts:

- **The operating system and your user account.** Anything running as you can read your files, your terminal and process memory. VaultKey can't defend against it, and doesn't try to beyond narrowing what is exposed.
- **Administrators.** root, or a member of Administrators on Windows, can read every file and process, as they can for every program.
- **The Python interpreter and the dependencies** `cryptography`, `argon2-cffi`, `click`, `rich`, `textual`, `pyperclip` and `requests`. VaultKey requires a Python that still gets security fixes (3.11 or newer).
- **The terminal emulator** to display text without executing it. VaultKey strips control characters from entry data before printing it.

VaultKey does **not** trust:

- **Files you open with it:** vaults, backups, exports and import files, which may be crafted.
- **Other user accounts on the same machine.**
- **The network,** including HaveIBeenPwned itself.
- **Copies of the vault** in backups, cloud sync, Time Machine or a stolen disk.

## 4. Adversaries

| | Adversary | Capability | In scope? |
|---|-----------|------------|-----------|
| A1 | Someone with a copy of your vault or a backup | Offline guessing with unlimited time and hardware | **Yes: the main threat** |
| A2 | Another user on the same computer | Can read world-readable files and list processes | Yes |
| A3 | Someone who gets you to open a crafted file | Controls an import, backup or export file's contents | Yes |
| A4 | Network observer, or the HaveIBeenPwned service | Sees breach-check traffic | Yes |
| A5 | Someone at your unlocked computer | Can look at the screen or run commands for a while | Partly |
| A6 | Supply chain: a compromised dependency, release file or CI | Ships modified code | Partly |
| A7 | Malware running as you | Everything you can do | **No** |
| A8 | You, by accident | Forgetting the master password, deleting or overwriting the vault, losing the computer | Partly; see section 8 |

## 5. Threats and mitigations

### Confidentiality of the vault file (A1)

| Threat | Mitigation | Residual risk |
|--------|------------|---------------|
| Guess the master password offline | Argon2id (3 passes, 64 MiB, 4 lanes) with a random 32-byte salt per file, so each guess is slow and precomputation is useless. Nothing is stored that checks a guess faster than a full decryption. `vk init` and `vk passwd` warn about weak master passwords. | A weak master password can still be guessed. Use four or more random words. |
| Guess the password of a backup or encrypted export offline | The same Argon2id envelope as the vault. Weak backup and export passwords get the same warning as weak master passwords, and need confirming (`--password-stdin` only warns, so scripts keep working). | Backups are meant to be stored off the computer, where copies are easier to obtain. A weak password that is confirmed anyway can still be guessed. |
| Read or change the vault without the key | AES-256-GCM. The header (KDF, parameters, salt) is authenticated as associated data, so any change is detected. A fresh random 96-bit nonce is used for every write. | None known |
| Weaken the KDF by editing the header | The header is authenticated, and parameters change the key, so an edited header simply fails to decrypt | None known |
| Recover data from VaultKey 1.0.x files | 1.0.x vaults are converted on first unlock, and the user is told to change the master password | Old 1.0.x copies elsewhere still allow fast guessing until the master password is changed |
| Open an old copy of the vault with a master password that has since been changed | `vk passwd` and the app re-encrypt the copies `vk restore` keeps beside the vault. `vk passwd` lists every other old copy beside the vault (vaults replaced by `vk init`, files left by an interrupted save) and offers to delete them; the app lists them. | Backups, and copies elsewhere (cloud sync and its version history, Time Machine, File History), still open with the old password. Make a new backup and delete the old ones if the old password may be known. |
| Swap in an older copy of the vault (rollback) | None. There is no state outside the file to compare against. | An attacker who can write your files can restore old passwords or deleted entries. They still can't read them. |

### Other local users (A2)

| Threat | Mitigation | Residual risk |
|--------|------------|---------------|
| Read the vault, backups, exports or session file | All are created 0600, using a temporary file and atomic rename. Exports replace an existing file instead of reusing its permissions, and never write through a symlink. The vault directory is created 0700. On Windows, permissions come from the folder instead (section 6). | Files you move or copy elsewhere keep whatever permissions you give them |
| Talk to the session agent | Its Unix socket is in a private 0700 directory; on Windows it is a named pipe that other standard users can't open for writing (section 6). Every client must pass an HMAC challenge-response keyed by the 256-bit session token. | None known |
| Read passwords from command lines | Master and entry passwords are prompted for, never taken as arguments. `--password-stdin` replaces the old `-p/--password` for backups, which now warns. | Site names you type, as in `vk get -s bank`, appear in `ps` and your shell history |

### Crafted files (A3)

| Threat | Mitigation | Residual risk |
|--------|------------|---------------|
| Exhaust memory or CPU with extreme KDF settings | Parameters are checked before any work: at most 1 GiB of memory, 16 passes and 16 lanes | A crafted file can still make one unlock attempt take tens of seconds and up to 1 GiB of memory |
| Send terminal escape sequences through entry names, usernames or notes | Control characters and bidirectional overrides are shown as `�` in the CLI and the app. JSON output escapes them. | None known |
| Run code where you run `vk` | Helper processes (clipboard clearer, session agent) don't load Python modules from the current directory, and run from the temp directory | None known |
| Malformed CSV or JSON | Parsed with the standard library. A CSV header without both a site and a password column is refused rather than guessed at. | None known |

### Network (A4)

| Threat | Mitigation | Residual risk |
|--------|------------|---------------|
| Learn your passwords from breach checks | k-anonymity: only the first 5 hex characters of each password's SHA-1 are sent, over HTTPS, with response padding so the reply size reveals nothing | HaveIBeenPwned sees your IP address, when you check and how many passwords you have. Breach checks only run when you ask for them. |

### Unattended or observed terminal (A5)

| Threat | Mitigation | Residual risk |
|--------|------------|---------------|
| Read passwords off the screen | Passwords are masked unless you ask (`--show`, `r` in the app). In the app they hide again after 30 s or when you move to another entry. | Anything already printed stays in the terminal scrollback |
| Use an unlocked app | The app locks after 5 idle minutes by default (`--lock-after`). In the app, 5 wrong passwords lock you out for 5 minutes. | Failed attempts aren't counted across separate `vk` commands; Argon2id's cost is the real limit |
| Use an unlocked session | Sessions end after 15 idle minutes (`vk unlock -t`), on `vk lock` or `vk passwd`, and at restart. The agent then exits and the key is gone. | While a session lasts, anyone at that shell can use the vault |
| Paste a password left on the clipboard | Cleared after 30 s (`-t`), unless something else has been copied since. The previous clipboard content isn't restored, since it may be another password copied moments earlier. On macOS and Windows, copies are kept out of clipboard history, clipboard managers and cross-device sync. | On Linux, clipboard managers may keep a copy. Remote desktop sessions (such as Windows Remote Desktop) can pass the clipboard to the connecting computer. |

### Supply chain (A6)

| Threat | Mitigation | Residual risk |
|--------|------------|---------------|
| Tampered download | Homebrew verifies the SHA-256 of everything it installs. Releases include `SHA256SUMS.txt` and signed build provenance (`gh attestation verify`). | The standalone executables aren't code-signed, so macOS and Windows warn about them |
| Compromised CI workflow or action | Actions are pinned to commit SHAs. Workflows get a read-only token unless a job publishes. | A compromised maintainer account |
| Stolen CI secret | Neither repository stores a long-lived secret for its workflows. PyPI releases use trusted publishing (short-lived OIDC tokens); everything else uses the workflow's own token, which expires when the job ends. | None known |
| Unpatched Python | Python 3.11 or newer is required, as older versions no longer get security fixes. The standalone executables bundle Python 3.13, and Homebrew installs use its own `python@3.13`. | A Python that reaches end of life before VaultKey drops it |
| Vulnerable dependency | Minimum versions exclude known-vulnerable `cryptography` and `requests` releases | New vulnerabilities in dependencies |

### Malware running as you (A7): out of scope

Code running under your account can log your keystrokes, read the terminal and the clipboard, read VaultKey's memory while the vault is open, and fetch the key from an active session using the token in its environment. VaultKey limits the window by not leaving the key on disk, ending sessions and clearing the clipboard. It cannot close it. Every program started from a shell with an active `vk unlock` session inherits `VAULTKEY_SESSION`, so run `vk lock` before running code you don't trust.

Python can't reliably wipe secrets from memory. Locking drops VaultKey's references to them, but the bytes may remain until reused, and could reach swap or a crash dump.

## 6. Windows

VaultKey runs on Windows from Python or as a standalone executable. The threats are the same; these mechanisms differ:

| Area | On Windows | Residual risk |
|------|------------|---------------|
| File permissions | Unix modes like 0600 and 0700 have no effect. Files inherit the access list of their folder. The default vault folder, `%USERPROFILE%\.vaultkey`, is in your user profile, which only you, SYSTEM and Administrators can open by default. | A vault, backup or export in a folder other users can read (a custom `VAULTKEY_VAULT`, a shared drive, `C:\` itself) is readable by them. They still need the password for anything but a plaintext export. |
| Session agent | Listens on a named pipe, `\\.\pipe\vaultkey-<random>`, created with Windows' default pipe permissions: full access for you, SYSTEM and Administrators, read-only for others, so another standard user can't open it for the challenge-response. The token is in your shell's environment, which other standard users can't read. | As on other systems, programs you run from that shell inherit the token |
| Session token in shell history | `vk unlock \| Invoke-Expression` sets it without the token appearing in PowerShell's history file. | Pasting the printed `$env:` line by hand saves the token in `ConsoleHost_history.txt`. It stops working when the session ends. |
| Clipboard | Copies are marked to stay out of clipboard history (Win+V), cloud clipboard sync and clipboard monitors. The clipboard belongs to your sign-in session, so other signed-in users can't read it. | Remote Desktop passes the clipboard to the connecting computer |
| Saving | The vault is written to a temporary file, flushed, and moved over the old one. If another program (a virus scanner, the indexer) briefly has the vault open, the move is retried for up to 2 seconds before the save fails, leaving the old vault intact. Concurrent saves are serialised with a lock on `<vault>.lock` (`msvcrt.locking`). | Windows has no equivalent of syncing the folder after the move, so a power cut just after a save can, rarely, leave the previous version in place |
| Cloud folders | Desktop, Documents and Pictures are often synced to OneDrive, which keeps old versions of files. | A plaintext export saved there is uploaded; a vault kept there keeps old versions that open with earlier master passwords. Keep exports out of synced folders and delete them after use. |
| Memory | As elsewhere, secrets can't be wiped from Python's memory. | They can reach the page file, the hibernation file or crash dumps. BitLocker protects these on a lost device. |
| Standalone executable | Built with PyInstaller and Python 3.13; it unpacks to a folder in your own temp directory each time it runs. Checksums and signed build provenance come with every release. | It isn't code-signed, so SmartScreen warns the first time |

## 7. Plaintext on purpose

These are the only ways passwords leave VaultKey unencrypted. Each happens only when you ask:

- `vk get --show`, `vk search -p`, `vk history --show`, `vk generate`, and `r` in the app print passwords to the terminal
- `--json` output from `vk get`, and `vk search -p --json`
- `vk cp`, `--copy`, and `c`/Enter in the app put a password on the clipboard
- `vk export-passwords --include-passwords`, and plaintext exports from the app, write CSV or JSON files

CSV exports are written exactly as stored, so they import correctly into other password managers. Spreadsheet apps run a cell starting with `=`, `+`, `-` or `@` as a formula, which can send data from the file to a website, so VaultKey warns when an exported entry has such a field. Import CSV exports straight into the other password manager rather than opening them in a spreadsheet.

## 8. Data loss and recovery (A8)

VaultKey has **no recovery mechanism**. There is no reset link, recovery key, escrow or support team, by design: anything that could recover your vault without the master password would also let an attacker do it.

| What happens | Result | What protects you |
|--------------|--------|-------------------|
| You forget the master password | **Every entry is lost.** Nobody can decrypt the vault. | Nothing. Write the master password down and keep it somewhere physically safe. |
| You forget a backup's password | That backup can't be opened | Use your master password for backups unless you have a reason not to |
| The vault file is deleted, corrupted, or the disk dies | Everything since your last backup is lost | `vk backup`, stored somewhere other than this computer |
| You lose the computer | Same as above. The thief also gets a copy to guess against. | Backups, a strong master password, and full-disk encryption |
| You run `vk init` over an existing vault | The old vault is renamed `<vault>.replaced-<date>`, not deleted | Delete it yourself once you're sure |
| You restore an older backup | Entries added or changed since that backup are replaced | `vk restore` keeps a copy of the current vault as `<vault>.before-restore-<date>` |
| You change the master password | Existing backups still open with the **old** password | If the old password may be known to someone, make a new backup and delete the old ones. Copies beside the vault are re-encrypted or offered for deletion (section 5, A1). |
| Two VaultKeys change the vault at once (the app is open while you run `vk add`, say) | Both changes are kept | Each save holds `<vault>.lock` and first reloads the vault if another process saved since. If the master password was changed elsewhere, the other process refuses to save and asks you to unlock again, rather than writing the vault back under the old password. The app shows changes saved elsewhere within a few seconds. |

Writes to the vault are atomic: a crash or power cut during a save leaves the previous version intact, never a half-written file.

## 9. Known limitations

- VaultKey has not had an independent security audit.
- No protection against malware running as you (section 5, A7).
- No rollback detection (section 5, A1).
- Secrets can't be wiped from Python's memory.
- Linux clipboard managers can keep copied passwords.
- The standalone executables aren't code-signed.
- No recovery if the master password is forgotten (section 8).
- On Windows, files are only as private as the folder they're in (section 6).

## 10. Keeping this document current

Update this document when a change affects the vault format, key handling, sessions, the clipboard, network access, file permissions, platform support or what can leave the vault in plaintext. Security fixes that change a mitigation or residual risk should update the relevant table in the same commit.
