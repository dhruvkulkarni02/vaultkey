#!/usr/bin/env python3
"""
Regenerate the README screenshots in assets/screenshots/ from the current code.

Builds a throwaway demo vault (fake sites, fixed ages, a weak, a reused and some
old passwords) in a temporary directory, then renders:

  app.svg             the full-screen app, with github.com selected
  app-new-entry.svg   the app's "New entry" dialog with a generated password
  password-list.svg   `vk list`
  security-audit.svg  `vk audit`

Run from the repository root:  python scripts/screenshots.py
Your own vault is never touched.
"""
import asyncio
import io
import os
import sys
import tempfile
from datetime import datetime, timedelta

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "assets", "screenshots")
MASTER = "correct horse battery staple"

# The CLI reads the vault path when it is imported, so set it first
_tmp = tempfile.TemporaryDirectory()
os.environ["VAULTKEY_VAULT"] = os.path.join(_tmp.name, "passwords.encrypted")
os.environ.pop("VAULTKEY_SESSION", None)
sys.path.insert(0, ROOT)

from rich.console import Console  # noqa: E402

import vaultkey.cli  # noqa: E402,F401  (loads the module fetched below)
from vaultkey import ui  # noqa: E402
from vaultkey.app import EntryFormScreen, VaultKeyApp, VaultScreen  # noqa: E402
from vaultkey.generator import generate_password  # noqa: E402
from vaultkey.manager import PasswordManager  # noqa: E402

# vaultkey/__init__.py exports the click group as vaultkey.cli, so fetch the module itself
cli = sys.modules["vaultkey.cli"]

REUSED = "Tangerine!Orbit42"

# site: (username, password, notes, days since last change)
ENTRIES = {
    "aws.amazon.com": ("alex-admin", "q8#Vn2!rLx@4Tz$wKe9p", "Root account: use the IAM user day to day", 3),
    "bank.example": ("alexdoe", "Harbor-Lantern-2019", "", 400),
    "figma.com": ("alex.doe@example.com", REUSED, "", 30),
    "github.com": ("octocat", "mW7$kP2#xR9!vN4@jL6q", "", 12),
    "gmail.com": ("alex.doe@example.com", REUSED, "", 31),
    "netflix.com": ("alex.doe@example.com", "netflix123", "", 210),
    "slack.com": ("alex", "f3!Gh8@Lm2#Qw7$Zx5^c", "", 95),
    "wifi-home": ("", "password1", "Router admin page: 192.168.1.1", 380),
}


def build_vault() -> None:
    pm = PasswordManager(os.environ["VAULTKEY_VAULT"])
    pm.create_vault(MASTER)
    now = datetime.now()
    # An earlier password, so github.com has some history
    pm.add_password("github.com", "octocat", "Kp4!wQ9#Ls2@Xv7$Nb3e")
    for site, (username, password, notes, _) in ENTRIES.items():
        pm.add_password(site, username, password, notes)
    data = pm._cached_passwords
    for site, (*_, days) in ENTRIES.items():
        entry = data["passwords"][site]
        entry["created"] = (now - timedelta(days=days + 200)).isoformat()
        entry["modified"] = (now - timedelta(days=days)).isoformat()
    old = data["passwords"]["github.com"]["history"][0]
    old["changed"] = (now - timedelta(days=300)).isoformat()
    old["retired"] = (now - timedelta(days=12)).isoformat()
    data["last_backup"] = (now - timedelta(days=4)).isoformat()
    with pm._writing(refresh=False):
        pm._save()
    pm.lock()


async def app_screenshots() -> None:
    app = VaultKeyApp(PasswordManager(os.environ["VAULTKEY_VAULT"]))
    async with app.run_test(size=(118, 34)) as pilot:
        await pilot.pause()
        await pilot.press(*MASTER, "enter")
        for _ in range(200):
            if isinstance(app.screen, VaultScreen):
                break
            await pilot.pause(0.05)
        else:
            raise SystemExit("The app didn't unlock")
        await pilot.pause(0.3)
        await pilot.press("down", "down", "down")  # github.com
        app.clear_notifications()
        await pilot.pause(0.3)
        save(app.export_screenshot(title="VaultKey"), "app.svg")

        await pilot.press("n")
        await pilot.pause(0.3)
        form = app.screen
        assert isinstance(form, EntryFormScreen)
        await pilot.press(*"example.org", "enter", *"alex@example.com")
        form.query_one("#password").value = generate_password(20)
        form.action_toggle_show()
        app.clear_notifications()
        await pilot.pause(0.3)
        save(app.export_screenshot(title="VaultKey"), "app-new-entry.svg")
        await pilot.press("escape")


def command_screenshot(args: list, filename: str) -> None:
    """Run a `vk` command and save what a terminal would show"""
    record = Console(record=True, width=100, force_terminal=True, color_system="truecolor",
                     highlight=False, file=io.StringIO())
    ui.console = ui.err_console = record
    record.print(f"[dim]$[/] vk {' '.join(args)}")

    def fake_getpass(prompt: str = "") -> str:
        record.print(prompt)
        return MASTER

    cli.getpass.getpass = fake_getpass
    cli.pm = None
    try:
        cli.cli.main(args, standalone_mode=False)
    except SystemExit:
        pass
    save(record.export_svg(title=f"vk {' '.join(args)}"), filename)


def save(svg: str, filename: str) -> None:
    with open(os.path.join(OUT, filename), "w", encoding="utf-8") as f:
        f.write(svg)
    print(f"wrote assets/screenshots/{filename}")


def main() -> None:
    build_vault()
    asyncio.run(app_screenshots())
    command_screenshot(["list"], "password-list.svg")
    command_screenshot(["audit"], "security-audit.svg")


if __name__ == "__main__":
    main()
