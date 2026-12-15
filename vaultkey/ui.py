"""
ui.py - Shared terminal output for the VaultKey CLI and interactive mode

Data (tables, passwords, JSON) goes to stdout; status messages go to stderr, so
`vk ... --json` output can be piped. Colour follows the terminal and NO_COLOR.
"""
import json
import re
import sys
from datetime import datetime
from typing import Any, Optional, Tuple

from rich import box
from rich.console import Console
from rich.markup import escape
from rich.table import Table

console = Console(highlight=False)
err_console = Console(stderr=True, highlight=False)

MASK = "••••••••"
OLD_AFTER_DAYS = 90
BACKUP_REMINDER_DAYS = 30


# Control characters (ESC starts terminal escape sequences, which could retitle
# the terminal, clear it or write to the clipboard) and bidirectional overrides
# (which can disguise a name). Tabs and newlines are kept.
_UNSAFE_CHARACTERS = re.compile("[\x00-\x08\x0b-\x1f\x7f-\x9f\u200e\u200f\u202a-\u202e\u2066-\u2069]")


def clean(text: Any) -> str:
    """Text safe to print to a terminal: unsafe characters are shown as \ufffd"""
    return _UNSAFE_CHARACTERS.sub("\ufffd", str(text))


def user(text: Any) -> str:
    """Make user-provided text safe to print: no control characters, and
    [brackets] that rich won't treat as markup"""
    return escape(clean(text))


def success(message: str) -> None:
    err_console.print(f"[green]✔[/] {message}")


def info(message: str) -> None:
    err_console.print(f"[cyan]›[/] {message}")


def warning(message: str) -> None:
    err_console.print(f"[yellow]![/] {message}")


def error(message: str) -> None:
    err_console.print(f"[bold red]✘[/] {message}")


def fail(message: str, code: int = 1) -> None:
    """Print an error and exit with a non-zero status"""
    error(message)
    sys.exit(code)


def print_json(data: Any) -> None:
    """Print machine-readable output (plain JSON, no styling or wrapping)"""
    sys.stdout.write(json.dumps(data, indent=2, ensure_ascii=False) + "\n")


def new_table(*columns: str, title: Optional[str] = None) -> Table:
    table = Table(*columns, title=title, box=box.SIMPLE_HEAD, header_style="bold", title_justify="left")
    return table


def strength_label(score: int) -> Tuple[str, str]:
    """(label, colour) for a 0-100 strength score"""
    if score >= 80:
        return "Strong", "green"
    if score >= 60:
        return "Good", "green"
    if score >= 40:
        return "Weak", "yellow"
    return "Very weak", "red"


def strength_text(score: int) -> str:
    """Strength as a short coloured meter, e.g. '●●●○ Good 72'"""
    label, colour = strength_label(score)
    filled = 4 if score >= 80 else 3 if score >= 60 else 2 if score >= 40 else 1
    return f"[{colour}]{'●' * filled}[/][dim]{'○' * (4 - filled)}[/] {label} [dim]{score}[/]"


def age_in_days(timestamp: Optional[str]) -> Optional[int]:
    """Days since an ISO timestamp, or None if missing/invalid"""
    try:
        return max(0, (datetime.now() - datetime.fromisoformat(timestamp or "")).days)
    except ValueError:
        return None


def format_age(days: Optional[int]) -> str:
    if days is None:
        return "unknown"
    if days == 0:
        return "today"
    if days == 1:
        return "yesterday"
    if days < 30:
        return f"{days}d ago"
    if days < 365:
        return f"{days // 30}mo ago"
    return f"{days // 365}y ago"


def backup_reminder(last_backup: Optional[str]) -> Optional[str]:
    """A reminder to back up if the vault has never been backed up, or not recently"""
    if not last_backup:
        return "This vault has never been backed up. If the file is lost, so is every entry."
    days = age_in_days(last_backup)
    if days is not None and days > BACKUP_REMINDER_DAYS:
        return f"Your last backup was {format_age(days)}. Entries added since then aren't in it."
    return None


def entry_json(site: str, entry: dict, include_password: bool) -> dict:
    """Public JSON shape of a vault entry"""
    data = {
        "site": site,
        "username": entry.get("username", ""),
        "notes": entry.get("notes", ""),
        "created": entry.get("created", ""),
        "modified": entry.get("modified", ""),
    }
    if include_password:
        data["password"] = entry.get("password", "")
    return data


def formula_warning(sites: list) -> Optional[str]:
    """Warning for a CSV export with entries a spreadsheet app would run as formulas"""
    if not sites:
        return None
    names = ", ".join(clean(site) for site in sites[:5]) + (" …" if len(sites) > 5 else "")
    one = len(sites) == 1
    return (f"{len(sites)} entr{'y' if one else 'ies'} ({names}) {'has a field' if one else 'have fields'} "
            "starting with =, +, - or @. Spreadsheet apps may run these as formulas, which can send data from "
            "the file to a website. Don't open this file in Excel, Numbers or Google Sheets; import it straight "
            "into the other password manager.")
