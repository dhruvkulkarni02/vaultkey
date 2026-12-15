import importlib
import io
import json
import os
import shutil
import subprocess
import sys
import types

import pytest
from click.testing import CliRunner

from vaultkey import clipboard, helpers
from vaultkey.manager import PasswordManager

# `vaultkey.cli` the attribute is the click group; we need the module
cli_module = importlib.import_module("vaultkey.cli")

MASTER = "correct horse battery staple"
NEW_MASTER = "purple elephant marching quietly"


@pytest.fixture
def run(monkeypatch, vault_path):
    """Run a CLI command against a temporary vault, answering getpass prompts in order"""
    monkeypatch.setattr(cli_module, "DEFAULT_VAULT", vault_path)

    def invoke(args, secrets=(), input=None, vault=None, session=None):
        if vault:
            monkeypatch.setattr(cli_module, "DEFAULT_VAULT", vault)
        monkeypatch.setattr(cli_module, "pm", None)
        answers = iter(secrets)
        monkeypatch.setattr(cli_module.getpass, "getpass", lambda prompt="": next(answers))
        return CliRunner().invoke(cli_module.cli, args, input=input, env={"VAULTKEY_SESSION": session})

    return invoke


@pytest.fixture
def fake_clipboard(monkeypatch):
    board = {"value": "previous"}
    module = types.SimpleNamespace(
        copy=lambda text: board.__setitem__("value", text),
        paste=lambda: board["value"],
    )
    monkeypatch.setitem(sys.modules, "pyperclip", module)
    monkeypatch.setattr(clipboard, "copy_concealed", lambda text: False)  # never the real clipboard
    started = []
    monkeypatch.setattr(clipboard, "_start_clearer",
                        lambda text, timeout: started.append((text, timeout)))
    return board, started


def init_vault(run):
    result = run(["init"], secrets=[MASTER, MASTER])
    assert result.exit_code == 0, result.output


def add_entry(run, site="github.com", password="gh-secret", username="octocat"):
    result = run(["add", "-s", site, "-u", username], secrets=[MASTER, password, password])
    assert result.exit_code == 0, result.output


def start_session(run):
    result = run(["unlock", "--shell", "posix"], secrets=[MASTER])
    assert result.exit_code == 0, result.output
    line = next(l for l in result.output.splitlines() if l.startswith("export VAULTKEY_SESSION="))
    return line.split("=", 1)[1].strip('"')


# --- basics ------------------------------------------------------------------

def test_init_add_get(run):
    init_vault(run)
    add_entry(run)
    result = run(["get", "-s", "github.com", "--show"], secrets=[MASTER])
    assert result.exit_code == 0
    assert "gh-secret" in result.output
    assert "octocat" in result.output


def test_get_hides_password_by_default(run):
    init_vault(run)
    add_entry(run)
    result = run(["get", "-s", "github.com"], secrets=[MASTER])
    assert "gh-secret" not in result.output


def test_init_warns_about_weak_master_password(run):
    result = run(["init"], secrets=["short", "short"], input="n\n")
    assert result.exit_code == 1
    assert "weak" in result.output
    result = run(["init"], secrets=["short", "short"], input="y\n")
    assert result.exit_code == 0, result.output


def test_cancelled_init_keeps_the_existing_vault(run, vault_path):
    init_vault(run)
    add_entry(run)
    result = run(["init"], secrets=[NEW_MASTER, "typo"], input="y\n")  # confirmation doesn't match
    assert result.exit_code == 1
    result = run(["get", "-s", "github.com", "--show"], secrets=[MASTER])
    assert "gh-secret" in result.output


def test_init_over_a_vault_keeps_the_old_one(run, vault_path):
    init_vault(run)
    add_entry(run)
    result = run(["init"], secrets=[NEW_MASTER, NEW_MASTER], input="y\n")
    assert result.exit_code == 0, result.output
    assert run(["list"], secrets=[NEW_MASTER]).exit_code == 0

    old = [name for name in os.listdir(os.path.dirname(vault_path)) if ".replaced-" in name]
    assert len(old) == 1 and old[0] in result.output.replace("\n", "")
    result = run(["get", "-s", "github.com", "--show"], secrets=[MASTER],
                 vault=os.path.join(os.path.dirname(vault_path), old[0]))
    assert "gh-secret" in result.output


def test_init_warns_there_is_no_recovery(run):
    result = run(["init"], secrets=[MASTER, MASTER])
    assert result.exit_code == 0
    assert "no way to reset" in result.output and "vk backup" in result.output


def test_reminds_to_back_up_until_there_is_a_backup(run, tmp_path):
    init_vault(run)
    result = run(["add", "-s", "a.com", "-u", "me"], secrets=[MASTER, "pw-a", "pw-a"])
    assert "never been backed up" in result.output
    run(["backup", "-o", str(tmp_path / "b.vkbak")], secrets=[MASTER], input="y\n")
    result = run(["add", "-s", "b.com", "-u", "me"], secrets=[MASTER, "pw-b", "pw-b"])
    assert result.exit_code == 0 and "backed up" not in result.output


def test_restore_keeps_the_vault_it_replaces(run, vault_path, tmp_path):
    init_vault(run)
    add_entry(run, "old.com")
    backup = str(tmp_path / "vault.vkbak")
    run(["backup", "-o", backup], secrets=[MASTER], input="y\n")
    add_entry(run, "added-after-backup.com")

    result = run(["restore", backup], secrets=["wrong", MASTER], input="y\n")  # fails: nothing kept
    assert result.exit_code == 1
    assert not [n for n in os.listdir(os.path.dirname(vault_path)) if ".before-restore-" in n]

    result = run(["restore", backup], secrets=[MASTER, MASTER], input="y\n")
    assert result.exit_code == 0, result.output
    assert "added or changed after that date are not in it" in " ".join(result.output.split())
    kept = [n for n in os.listdir(os.path.dirname(vault_path)) if ".before-restore-" in n]
    assert len(kept) == 1
    result = run(["list"], secrets=[MASTER], vault=os.path.join(os.path.dirname(vault_path), kept[0]))
    assert "added-after-backup.com" in result.output


def test_passwd_warns_that_old_backups_keep_the_old_password(run):
    init_vault(run)
    result = run(["passwd"], secrets=[MASTER, NEW_MASTER, NEW_MASTER])
    assert result.exit_code == 0
    assert "OLD master password" in result.output


def test_wrong_master_password_exits_nonzero(run):
    init_vault(run)
    result = run(["list"], secrets=["wrong"])
    assert result.exit_code == 1
    assert "Invalid master password" in result.output


def test_commands_without_a_vault_explain_init(run):
    result = run(["list"])
    assert result.exit_code == 1
    assert "vk init" in result.output


def test_user_text_is_not_treated_as_markup(run):
    init_vault(run)
    add_entry(run, site="[bold]weird[/bold] site", username="[red]me[/red]")
    result = run(["list"], secrets=[MASTER])
    assert "[bold]weird[/bold] site" in result.output
    assert "[red]me[/red]" in result.output


# --- finding entries ----------------------------------------------------------

def test_single_partial_match_is_used(run):
    init_vault(run)
    add_entry(run)
    result = run(["get", "-s", "git", "--show"], secrets=[MASTER])
    assert result.exit_code == 0
    assert "Using github.com" in result.output and "gh-secret" in result.output


def test_ambiguous_match_lists_candidates(run):
    init_vault(run)
    add_entry(run, "github.com")
    add_entry(run, "gitlab.com")
    result = run(["get", "-s", "git"], secrets=[MASTER])
    assert result.exit_code == 1
    assert "github.com" in result.output and "gitlab.com" in result.output


def test_no_match_exits_nonzero(run):
    init_vault(run)
    result = run(["get", "-s", "nothing"], secrets=[MASTER])
    assert result.exit_code == 1


def test_search_without_query_filters_by_type(run):
    init_vault(run)
    add_entry(run, "weak.com", "password")
    add_entry(run, "strong.com", "Xq7#vB2!mK9$pL4@zR8&")
    result = run(["search", "--type", "weak"], secrets=[MASTER])
    assert result.exit_code == 0, result.output
    assert "weak.com" in result.output and "strong.com" not in result.output


# --- JSON output ----------------------------------------------------------------

def test_json_output_is_clean_and_parseable(run):
    init_vault(run)
    add_entry(run)
    add_entry(run, "gitlab.com", "other-secret")

    runner_result = run(["list", "--json"], secrets=[MASTER])
    stdout = runner_result.stdout if hasattr(runner_result, "stdout") else runner_result.output
    entries = json.loads(stdout[stdout.index("["):])
    assert [e["site"] for e in entries] == ["github.com", "gitlab.com"]
    assert all("password" not in e for e in entries)

    result = run(["get", "-s", "github.com", "--json"], secrets=[MASTER])
    entry = json.loads(result.output[result.output.index("{"):])
    assert entry["password"] == "gh-secret"


def test_generate_json(run):
    result = run(["generate", "-c", "3", "-l", "12", "--json"])
    passwords = json.loads(result.output)
    assert len(passwords) == 3 and all(len(p) == 12 for p in passwords)


def test_audit_json_reports_reuse(run):
    init_vault(run)
    add_entry(run, "a.com", "same-password-1")
    add_entry(run, "b.com", "same-password-1")
    result = run(["audit", "--json"], secrets=[MASTER])
    report = json.loads(result.output[result.output.index("{"):])
    assert report["summary"]["reused"] == 2
    assert {e["site"]: e["reused_with"] for e in report["entries"]} == {"a.com": ["b.com"], "b.com": ["a.com"]}


# --- editing --------------------------------------------------------------------

def test_edit_generates_new_password_and_keeps_history(run):
    init_vault(run)
    add_entry(run)
    result = run(["edit", "github.com", "-g", "-l", "24"], secrets=[MASTER])
    assert result.exit_code == 0, result.output

    entry = json.loads(_json(run(["get", "-s", "github.com", "--json"], secrets=[MASTER])))
    assert entry["password"] != "gh-secret" and len(entry["password"]) == 24

    result = run(["history", "github.com", "--show"], secrets=[MASTER])
    assert "gh-secret" in result.output


def test_edit_username_and_notes(run):
    init_vault(run)
    add_entry(run)
    result = run(["edit", "github.com", "-u", "newname", "-n", "work account"], secrets=[MASTER])
    assert result.exit_code == 0, result.output
    entry = json.loads(_json(run(["get", "-s", "github.com", "--json"], secrets=[MASTER])))
    assert entry["username"] == "newname" and entry["notes"] == "work account"
    assert entry["password"] == "gh-secret"


def test_rename(run):
    init_vault(run)
    add_entry(run)
    add_entry(run, "gitlab.com")
    assert run(["rename", "github.com", "GitHub"], secrets=[MASTER]).exit_code == 0
    assert run(["rename", "GitHub", "gitlab.com"], secrets=[MASTER]).exit_code == 1  # name taken
    result = run(["list", "--json"], secrets=[MASTER])
    assert [e["site"] for e in json.loads(_json(result))] == ["GitHub", "gitlab.com"]


def test_history_clear(run):
    init_vault(run)
    add_entry(run)
    run(["edit", "github.com", "-g"], secrets=[MASTER])
    result = run(["history", "github.com", "--clear"], secrets=[MASTER], input="y\n")
    assert "Deleted 1" in result.output
    assert "no previous passwords" in run(["history", "github.com"], secrets=[MASTER]).output


def test_delete_needs_exact_name(run):
    init_vault(run)
    add_entry(run)
    assert run(["delete", "git", "-f"], secrets=[MASTER]).exit_code == 1
    assert run(["delete", "github.com", "-f"], secrets=[MASTER]).exit_code == 0


def test_add_existing_asks_before_replacing(run):
    init_vault(run)
    add_entry(run)
    result = run(["add", "-s", "github.com", "-u", "x"], secrets=[MASTER], input="n\n")
    assert result.exit_code == 0
    assert "gh-secret" in run(["get", "-s", "github.com", "--show"], secrets=[MASTER]).output


# --- sessions -------------------------------------------------------------------

def test_unlock_session_skips_password_prompt(run):
    init_vault(run)
    add_entry(run)
    token = start_session(run)

    result = run(["get", "-s", "github.com", "--show"], session=token)  # no secrets: must not prompt
    assert result.exit_code == 0, result.output
    assert "gh-secret" in result.output
    assert "unlocked" in run(["status"], session=token).output

    assert run(["lock"]).exit_code == 0
    result = run(["get", "-s", "github.com"], secrets=["wrong"], session=token)
    assert result.exit_code == 1  # prompted again after lock


def test_wrong_token_is_ignored(run):
    init_vault(run)
    start_session(run)
    result = run(["list"], secrets=[MASTER], session="bm90LWEtdG9rZW4=")
    assert result.exit_code == 0


def test_passwd_ends_session(run):
    init_vault(run)
    add_entry(run)
    token = start_session(run)
    result = run(["passwd"], secrets=[MASTER, NEW_MASTER, NEW_MASTER])
    assert result.exit_code == 0, result.output
    result = run(["list"], secrets=[NEW_MASTER], session=token)
    assert result.exit_code == 0  # had to use the new password


def test_shell_export_syntax(run):
    init_vault(run)
    assert run(["unlock", "--shell", "fish"], secrets=[MASTER]).output.startswith("set -gx VAULTKEY_SESSION ")
    assert run(["unlock", "--shell", "powershell"], secrets=[MASTER]).output.startswith("$env:VAULTKEY_SESSION=")


def test_completion_script(run):
    result = run(["completion", "zsh"])
    assert result.exit_code == 0 and "_VK_COMPLETE" in result.output


def test_site_completion_uses_session(run, monkeypatch, vault_path):
    init_vault(run)
    add_entry(run, "github.com")
    add_entry(run, "gitlab.com")
    add_entry(run, "example.org")
    token = start_session(run)

    monkeypatch.setenv("VAULTKEY_SESSION", token)
    names = [item.value for item in cli_module.complete_site(None, None, "git")]
    assert names == ["github.com", "gitlab.com"]

    monkeypatch.delenv("VAULTKEY_SESSION")
    assert cli_module.complete_site(None, None, "git") == []


# --- clipboard, backup, import, misc ---------------------------------------------

def test_cp_copies_and_schedules_clearing(run, fake_clipboard):
    board, started = fake_clipboard
    init_vault(run)
    add_entry(run)
    result = run(["cp", "github.com", "-t", "15"], secrets=[MASTER])
    assert result.exit_code == 0, result.output
    assert board["value"] == "gh-secret"
    assert started == [("gh-secret", 15)]

    run(["cp", "github.com", "--username"], secrets=[MASTER])
    assert board["value"] == "octocat"


def test_backup_then_restore_onto_machine_without_vault(run, tmp_path):
    init_vault(run)
    add_entry(run)
    backup = str(tmp_path / "vault.vkbak")
    result = run(["backup", "-o", backup], secrets=[MASTER], input="y\n")
    assert result.exit_code == 0, result.output

    new_vault = str(tmp_path / "new-home" / "passwords.encrypted")
    result = run(["restore", backup], secrets=[MASTER, NEW_MASTER, NEW_MASTER], vault=new_vault)
    assert result.exit_code == 0, result.output
    assert "restored" in result.output

    result = run(["get", "-s", "github.com", "--show"], secrets=[NEW_MASTER], vault=new_vault)
    assert "gh-secret" in result.output


def test_backup_with_session_asks_for_a_backup_password(run, tmp_path):
    init_vault(run)
    add_entry(run)
    token = start_session(run)
    backup = str(tmp_path / "vault.vkbak")
    result = run(["backup", "-o", backup], secrets=[NEW_MASTER, NEW_MASTER], session=token)
    assert result.exit_code == 0, result.output
    assert os.path.exists(backup)


def test_weak_backup_password_needs_confirmation(run, tmp_path):
    init_vault(run)
    token = start_session(run)
    backup = str(tmp_path / "vault.vkbak")
    result = run(["backup", "-o", backup], secrets=["backup-pw", "backup-pw"], input="n\n", session=token)
    assert result.exit_code == 1 and "backup password is weak" in result.output
    assert not os.path.exists(backup)

    result = run(["backup", "-o", backup], secrets=["backup-pw", "backup-pw"], input="y\n", session=token)
    assert result.exit_code == 0, result.output
    assert os.path.exists(backup)


def test_weak_scripted_backup_password_warns_without_asking(run, tmp_path):
    init_vault(run)
    backup = str(tmp_path / "vault.vkbak")
    result = run(["backup", "-o", backup, "--password-stdin"], secrets=[MASTER], input="short\n")
    assert result.exit_code == 0, result.output
    assert "backup password is weak" in result.output


def test_csv_export_warns_about_spreadsheet_formulas(run, tmp_path):
    init_vault(run)
    add_entry(run, "plain.com", "Ordinary-Pass-123")
    out = str(tmp_path / "export.csv")
    result = run(["export-passwords", "-o", out, "--include-passwords"], secrets=[MASTER])
    assert result.exit_code == 0, result.output
    assert "spreadsheet" not in result.output.lower()

    add_entry(run, "=HYPERLINK(1)", "Ordinary-Pass-123")
    add_entry(run, "dash.com", "-starts-with-a-dash")
    result = run(["export-passwords", "-o", out, "--include-passwords"], secrets=[MASTER])
    assert result.exit_code == 0, result.output
    assert "2 entries" in result.output and "Excel" in result.output
    assert "=HYPERLINK(1)" in open(out).read()  # the data itself is exported unchanged


def test_backup_and_restore_read_the_password_from_stdin(run, tmp_path):
    init_vault(run)
    add_entry(run)
    backup = str(tmp_path / "vault.vkbak")
    result = run(["backup", "-o", backup, "--password-stdin"], secrets=[MASTER], input="from-stdin\n")
    assert result.exit_code == 0, result.output
    run(["delete", "github.com", "-f"], secrets=[MASTER])

    result = run(["restore", backup, "--password-stdin", "-y"], secrets=[MASTER], input="from-stdin\n")
    assert result.exit_code == 0, result.output
    assert "gh-secret" in run(["get", "-s", "github.com", "--show"], secrets=[MASTER]).output


def test_password_option_still_works_but_warns(run, tmp_path):
    init_vault(run)
    backup = str(tmp_path / "vault.vkbak")
    result = run(["backup", "-o", backup, "-p", "on-the-command-line"], secrets=[MASTER])
    assert result.exit_code == 0, result.output
    assert "--password-stdin" in result.output


def test_restore_with_wrong_backup_password_fails_cleanly(run, tmp_path):
    init_vault(run)
    add_entry(run)
    backup = str(tmp_path / "vault.vkbak")
    run(["backup", "-o", backup], secrets=[MASTER], input="y\n")

    result = run(["restore", backup], secrets=["wrong", MASTER], input="y\n")
    assert result.exit_code == 1
    assert "Restore failed" in result.output


def test_import_csv_by_header(run, tmp_path):
    init_vault(run)
    csv_file = tmp_path / "chrome.csv"
    csv_file.write_text("name,url,username,password\nGitHub,https://github.com,octocat,s3cret\n")
    result = run(["import-passwords", str(csv_file)], secrets=[MASTER])
    assert result.exit_code == 0, result.output
    result = run(["get", "-s", "GitHub", "--show"], secrets=[MASTER])
    assert "s3cret" in result.output


def test_entry_names_cannot_send_terminal_escapes(run, tmp_path):
    init_vault(run)
    csv_file = tmp_path / "evil.csv"
    csv_file.write_text("site,username,password,notes\n"
                        "bank\x1b]0;owned\x1b\\,me\x1b[2J,pw,note\u202etxt.exe\n", encoding="utf-8")
    assert run(["import-passwords", str(csv_file)], secrets=[MASTER]).exit_code == 0
    for args in (["list", "-v"], ["search", "bank"], ["get", "-s", "bank"]):
        result = run(args, secrets=[MASTER])
        assert result.exit_code == 0, result.output
        assert "\x1b" not in result.output and "\u202e" not in result.output
        assert "bank" in result.output


def test_json_export_leaves_out_old_passwords(run, tmp_path):
    init_vault(run)
    add_entry(run, password="old-secret")
    run(["edit", "github.com", "-g"], secrets=[MASTER])
    out = str(tmp_path / "export.json")
    result = run(["export-passwords", "-f", "json", "-o", out, "--include-passwords"], secrets=[MASTER])
    assert result.exit_code == 0, result.output
    with open(out) as f:
        data = f.read()
    assert "old-secret" not in data and "github.com" in data


def test_passwd_changes_master_password(run):
    init_vault(run)
    add_entry(run)
    result = run(["passwd"], secrets=[MASTER, NEW_MASTER, NEW_MASTER])
    assert result.exit_code == 0, result.output
    assert run(["list"], secrets=[MASTER]).exit_code == 1
    assert "gh-secret" in run(["get", "-s", "github.com", "--show"], secrets=[NEW_MASTER]).output


def test_passwd_with_wrong_current_password_fails(run):
    init_vault(run)
    result = run(["passwd"], secrets=["wrong"])
    assert result.exit_code == 1


def test_breaches_offline_is_not_reported_clean(run, monkeypatch):
    init_vault(run)
    add_entry(run)
    monkeypatch.setattr(cli_module.BreachChecker, "check_password", lambda self, pw: {
        "error": True, "message": "offline", "found": False, "count": 0})
    result = run(["breaches"], secrets=[MASTER])
    assert result.exit_code == 1
    assert "None of your passwords" not in result.output
    assert "internet connection" in result.output


def test_version_shows_package_version(run):
    from vaultkey import __version__
    result = run(["version"])
    assert __version__ in result.output and "Your Name" not in result.output


def test_status_without_vault(run):
    result = run(["status"])
    assert result.exit_code == 0 and "vk init" in result.output


def test_clearer_clears_only_if_unchanged(monkeypatch):
    board = {"value": "secret"}
    monkeypatch.setitem(sys.modules, "pyperclip", types.SimpleNamespace(
        copy=lambda text: board.__setitem__("value", text),
        paste=lambda: board["value"],
    ))

    captured = {}

    class FakePopen:
        def __init__(self, command, **kwargs):
            captured["command"] = command
            self.stdin = io.BytesIO()
            self.stdin.close = lambda: captured.__setitem__("payload", self.stdin.getvalue())

    monkeypatch.setattr(helpers.subprocess, "Popen", FakePopen)
    clipboard._start_clearer("secret", 0)

    assert "_clear-clipboard" in captured["command"][-1]
    payload = json.loads(captured["payload"])
    assert "secret" not in captured["payload"].decode()  # only a keyed fingerprint is passed

    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(payload)))
    clipboard.run_clearer()
    assert board["value"] == ""

    board["value"] = "something the user copied later"
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(payload)))
    clipboard.run_clearer()
    assert board["value"] == "something the user copied later"


def test_helper_ignores_modules_in_the_working_directory(tmp_path):
    # A pyperclip.py where the user happens to run `vk cp` must not be imported
    (tmp_path / "pyperclip.py").write_text(
        "open('PWNED', 'w').close()\n"
        "def paste(): return ''\n"
        "def copy(text): pass\n"
    )
    job = json.dumps({"timeout": 0, "key": "00", "fingerprint": "x", "restore": ""})
    subprocess.run(helpers.helper_command("_clear-clipboard"), input=job.encode(),
                   cwd=str(tmp_path), capture_output=True, timeout=60)
    assert not (tmp_path / "PWNED").exists()


def _json(result):
    text = result.output
    start = min(i for i in (text.find("["), text.find("{")) if i >= 0)
    return text[start:]


def test_passwd_offers_to_delete_copies_with_an_old_password(run, vault_path):
    init_vault(run)
    replaced = vault_path + ".replaced-20250101_000000"
    PasswordManager(replaced).create_vault("the old vault's password")
    kept = vault_path + ".before-restore-20260101_000000"
    shutil.copy2(vault_path, kept)

    result = run(["passwd"], secrets=[MASTER, NEW_MASTER, NEW_MASTER], input="y\n")
    assert result.exit_code == 0, result.output
    output = " ".join(result.output.split())
    assert "Re-encrypted 1 copy kept by 'vk restore'" in output
    assert "still open with an earlier master password" in output
    assert not os.path.exists(replaced)
    assert os.path.exists(kept)
    assert run(["list"], secrets=[NEW_MASTER], vault=kept).exit_code == 0
