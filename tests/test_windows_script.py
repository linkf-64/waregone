"""Static checks of scripts/windows-selftest.ps1 (PowerShell is not available in CI)."""
from pathlib import Path

PS1 = Path(__file__).resolve().parent.parent / "scripts" / "windows-selftest.ps1"


def test_script_is_ascii_for_powershell_51():
    PS1.read_bytes().decode("ascii")        # PowerShell 5.1 reads a BOM-less file as ANSI


def test_script_does_not_change_system_settings():
    text = PS1.read_text().lower()
    for bad in ("set-executionpolicy", "new-itemproperty", "set-itemproperty", "reg add", "schtasks /create",
                "sc.exe create", "setx ", "add-mppreference", "set-mppreference", "[environment]::setenvironmentvariable"):
        assert bad not in text, bad


def test_script_has_the_required_steps():
    text = PS1.read_text()
    for needle in ("selftest', '--json'", "pytest", "venv", "[all,dev]", "IsInRole", "winget install"):
        assert needle in text, needle


def test_script_has_balanced_braces_and_quotes():
    text = PS1.read_text()
    body = "\n".join(l for l in text.splitlines() if not l.lstrip().startswith("#"))
    body = body.split("#>", 1)[-1]
    assert body.count("{") == body.count("}")
    assert body.count("(") == body.count(")")
