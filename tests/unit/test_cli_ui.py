"""CLI UI (10.2): pretty for humans, plain/JSON unchanged for scripts."""
import io
import json

from apex.cli.main import main
from apex.cli.ui import Spinner, Style, color_enabled, pretty_enabled


def test_banner_has_logo_and_wordmark():
    banner = Style(True).banner()
    assert "APEX" in banner and "Authorization Pentesting Explorer" in banner
    assert "\033[38;2;" in banner  # truecolor half-block logo
    assert "▀" in banner or "▄" in banner


def test_no_color_and_plain_disable_ansi(monkeypatch):
    monkeypatch.setenv("NO_COLOR", "1")
    assert not color_enabled(color="always")
    assert not pretty_enabled(plain=True, color="always")
    assert not pretty_enabled(json_mode=True, color="always")
    assert pretty_enabled(color="always")


def test_card_table_badge_alignment():
    style = Style(False, width=80)
    card = style.card("Scan summary", [style.kv("Endpoints", 12)])
    assert "╭─ Scan summary" in card and "Endpoints" in card
    table = style.table(["STATE", "TYPE"], [["CONFIRMED", "BOLA"],
                                             ["LIKELY", "BFLA"]])
    lines = table.splitlines()
    assert lines[2].index("BOLA") == lines[3].index("BFLA")
    assert "CONFIRMED" in Style(True).badge("CONFIRMED")


def test_spinner_silent_off_tty():
    stream = io.StringIO()
    with Spinner("scanning", enabled=True, stream=stream):
        pass
    assert stream.getvalue() == ""


def test_discover_plain_unchanged_and_pretty(capsys):
    assert main(["discover", "--spec", "examples/openapi.json"]) == 0
    plain = capsys.readouterr().out
    assert " :: " in plain and "\033[" not in plain
    assert main(["discover", "--spec", "examples/openapi.json",
                 "--color", "always", "--no-banner"]) == 0
    pretty = capsys.readouterr().out
    assert "Attack-surface candidates" in pretty and "\033[" in pretty


def test_discover_json_alias_pure(capsys):
    assert main(["discover", "--spec", "examples/openapi.json",
                 "--json", "--color", "always"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert isinstance(data, list) and data


def test_friendly_error_exit_2(capsys):
    assert main(["discover", "--spec", "nope.json"]) == 2
    err = capsys.readouterr().err
    assert "hint:" in err and "apex --help" in err


def test_help_examples(capsys):
    try:
        main(["--help"])
    except SystemExit as exc:
        assert exc.code == 0
    out = capsys.readouterr().out
    assert "examples:" in out and "apex scan" in out and "--plain" in out
