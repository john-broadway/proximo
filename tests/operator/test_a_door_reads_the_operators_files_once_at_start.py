"""The reads at a door's start: the instructions (`operator.instructions.read_at_start`), the runbooks
(`operator.runbooks.read_at_start`) and the cap variables (`operator.settings.say_not_read`). Each is read one
time, and each refusal is said one time on stderr."""
import pytest

from proximo.operator import instructions, runbooks, settings

TEXT = "Every call names a target.\n"
BOOK = "# Drain a node\n\nproduct: pve\n\n1. proximo_read pve GET /nodes/{node}/status.\n"


@pytest.fixture
def rules(tmp_path, monkeypatch):
    for name in (instructions.ENV, instructions.OLD, runbooks.ENV, *settings.CAPS):
        monkeypatch.delenv(name, raising=False)
    folder = tmp_path / "words"
    folder.mkdir()
    path = folder / "rules.md"
    path.write_text(TEXT)
    return path


def test_nothing_set_is_none_and_silent(rules, capsys):
    assert instructions.read_at_start() is None
    assert runbooks.read_at_start() == ()
    settings.say_not_read()
    assert capsys.readouterr().err == ""


def test_a_good_file_is_the_text_and_silent(rules, monkeypatch, capsys):
    monkeypatch.setenv(instructions.ENV, str(rules))
    assert instructions.read_at_start() == TEXT
    assert capsys.readouterr().err == ""


def test_a_refused_file_is_said_once_on_stderr_and_never_where(rules, monkeypatch, capsys):
    rules.write_bytes(b"\xff\xfe")
    monkeypatch.setenv(instructions.ENV, str(rules))
    assert instructions.read_at_start() is None
    err = capsys.readouterr().err
    assert err.count("\n") == 1
    assert err.startswith("proximo: PROXIMO_INSTRUCTIONS is not UTF-8 text; no caller receives the instructions")
    assert str(rules) not in err and rules.name not in err


def test_the_old_name_is_said_at_start(rules, monkeypatch, capsys):
    monkeypatch.setenv(instructions.OLD, str(rules))
    assert instructions.read_at_start() is None
    assert capsys.readouterr().err == ("proximo: PROXIMO_MCP_INSTRUCTIONS is set and is not read: "
                                       "the variable is PROXIMO_INSTRUCTIONS\n")


def test_a_good_folder_is_its_runbooks_and_silent(rules, monkeypatch, capsys):
    folder = rules.parent / "books"
    folder.mkdir()
    (folder / "drain_node.md").write_text(BOOK)
    monkeypatch.setenv(runbooks.ENV, str(folder))
    got = runbooks.read_at_start()
    assert [book.name for book in got] == ["drain_node"]
    assert capsys.readouterr().err == ""


def test_an_unreadable_folder_is_said_once_and_serves_none(rules, monkeypatch, capsys):
    monkeypatch.setenv(runbooks.ENV, str(rules.parent / "absent"))
    assert runbooks.read_at_start() == ()
    err = capsys.readouterr().err
    assert err.count("\n") == 1
    assert err.startswith("proximo: PROXIMO_RUNBOOKS_DIR does not name a folder")
    assert err.rstrip().endswith("no caller receives the operator's runbooks until it is fixed")


def test_a_set_cap_is_said_once(rules, monkeypatch, capsys):
    monkeypatch.setenv("PROXIMO_RAW_MAX_BYTES", "100")
    settings.say_not_read()
    assert capsys.readouterr().err == "proximo: PROXIMO_RAW_MAX_BYTES is set and is not read: every answer is whole\n"
