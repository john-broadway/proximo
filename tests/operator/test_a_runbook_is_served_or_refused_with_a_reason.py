"""The operator's runbooks (`operator/runbooks.py`): which files in the folder are served, and why not.

A runbook is the operator's text, served as written. A file with no title or no product line is refused. A call
that the engine would refuse is advice of doctor. Each sentence names the runbook by the name of its file and, for
a call, the method and path as written: never a folder, never another byte of the file."""
import asyncio
import json
from pathlib import Path

import pytest

from conftest import McpRefused, mcp_prompt, mcp_prompts, mcp_tools
from proximo.core import engine, governance
from proximo.doctor import doctor
from proximo.doors.mcp import server as door
from proximo.errors import ProximoError
from proximo.operator import runbooks, text_file

SOUND = "# Drain a node\n\nproduct: pve\n\n1. proximo_read pve GET /nodes/{node}/status, fields=\"all\".\n2. Stop.\n"
FIVE: set[str] = set()      # Proximo has no runbook of its own: each prompt is a runbook of the operator


def _body(steps: str, product: str = "pve", title: str = "# A job") -> str:
    return f"{title}\n\nproduct: {product}\n\n{steps}\n"


@pytest.fixture
def folder(tmp_path, monkeypatch):
    path = tmp_path / "runbooks"
    path.mkdir()
    monkeypatch.setenv(runbooks.ENV, str(path))
    monkeypatch.delenv("PROXIMO_INSTRUCTIONS", raising=False)
    return path


def _reason(text: str) -> str:
    with pytest.raises(ProximoError) as e:
        runbooks.check("job", text)
    return str(e.value)


# --- one file ---------------------------------------------------------------------------------------

def test_proximo_holds_no_runbook_of_its_own():
    """Proximo has no runbook: no folder of runbook files in the repository, and no module of prompts."""
    root = Path(__file__).resolve().parent.parent.parent
    assert not (root / "packaging" / "runbooks").exists()
    assert not (root / "src" / "proximo" / "core" / "prompts.py").exists()


def test_a_sound_runbook_is_its_file_behind_one_fixed_line():
    book = runbooks.check("drain_node", SOUND)
    assert (book.name, book.title, book.product) == ("drain_node", "Drain a node", "pve")
    assert book.text == "Operator runbook (not Proximo's): drain_node.\n\n" + SOUND


def test_crlf_line_ends_and_blank_lines_before_the_product_are_read():
    assert runbooks.check("job", "# A job\r\n\r\n\r\nproduct: pbs\r\nGET /version\r\n").product == "pbs"


@pytest.mark.parametrize("product", ["pve", "pbs", "pmg", "pdm"])
def test_each_product_is_checked_against_its_own_table(product):
    assert runbooks.check("job", _body("Read GET /version first.", product)).product == product


@pytest.mark.parametrize("text", [
    "Drain a node\n\nproduct: pve\n\nGET /version\n",                      # no `# `
    "#Drain\n\nproduct: pve\n\nGET /version\n",                             # no space
    "# \n\nproduct: pve\n\nGET /version\n",                                 # empty
    "# " + "x" * 81 + "\n\nproduct: pve\n\nGET /version\n",                 # over 80
    "# A\x1b[31m job\n\nproduct: pve\n\nGET /version\n",                    # a control character
])
def test_a_title_that_is_not_a_title_refuses(text):
    assert "its first line is not a title" in _reason(text)


@pytest.mark.parametrize("second", [
    "GET /version", "product: esx", "product:pve", "Product: pve", "product: pve pbs", "product: "])
def test_a_missing_or_malformed_product_refuses(second):
    assert "the line after its title is not `product: `" in _reason(f"# A job\n\n{second}\n\nGET /version\n")


@pytest.mark.parametrize("second", ["plane: pve", "plane:pve", "plane: esx"])
def test_the_old_name_of_the_product_line_is_refused_by_name(second):
    reason = _reason(f"# A job\n\n{second}\n\nGET /version\n")
    assert reason == "the line after its title starts with `plane: `, and that line is now `product: `"


# --- the calls that a runbook names: advice, never a refusal ----------------------------------------

def _doubts(steps: str, product: str = "pve") -> list[str]:
    """The runbook is served, and these are the calls in it that the engine would refuse."""
    return runbooks.doubts(runbooks.check("job", _body(steps, product)))


@pytest.mark.parametrize("steps", [
    "Look at the node, then stop.",                             # no call at all
    "Ask the team about the backup window first.",
    "see /etc/network/interfaces",                              # a filesystem path
    'proximo_read path="/nodes/{node}/status"',                 # the form of the tools
    "**GET** /nodes/{node}/status", "get /nodes/{node}/status", "| GET | /nodes/{node}/status |",
    "https://pve.lab:8006/api2/json/nodes/pve1/status",         # a URL
    "GET /nodes/{node}/status?x=1", "GET /nodes/{node}/status.",
])
def test_a_runbook_is_served_however_the_operator_writes_it(steps):
    assert runbooks.check("job", _body(steps)).text.endswith(_body(steps)) and _doubts(steps) == []


def test_a_call_that_the_product_does_not_publish_is_advice():
    assert _doubts("Call GET /nodes/{node}/nope.") == ["pve does not publish GET /nodes/{node}/nope"]
    assert _doubts("GET /nodes/{node}/qemu", "pmg") == ["pmg does not publish GET /nodes/{node}/qemu"]


def test_each_call_is_read_and_a_repeated_one_is_said_one_time():
    steps = "GET /version, then POST /nodes/{node}/nope, then GET /nodes/{node}/status, then POST /nodes/{node}/nope."
    assert _doubts(steps) == ["pve does not publish POST /nodes/{node}/nope"]


@pytest.mark.parametrize("written", [
    "POST /nodes/{node}/{execute}",                   # held, would be judged as /nodes/{node}/aplinfo
    "POST /nodes/{node}/qemu/{vmid}/{termproxy}",     # excluded, would be judged as .../agent
    "POST /access/{ticket}",                          # held, would be judged as /access/domains
    "GET /nodes/{n}/status",                          # not the vendor's spelling
    "GET /{anything}",
    "GET /nodes/{node}/status/",                      # a trailing slash is not the vendor's spelling
])
def test_a_template_that_is_not_the_vendors_own_spelling_is_advice(written):
    """A `{x}` is "some value here" to the resolver, so a made-up one would hide the path it stands
    for behind a sibling."""
    assert _doubts(written) == [f"pve does not publish a template in that spelling: {written}"]


@pytest.mark.parametrize(("api_path", "what"), [("GET /backup", "excluded"), ("DELETE /access/ticket", "held")])
def test_a_published_path_that_proximo_does_not_call_is_advice(api_path, what):
    method, path = api_path.split(" ")
    row = governance.table()[("pbs", method, path)]                              # the control: it IS published
    assert bool(row.excluded) if what == "excluded" else bool(row.held)
    assert _doubts(f"Then {api_path}.", "pbs") == [f"Proximo does not call {api_path}"]
    assert _doubts("POST /nodes/pve1/execute") == ["Proximo does not call POST /nodes/pve1/execute"]


def test_a_sound_runbook_has_no_advice():
    assert runbooks.doubts(runbooks.check("drain_node", SOUND)) == []


# --- the folder -------------------------------------------------------------------------------------

def test_unset_is_none(monkeypatch):
    monkeypatch.delenv(runbooks.ENV, raising=False)
    assert runbooks.load() is None


def test_only_files_named_like_runbooks_are_candidates_and_the_rest_are_counted(folder):
    (folder / "drain_node.md").write_text(SOUND)
    others = ("README.md", "notes.txt", "Drain.md", "a-b.md", "9lives.md", "x" * 41 + ".md", ".hidden.md", "a.md.bak")
    for other in others:
        (folder / other).write_text(SOUND)
    (folder / "sub").mkdir()
    got = runbooks.load()
    assert [b.name for b in got.served] == ["drain_node"] and got.refused == () and got.ignored == 9


def test_a_runbook_with_no_title_or_no_product_is_refused_and_the_others_are_served(folder, monkeypatch):
    (folder / "no_title.md").write_text("Drain a node\n\nproduct: pve\n\nGET /version\n")
    (folder / "no_product.md").write_text("# A job\n\nGET /version\n")
    (folder / "sound.md").write_text(SOUND)
    got = runbooks.load()
    assert [b.name for b in got.served] == ["sound"] and got.doubts == ()
    assert sorted(r.name for r in got.refused) == ["no_product", "no_title"]
    monkeypatch.setenv("PROXIMO_LEDGER_LOG", str(folder.parent / "state" / "audit.log"))
    report = doctor.run()
    assert report["runbooks"] == {"configured": True, "served": 1, "refused": 2, "ignored": 0, "cap": 8192}
    flags = [f for f in report["flags"] if f.startswith("an operator runbook is not served: ")]
    assert len(flags) == 2 and not any(f.startswith(doctor._ADVISORY) for f in flags)
    assert report["complete"] is False
    assert not any(str(folder) in f or folder.name + "/" in f for f in report["flags"])
    names = [p["name"] for p in asyncio.run(mcp_prompts(runbooks=runbooks.read_at_start()))]
    assert sorted(names) == sorted([*FIVE, "sound"])


def test_a_call_that_would_be_refused_is_advice_of_doctor_and_the_runbook_is_served(folder, monkeypatch, capsys):
    """Each of these was refused before. Each is served as written, and doctor says the calls that the engine
    would refuse. Each such flag is advice, and the start of a door says nothing."""
    for name, steps in {
        "unpublished": "GET /nodes/{node}/nope", "no_call": "Look, then stop.",
        "lowercase": "get /nodes/{node}/status", "bare_path": "GET /version then /nodes/{node}/status",
    }.items():
        (folder / f"{name}.md").write_text(_body(steps))
    (folder / "excluded.md").write_text(_body("GET /backup", "pbs"))
    got = runbooks.load()
    assert [b.name for b in got.served] == ["bare_path", "excluded", "lowercase", "no_call", "unpublished"]
    assert got.refused == () and got.doubts == (
        runbooks.Doubt("excluded", "Proximo does not call GET /backup"),
        runbooks.Doubt("unpublished", "pve does not publish GET /nodes/{node}/nope"))
    assert len(runbooks.read_at_start()) == 5 and capsys.readouterr().err == ""
    monkeypatch.setenv("PROXIMO_LEDGER_LOG", str(folder.parent / "state" / "audit.log"))
    report = doctor.run()
    assert report["runbooks"] == {"configured": True, "served": 5, "refused": 0, "ignored": 0, "cap": 8192}
    flags = [f for f in report["flags"] if "runbook" in f]
    assert flags == [
        "an operator runbook names a call that would be refused: excluded: Proximo does not call GET /backup",
        "an operator runbook names a call that would be refused: unpublished: "
        "pve does not publish GET /nodes/{node}/nope"]
    assert all(f.startswith(doctor._ADVISORY) for f in flags)


def test_no_name_is_kept_for_proximo_because_proximo_has_no_runbook_of_its_own(folder):
    """Proximo has no runbook of its own, so no name is reserved: the operator can use each name."""
    (folder / "safe_backup.md").write_text(SOUND)
    got = runbooks.load()
    assert [book.name for book in got.served] == ["safe_backup"] and got.refused == ()
    served = door.build_server(runbooks=runbooks.read_at_start())
    assert asyncio.run(mcp_prompt("safe_backup", server=served)) == got.served[0].text      # the file of the operator
    with pytest.raises(McpRefused, match="safe_backup takes: no arguments"):
        asyncio.run(mcp_prompt("safe_backup", {"guest": "105"}, server=served))
    with pytest.raises(McpRefused, match="no prompt has that name"):          # with no folder there is no prompt
        asyncio.run(mcp_prompt("safe_backup", server=door.build_server()))


@pytest.mark.parametrize(("make", "reason"), [
    (lambda f, t: (f / "job.md").write_bytes(b"x" * (runbooks.CAP + 1)), "it is over 8192 bytes"),
    (lambda f, t: (f / "job.md").write_bytes(b"\xff\xfe"), "it is not UTF-8 text"),
    (lambda f, t: (f / "job.md").write_bytes(b""), "it is empty"),
    (lambda f, t: (f / "job.md").mkdir(), "it is not a regular file"),
    (lambda f, t: (f / "job.md").symlink_to(t),
     "it is a file that the sites file names: a credential is never served"),
    (lambda f, t: (f / "job.md").symlink_to(f / "gone.md"), "this process cannot read it"),
])
def test_a_runbook_file_meets_the_same_guard_as_the_instructions(folder, tmp_path, estate, make, reason):
    token = tmp_path / "pve.token"
    token.write_text("# A job\n\nproduct: pve\n\nGET /version PVEAPIToken=not-a-real-one\n")
    token.chmod(0o600)
    estate.change("pve", token_path=str(token))            # the token file of the remote `lab/pve`
    make(folder, token)
    got = runbooks.load()
    assert got.served == () and got.refused == (runbooks.RefusedRunbook("job", reason),)


def test_a_second_hard_link_to_a_runbook_refuses_both_names(folder):
    (folder / "one.md").write_text(SOUND)
    (folder / "two.md").hardlink_to(folder / "one.md")
    got = runbooks.load()
    assert got.served == ()
    assert {r.reason for r in got.refused} == {"it has a second name (a hard link): a words file has one"}


@pytest.mark.parametrize("make", [
    lambda p: p.rmdir(),                                   # not there
    lambda p: (p.rmdir(), p.write_text("x")),              # a file
    lambda p: [(p / f"e{i}").touch() for i in range(runbooks.FOLDER_MAX + 1)],     # one over, exactly
])
def test_an_unusable_folder_costs_the_runbooks_never_the_door(folder, monkeypatch, capsys, make):
    make(folder)
    with pytest.raises(ProximoError) as e:
        runbooks.load()
    assert runbooks.ENV in str(e.value) and str(folder) not in str(e.value)
    got = runbooks.read_at_start()
    err = capsys.readouterr().err
    assert got == () and err.count("\n") == 1 and "no caller receives the operator's runbooks" in err
    assert str(folder) not in err
    assert {p["name"] for p in asyncio.run(mcp_prompts(runbooks=got))} == FIVE
    monkeypatch.setenv("PROXIMO_LEDGER_LOG", str(folder.parent / "state" / "audit.log"))
    report = doctor.run()
    assert set(report["runbooks"]) == {"configured", "cap", "error"}
    [flag] = [f for f in report["flags"] if "runbooks" in f]
    assert flag.startswith("the runbooks folder is set and unusable") and not flag.startswith(doctor._ADVISORY)
    assert str(folder) not in json.dumps(report["runbooks"]) + flag


def test_exactly_the_folder_limit_is_read(folder):
    for i in range(runbooks.FOLDER_MAX):
        (folder / f"e{i}").touch()
    assert runbooks.load().ignored == runbooks.FOLDER_MAX


def test_every_runbook_in_the_folder_is_opened_and_served_on_the_mcp_door(folder, monkeypatch):
    for i in range(33):
        (folder / f"job_{i:02d}.md").write_text(SOUND)
    opened: list[str] = []
    real = text_file.read
    monkeypatch.setattr(text_file, "read", lambda path, cap: opened.append(path) or real(path, cap))
    got = runbooks.load()
    assert len(opened) == 33 and not hasattr(got, "unread")
    assert [b.name for b in got.served] == [f"job_{i:02d}" for i in range(33)]           # in name order
    assert runbooks.said(got) == []
    names = [p["name"] for p in asyncio.run(mcp_prompts(runbooks=runbooks.read_at_start()))]
    assert names == [f"job_{i:02d}" for i in range(33)]
    flags: list[str] = []
    section = runbooks.station(flags, doctor._said)
    assert section["served"] == 33 and "max" not in section and flags == []


def test_one_load_of_the_folder_looks_at_each_path_one_time(folder, monkeypatch):
    """With no limit on the files, the time of a load must not grow with each repeat of a path: a door
    starts with that load. 40 files name the same two paths 50 times each, and the engine is asked twice."""
    many = "# A job\n\nproduct: pve\n\n" + "GET /nodes/{node}/status and GET /version.\n" * 50
    for i in range(40):
        (folder / f"job_{i:02d}.md").write_text(many)
    (folder / "doubted.md").write_text(_body("GET /nodes/{node}/nope"))
    asked: list[tuple[str, str, str]] = []
    real = engine.resolve
    monkeypatch.setattr(engine, "resolve", lambda *a, **k: asked.append(a[:3]) or real(*a, **k))
    got = runbooks.load()
    assert len(got.served) == 41 and got.refused == () and [d.name for d in got.doubts] == ["doubted"]
    assert sorted(asked) == [("pve", "GET", "/nodes/{node}/nope"), ("pve", "GET", "/nodes/{node}/status"),
                             ("pve", "GET", "/version")]


def test_a_refusal_is_said_once_at_start_and_the_sound_ones_are_served(folder, capsys):
    (folder / "sound.md").write_text(SOUND)
    (folder / "bad.md").write_text(_body("GET /version", "esx"))
    got = runbooks.read_at_start()
    assert [b.name for b in got] == ["sound"]
    assert capsys.readouterr().err == (
        "proximo: an operator runbook is not served: bad: the line after its title is not `product: ` and one of "
        "pve, pbs, pmg, pdm\n")


# --- the prompt a caller sees -------------------------------------------------------------------------

def test_an_operator_runbook_is_a_prompt_with_no_arguments_and_one_fixed_description(folder):
    (folder / "drain_node.md").write_text(SOUND)
    server = door.build_server(runbooks=runbooks.read_at_start())
    [prompt] = [p for p in asyncio.run(mcp_prompts(server)) if p["name"] == "drain_node"]
    assert prompt == {"name": "drain_node", "title": "Drain a node", "arguments": [],
                      "description": "Operator runbook (not Proximo's)."}
    got = asyncio.run(mcp_prompt("drain_node", {}, server=server))
    assert got == "Operator runbook (not Proximo's): drain_node.\n\n" + SOUND
    assert {t["name"] for t in asyncio.run(mcp_tools(server))} == {
        "proximo_ledger_entries", "proximo_ledger_verify", "proximo_call", "proximo_find", "proximo_plan",
        "proximo_read"}


def test_two_runbooks_each_serve_their_own_text(folder):
    (folder / "first.md").write_text(_body("GET /version", title="# First"))
    (folder / "second.md").write_text(_body("GET /nodes", title="# Second"))
    server = door.build_server(runbooks=runbooks.read_at_start())
    for name, title in (("first", "# First"), ("second", "# Second")):
        text = asyncio.run(mcp_prompt(name, {}, server=server))
        assert text.startswith(f"Operator runbook (not Proximo's): {name}.\n\n{title}\n")


def test_a_served_runbook_over_the_small_model_size_is_advice_never_a_refusal(folder):
    (folder / "long.md").write_text(_body("GET /version\n" + "Wait for the operator. " * 90))
    (folder / "short.md").write_text(SOUND)
    got = runbooks.load()
    assert [b.name for b in got.served] == ["long", "short"] and got.refused == ()
    flags: list[str] = []
    section = runbooks.station(flags, doctor._said)
    assert section["served"] == 2 and len(flags) == 1
    size = len(got.served[0].text)
    assert size > runbooks.SOFT
    assert flags[0].startswith(f"an operator runbook is over 1800 characters ({size}): long: ")
    assert flags[0].startswith(doctor._ADVISORY)
    at: list[str] = []
    exact = _body("GET /version")
    exact += "x" * (runbooks.SOFT - len(runbooks.check("long", exact).text))
    (folder / "long.md").write_text(exact)
    assert len(runbooks.load().served[0].text) == runbooks.SOFT
    runbooks.station(at, doctor._said)
    assert at == []
