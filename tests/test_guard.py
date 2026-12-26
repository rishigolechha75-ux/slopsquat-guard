import subprocess
import sys

import pytest

from slopguard import cli, sources
from slopguard.guard import BLOCK, HOLD, OK, Approvals, Guard
from slopguard.names import Popular
from slopguard.proxy import make_server, running

from .fake import PyPI

OLD = 2000


@pytest.fixture
def pypi():
    p = PyPI()
    p.add("requests", {"1.0": OLD, "2.0": 100, "3.0": 2}, needs=["urllib3"])
    p.add("urllib3", {"1.0": OLD})
    p.add("quiet-tool", {"1.0": 400})
    p.add("brand-new", {"1.0": 3})
    p.add("requestz", {"1.0": 200})
    p.add("reqests", {f"1.{i}": OLD - i for i in range(6)})
    p.add("wants-new", {"1.0": 400}, needs=["brand-new"])
    p.add("half-bad", {"1.0": 500, "1.1": 400, "1.2": 300})
    p.pages["empty"] = {"name": "empty", "files": [], "versions": []}
    yield p
    p.server.shutdown()


@pytest.fixture
def guard(pypi, tmp_path):
    return Guard(
        Popular(["requests", "urllib3", "python-dateutil", "numpy"]),
        {"evil": None, "Half_Bad": ["1.1"]},
        sources.Index(pypi.url), Approvals(tmp_path / "allowed.json"),
    )  # fmt: skip


@pytest.mark.parametrize(("name", "verdict", "words"), [
    ("requests", OK, "1 new"),
    ("Quiet_Tool", OK, "fine"),
    ("made-up-name", BLOCK, "does not exist"),
    ("evil", BLOCK, "malicious"),
    ("sqlite3", BLOCK, "part of Python"),
    ("../etc", BLOCK, "not a valid"),
    ("brand-new", HOLD, "3 days old"),
    ("requestz", HOLD, "one letter away from requests"),
    ("reqests", OK, "fine"),  # similar, but old and with many releases
    ("empty", HOLD, "no files"),
])  # fmt: skip
def test_verdicts(guard, name, verdict, words):
    d = guard.check(name)
    assert d.verdict == verdict and words in d.why


def files(d):
    return [f["filename"].split("-")[1] for f in d.page["files"]]


def test_new_releases_are_left_out(guard):
    assert files(guard.check("requests")) == ["1.0", "2.0"]


def test_only_the_bad_versions_are_left_out(guard):
    assert files(guard.check("half-bad")) == ["1.0", "1.2"]


def test_an_approval_lets_a_held_package_in_but_not_a_malicious_one(guard):
    guard.approvals.add("Brand_New", "read it")
    guard.approvals.add("evil", "")
    guard.approvals.add("half-bad", "")
    assert guard.check("brand-new").verdict == OK and guard.check("evil").verdict == BLOCK
    assert files(guard.check("half-bad")) == ["1.0", "1.2"]
    assert guard.approvals.remove("brand-new") and guard.check("brand-new").verdict == HOLD


def test_a_missing_name_gets_a_suggestion(guard):
    assert guard.check("reqeusts").suggestion == "requests"
    assert guard.check("dateutil").suggestion == "python-dateutil"
    assert guard.check("nothing-like-it").suggestion is None


def test_no_answer_from_pypi_is_never_a_yes(guard, pypi):
    pypi.down = True
    with pytest.raises(sources.Unavailable):
        guard.check("requests")


def pip(url, tmp_path, *names):
    r = subprocess.run(
        [sys.executable, "-m", "pip", "install", "--isolated", "--no-cache-dir", "--target",
         str(tmp_path / "site"), "--index-url", url, "--disable-pip-version-check", *names],
        capture_output=True, text=True, timeout=90,
    )  # fmt: skip
    site = tmp_path / "site"
    return r.returncode, r.stdout + r.stderr, {p.name for p in site.glob("*.py")} if (
        site.exists()) else set()


def test_pip_installs_the_newest_old_enough_release(guard, tmp_path):
    with running(make_server(guard)) as url:
        code, _, got = pip(url, tmp_path, "requests")
    assert code == 0 and got == {"requests.py", "urllib3.py"}
    assert "2.0" in (tmp_path / "site" / "requests.py").read_text()


@pytest.mark.parametrize("name", ["made-up-name", "wants-new", "requests==3.0", "half-bad==1.1"])
def test_pip_cannot_install_what_is_stopped(guard, tmp_path, name):
    """wants-new is fine by itself but needs a package that is not."""
    with running(make_server(guard)) as url:
        code, _, got = pip(url, tmp_path, name)
    assert code != 0 and not got


def test_the_reason_is_reported(guard, tmp_path):
    """pip itself only says that it found nothing."""
    seen = []
    with running(make_server(guard, on_decision=seen.append)) as url:
        pip(url, tmp_path, "wants-new")
    assert [(d.name, d.verdict) for d in seen] == [("wants-new", OK), ("brand-new", HOLD)]


def test_proxy_answers(guard, pypi):
    from urllib.error import HTTPError
    from urllib.request import urlopen

    with running(make_server(guard)) as url:
        page = urlopen(url + "Quiet_Tool").read().decode()
        assert "#sha256=" in page and 'data-requires-python="&gt;=3.8"' in page
        for path, code in (("made-up/", 403), ("a%0d%0aX:y/", 403), ("../x", 404)):
            with pytest.raises(HTTPError) as e:
                urlopen(url + path)
            assert e.value.code == code
        pypi.down = True
        with pytest.raises(HTTPError) as e:
            urlopen(url + "urllib3/")
        assert e.value.code == 503


def test_the_reason_cannot_add_headers():
    from slopguard.guard import Decision

    class Rude:
        def check(self, name):
            return Decision(name, HOLD, "x\r\nSet-Cookie: a=b")

    import http.client

    server = make_server(Rude())
    with running(server):
        c = http.client.HTTPConnection("127.0.0.1", server.server_port)
        c.request("GET", "/simple/x/")
        assert c.getresponse().getheader("Set-Cookie") is None


def test_command_line(guard, monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("SLOPGUARD_HOME", str(tmp_path))
    monkeypatch.setattr(cli, "default_guard", lambda rules: guard)
    assert cli.main(["check", "requests"]) == 0
    (tmp_path / "answer.md").write_text("Run `pip install requests made-up-name` first.")
    assert cli.main(["check", "--text", str(tmp_path / "answer.md")]) == 1
    out = capsys.readouterr().out
    assert "BLOCK  made-up-name" in out and "ok     requests" in out
    show = "import os; print(os.environ['PIP_INDEX_URL'], 'PIP_EXTRA_INDEX_URL' in os.environ)"
    monkeypatch.setenv("PIP_EXTRA_INDEX_URL", "https://elsewhere.example/simple")
    assert cli.main(["run", "--", sys.executable, "-c", show]) == 0
    assert cli.main(["run", "--", sys.executable, "-c", "raise SystemExit(7)"]) == 7
    assert cli.main(["allow", "x"]) == 0 and cli.main(["forget", "x"]) == 0
    assert cli.main(["forget", "x"]) == 1


def test_lists_are_kept_and_reused(monkeypatch, tmp_path):
    monkeypatch.setenv("SLOPGUARD_HOME", str(tmp_path))
    answers = [b'{"a": null}', None]
    monkeypatch.setattr(sources, "get", lambda url: answers.pop(0))
    assert sources.malware() == {"a": None} and sources.malware() == {"a": None}
    assert len(answers) == 1
    assert sources.cached_json("malware.json", "u", 0) == {"a": None}  # old copy, source gone
    monkeypatch.setattr(sources, "get", lambda url: None)
    with pytest.raises(sources.Unavailable):
        sources.popular_names()
