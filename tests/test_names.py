import random

import pytest
from hypothesis import given
from hypothesis import strategies as st

from slopguard.extract import from_commands, from_requirements
from slopguard.names import Popular, normalise, one_apart
from slopguard.sources import version_of

POPULAR = Popular(["requests", "numpy", "python-dateutil", "beautifulsoup4", "scikit-learn", "six"])


@pytest.mark.parametrize(("name", "twin"), [
    ("request", "requests"), ("reqeusts", "requests"), ("requestss", "requests"),
    ("numpi", "numpy"), ("dateutil-python", "python-dateutil"),
    ("pythondateutil", "python-dateutil"),
    ("requests-api", "requests"), ("py-requests", "requests"), ("pyrequests", "requests"),
    ("beautifulsoupa", "beautifulsoup4"), ("sc1kit-learn", "scikit-learn"),
    ("numpy", None), ("sax", None), ("flask", None), ("requests-oauthlib", None),
])  # fmt: skip
def test_imitations(name, twin):
    found = POPULAR.imitates(name)
    assert (found and found[0]) == twin


def slow_distance_is_one(a, b):
    """Every edit of ``a``, tried in turn."""
    letters = set(b)
    edits = {a[:i] + a[i + 1 :] for i in range(len(a))}
    edits |= {a[:i] + c + a[i:] for i in range(len(a) + 1) for c in letters}
    edits |= {a[:i] + c + a[i + 1 :] for i in range(len(a)) for c in letters}
    edits |= {a[:i] + a[i + 1] + a[i] + a[i + 2 :] for i in range(len(a) - 1)}
    return a != b and b in edits


@given(st.text("abc", max_size=6), st.text("abc", max_size=6))
def test_one_apart_agrees_with_trying_everything(a, b):
    assert one_apart(a, b) == slow_distance_is_one(a, b) == one_apart(b, a)


def test_the_index_finds_every_near_name():
    rng = random.Random(0)
    names = list({"".join(rng.choices("abc", k=rng.randint(5, 7))) for _ in range(300)})
    index = Popular(names[:100])
    for n in names[100:]:
        near = {p for p in names[:100] if one_apart(n, p)}
        found = {t for c in {n, *(n[:i] + n[i + 1 :] for i in range(len(n)))}
                 for t in index.by_cut.get(c, ()) if one_apart(n, t)}  # fmt: skip
        assert found == near


@pytest.mark.parametrize(("text", "found"), [
    ("Run `pip install flask requests[socks]>=2` now.", ["flask", "requests"]),
    ("$ python3 -m pip install -U --index-url https://x.y/z foo -r req.txt bar", ["foo", "bar"]),
    ("uv add httpx --group dev\npoetry add 'rich<14'\nuvx ruff check", ["httpx", "rich", "ruff"]),
    ("pip install a1 \\\n   b2 && pip install c3; rm x", ["a1", "b2", "c3"]),
    ("pip install ./local git+https://x/y.git . pkg.whl/", []),
    ("You can pip install the package and then relax.", []),
    ("pip install numpy, pandas.", ["numpy", "pandas"]),
    ("pip install <package>", []), ("no commands here", []),
])  # fmt: skip
def test_reading_commands(text, found):
    assert from_commands(text) == found


@given(st.text(max_size=200))
def test_any_text_can_be_read(text):
    from_commands("pip install " + text)
    from_requirements(text)


def test_reading_requirements():
    text = "# c\nflask==3.0  # why\nrequests[socks]>=2; python_version<'4'\n-r more.txt\n\nx @ https://a/b\n"
    assert from_requirements(text) == ["flask", "requests"]


def test_versions_in_file_names():
    assert version_of("My_Pkg-1.2-py3-none-any.whl", "my-pkg") == "1.2"
    assert version_of("my.pkg-1.2rc1.tar.gz", "my-pkg") == "1.2rc1"
    assert version_of("other-1.0.zip", "my-pkg") is None
    assert normalise("My__Pkg.x") == "my-pkg-x"
