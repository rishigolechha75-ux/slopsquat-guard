"""Finds the packages that some text would have you install."""

from __future__ import annotations

import re
import shlex

# Up to the end of the command, but not stopping at a ; inside quotes.
REST = r"""((?:"[^"\n]*"|'[^'\n]*'|[^\n;|&`])+)"""
INSTALL = re.compile(
    rf"(?:python3?\s+-m\s+)?(?:uv\s+)?pip3?\s+install\s+{REST}"
    rf"|(?:uv|poetry|pdm|pipenv|rye)\s+(?:add|install)\s+{REST}"
    r"|(?:uvx|pipx\s+(?:run|install))\s+(\S+)"
)
TAKES_VALUE = {"-r", "--requirement", "-c", "--constraint", "-i", "--index-url", "-e", "--editable",
               "--extra-index-url", "-t", "--target", "-f", "--find-links", "--group", "-G",
               "--python", "-p", "--prefix", "--root"}  # fmt: skip
NAME = re.compile(
    r"([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(?:\[[^\]]*\])?\s*(?:$|[<>=!~;@])"
)
PROSE = set(
    "the a an this that it them these those your my any all some and or then to for with from "
    "in on package packages module library dependencies following required".split()
)


def package(word: str) -> str | None:
    """The name in a requirement such as ``requests[socks]>=2``; None for paths and URLs."""
    if "/" in word or word.startswith((".", "-", "$", "<", "{")) or "://" in word:
        return None
    m = NAME.match(word)
    return m[1] if m and not re.fullmatch(r"[\d.]+", m[1]) else None


def from_commands(text: str) -> list[str]:
    """Packages named in ``pip install`` and similar commands."""
    found: list[str] = []
    text = re.sub(r"\\\r?\n\s*", " ", text)
    for m in INSTALL.finditer(text):
        rest = next(g for g in m.groups() if g).split(" #")[0]
        try:
            words = shlex.split(rest)
        except ValueError:
            words = rest.split()
        skip = False
        for w in words:
            if skip or w in TAKES_VALUE:
                skip = w in TAKES_VALUE and not skip
                continue
            if w.startswith("-"):
                continue
            name = package(w.rstrip(",.:)"))
            if (name is None and "/" not in w) or w.lower().rstrip(",.:") in PROSE:
                break  # an ordinary sentence, not a command
            if name and name not in found:
                found.append(name)
    return found


def from_requirements(text: str) -> list[str]:
    found = []
    for line in text.splitlines():
        line = re.sub(r"(^|\s)#.*", "", line).strip()
        name = package(line) if line else None
        if name and name not in found:
            found.append(name)
    return found
