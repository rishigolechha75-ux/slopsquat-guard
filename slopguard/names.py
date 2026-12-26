"""Package names: tidying them up, and spotting ones that imitate a popular package."""

from __future__ import annotations

import re
import sys
from collections.abc import Iterable

# What people and models write in an import, and what the package is really called.
IMPORT_NAMES = {
    "cv2": "opencv-python", "sklearn": "scikit-learn", "pil": "pillow", "yaml": "pyyaml",
    "bs4": "beautifulsoup4", "dotenv": "python-dotenv", "dateutil": "python-dateutil",
    "skimage": "scikit-image", "serial": "pyserial", "usb": "pyusb", "jwt": "pyjwt",
    "crypto": "pycryptodome", "fitz": "pymupdf", "docx": "python-docx", "pptx": "python-pptx",
    "git": "gitpython", "github": "pygithub", "magic": "python-magic", "telegram":
    "python-telegram-bot", "discord": "discord-py", "zmq": "pyzmq", "openssl": "pyopenssl",
    "mysqldb": "mysqlclient", "psycopg2": "psycopg2-binary", "win32api": "pywin32",
    "googleapiclient": "google-api-python-client", "attr": "attrs", "markdown2": "markdown2",
}  # fmt: skip

EXTRAS = {
    "python", "py", "python3", "py3", "lib", "library", "sdk", "api", "client", "utils", "util",
    "tools", "tool", "core", "dev", "wrapper", "package", "pkg", "module", "official", "plus",
    "pro", "new", "fix", "fixed", "beta", "async", "helper", "helpers", "cli", "binary",
}  # fmt: skip
CONFUSED = str.maketrans("0135", "oles")


def normalise(name: str) -> str:
    """The form PyPI compares names in (PEP 503)."""
    return re.sub(r"[-_.]+", "-", name).lower()


def valid(name: str) -> bool:
    return re.fullmatch(r"[A-Za-z0-9]|[A-Za-z0-9][A-Za-z0-9._-]{0,99}[A-Za-z0-9]", name) is not None


def is_stdlib(name: str) -> bool:
    return name.lower().replace("-", "_") in {m.lower() for m in sys.stdlib_module_names}


def squash(name: str) -> str:
    return name.replace("-", "").translate(CONFUSED)


def one_apart(a: str, b: str) -> bool:
    """True if one insertion, deletion, change or swap of neighbours turns a into b."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) > len(b):
        a, b = b, a
    i = 0
    while i < len(a) and a[i] == b[i]:
        i += 1
    if len(a) < len(b):
        return a[i:] == b[i + 1 :]
    swapped = a[i : i + 2] == b[i : i + 2][::-1] and a[i + 2 :] == b[i + 2 :]
    return a[i + 1 :] == b[i + 1 :] or swapped


def _cuts(s: str) -> set[str]:
    return {s, *(s[:i] + s[i + 1 :] for i in range(len(s)))}


class Popular:
    """The most downloaded packages, indexed so that near misses are quick to find.

    If two names are one edit apart, then cutting at most one letter from each
    gives the same string. So a table of every popular name with each letter
    cut finds all candidates without comparing against every name.
    """

    def __init__(self, names: Iterable[str], imitated: int = 5000):
        ordered = [normalise(n) for n in names]
        self.rank = {n: i for i, n in reversed(list(enumerate(ordered)))}
        self.targets = ordered[:imitated]
        self.by_cut: dict[str, list[str]] = {}
        self.by_squash: dict[str, str] = {}
        self.by_words: dict[frozenset, str] = {}
        for n in reversed(self.targets):
            self.by_squash[squash(n)] = n
            if "-" in n:
                self.by_words[frozenset(n.split("-"))] = n
            for c in _cuts(n):
                self.by_cut.setdefault(c, []).append(n)

    def __contains__(self, name: str) -> bool:
        return name in self.rank

    def imitates(self, name: str) -> tuple[str, str] | None:
        """The popular package that ``name`` could be mistaken for, and what is similar."""
        if name in self.rank:
            return None
        twin = self.by_squash.get(squash(name))
        if twin:
            return twin, "looks almost the same as"
        twin = self.by_words.get(frozenset(name.split("-"))) if "-" in name else None
        if twin:
            return twin, "has the same words as"
        if len(name) >= 5:
            near = [t for c in _cuts(name) for t in self.by_cut.get(c, ()) if one_apart(name, t)]
            near = [t for t in near if len(t) >= 5]
            if near:
                return min(near, key=self.rank.get), "is one letter away from"
        return self._with_extra_word(name)

    def _with_extra_word(self, name: str) -> tuple[str, str] | None:
        words = name.split("-")
        shorter = []
        if len(words) > 1:
            shorter = [("-".join(words[1:]), words[0]), ("-".join(words[:-1]), words[-1])]
        for extra in ("python", "py"):
            if name.startswith(extra) and len(name) > len(extra) + 3:
                shorter.append((name[len(extra) :].strip("-"), extra))
        for rest, extra in shorter:
            imitated = self.rank.get(rest, len(self.targets)) < len(self.targets)
            if extra in EXTRAS and len(rest) >= 4 and imitated:
                return rest, f"adds {extra!r} to"
        return None

    def suggest(self, name: str) -> str | None:
        """What someone who typed ``name`` probably meant."""
        if name in IMPORT_NAMES:
            return IMPORT_NAMES[name]
        found = self.imitates(name)
        return found[0] if found else None
