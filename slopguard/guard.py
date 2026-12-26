"""Decides whether a package may be installed, and which of its files."""

from __future__ import annotations

import datetime as dt
import json
import os
import threading
import time
from dataclasses import dataclass, field

from . import names, sources

OK, HOLD, BLOCK = "ok", "hold", "block"


@dataclass(frozen=True)
class Rules:
    new_project_days: int = 90  # hold projects younger than this
    new_release_days: int = 7  # hide files younger than this
    settled_days: int = 730  # after this, a similar name is no longer held against a project
    settled_releases: int = 5


@dataclass
class Decision:
    name: str
    verdict: str
    why: str
    suggestion: str | None = None
    page: dict | None = field(default=None, repr=False)  # PyPI's page, unwanted files removed
    hidden: int = 0

    @property
    def message(self) -> str:
        hint = f" Did you mean {self.suggestion}?" if self.suggestion else ""
        return f"{self.name}: {self.why}.{hint}"


class Approvals:
    """Packages a person has said yes to, kept in a small JSON file."""

    def __init__(self, path=None):
        self.path = path or sources.home() / "allowed.json"

    def load(self) -> dict[str, dict]:
        try:
            return json.loads(self.path.read_text())
        except FileNotFoundError:
            return {}

    def add(self, name: str, note: str) -> None:
        everything = self.load()
        everything[names.normalise(name)] = {"when": int(time.time()), "note": note}
        self._save(everything)

    def remove(self, name: str) -> bool:
        everything = self.load()
        found = everything.pop(names.normalise(name), None) is not None
        self._save(everything)
        return found

    def _save(self, everything: dict) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.path.with_suffix(f".{os.getpid()}.{threading.get_ident()}.tmp")
        temporary.write_text(json.dumps(everything, indent=2) + "\n")
        temporary.replace(self.path)


class Guard:
    def __init__(self, popular: names.Popular, malware: dict, index, approvals: Approvals,
                 rules: Rules | None = None, now=None):  # fmt: skip
        self.popular, self.index, self.approvals = popular, index, approvals
        self.malware = {names.normalise(k): v for k, v in malware.items()}
        self.rules = rules or Rules()
        self.now = now or (lambda: dt.datetime.now(dt.timezone.utc))

    def check(self, name: str) -> Decision:
        """Decide about one package. Raises Unavailable if the facts cannot be had."""
        if not names.valid(name):
            return Decision(name[:100], BLOCK, "is not a valid package name")
        n = names.normalise(name)
        bad = self.malware.get(n, ())
        if bad is None:
            return Decision(n, BLOCK, "is on a list of known malicious packages",
                            self.popular.suggest(n))  # fmt: skip
        page = self.index.project(n)
        if names.is_stdlib(n) and n not in self.popular:
            return Decision(n, BLOCK, "is already part of Python, so there is nothing to install")
        if page is None:
            return Decision(n, BLOCK, "does not exist on PyPI", self.popular.suggest(n))
        approved = n in self.approvals.load()
        if not approved:
            held = self._suspicion(n, page)
            if held:
                return held
        return self._choose_files(n, page, set(bad), approved)

    def _suspicion(self, n: str, page: dict) -> Decision | None:
        if n in self.popular:
            return None
        dates = [d for d in map(sources.uploaded, page.get("files", ())) if d]
        if not dates:
            return Decision(n, HOLD, "has no files, so nothing is known about it",
                            self.popular.suggest(n))  # fmt: skip
        age = (self.now() - min(dates)).days
        if age < self.rules.new_project_days:
            return Decision(n, HOLD, f"is only {age} days old", self.popular.suggest(n))
        releases = len(page.get("versions") or ())
        settled = age >= self.rules.settled_days and releases >= self.rules.settled_releases
        alike = self.popular.imitates(n)
        if alike and not settled:
            twin, similar = alike
            return Decision(n, HOLD, f"{similar} {twin}, which is far better known", twin)
        return None

    def _choose_files(self, n: str, page: dict, bad: set, approved: bool) -> Decision:
        """Leave out files that are too new or known to be malicious."""
        cutoff = self.now() - dt.timedelta(days=self.rules.new_release_days)
        keep, hidden = [], 0
        for f in page.get("files", ()):
            when = sources.uploaded(f)
            too_new = not approved and (when is None or when > cutoff)
            if too_new or (bad and sources.version_of(f.get("filename", ""), n) in bad):
                hidden += 1
            else:
                keep.append(f)
        if hidden and not keep:
            days = self.rules.new_release_days
            return Decision(n, HOLD, f"has no safe release older than {days} days")
        why = "is fine"
        if hidden:
            why = f"is fine, with {hidden} new or bad files left out"
        return Decision(n, OK, why, page={**page, "files": keep}, hidden=hidden)


def default_guard(rules: Rules | None = None) -> Guard:
    return Guard(names.Popular(sources.popular_names()), sources.malware(), sources.Index(),
                 Approvals(), rules)  # fmt: skip
