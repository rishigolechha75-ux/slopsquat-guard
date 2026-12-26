"""How the rules treat real packages: known malicious names, and ordinary ones.

1. Malicious names, judged by their spelling alone. Most were removed from PyPI
   long ago, so their age can no longer be looked up.
2. A random sample of everything on PyPI, judged by all the rules. These are
   nearly all honest, so a hold here is a nuisance.

    python -m bench.real_names
"""

from __future__ import annotations

import argparse
import collections
import json
import random
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from slopguard import guard, names, sources

REASONS = {
    "days old": "new project",
    "no files": "no files",
    "better known": "similar name",
    "no safe release": "only new files",
    "part of Python": "standard library name",
    "exist": "removed since",
}


def every_name() -> list[str]:
    """All project names on PyPI (about 48 MB, kept for a day)."""
    path = sources.home() / "cache" / "every_name.json"
    if not path.exists() or time.time() - path.stat().st_mtime > sources.DAY:
        page = json.loads(sources.get(sources.PYPI, sources.JSON_TYPE))
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps([p["name"] for p in page["projects"]]))
    return json.loads(path.read_text())


def kind(similar: str) -> str:
    return "an extra word" if similar.startswith("adds") else similar


def main() -> None:
    a = argparse.ArgumentParser(description=__doc__)
    a.add_argument("--sample", type=int, default=1000)
    args = a.parse_args()
    top = sources.popular_names()
    popular = names.Popular(top)
    bad = sources.malware()
    fully_bad = sorted({names.normalise(n) for n, v in bad.items() if v is None})
    alike = collections.Counter()
    for n in fully_bad:
        found = popular.imitates(n)
        if found:
            alike[kind(found[1])] += 1

    everything = every_name()
    existing = {names.normalise(n) for n in everything}
    rng = random.Random(0)
    ordinary = [n for n in map(names.normalise, everything) if n not in popular and n not in bad]
    sample = rng.sample(ordinary, args.sample)
    alike_ordinary = sum(popular.imitates(n) is not None for n in sample)

    g = guard.Guard(popular, bad, sources.Index(), _Nobody())
    with ThreadPoolExecutor(8) as pool:
        decisions = list(pool.map(g.check, sample))
    reasons = collections.Counter()
    for d in decisions:
        if d.verdict != guard.OK:
            reasons[next((label for text, label in REASONS.items() if text in d.why), d.why)] += 1
    report = {
        "projects_on_pypi": len(everything),
        "malicious_names": {
            "total": len(fully_bad),
            "still_on_pypi": sum(n in existing for n in fully_bad),
            "spelling_imitates_a_popular_package": sum(alike.values()),
            "how": dict(alike),
        },
        "random_projects_outside_the_top_15000": {
            "sample": args.sample,
            "spelling_imitates_a_popular_package": alike_ordinary,
            "let_through": sum(d.verdict == guard.OK for d in decisions),
            "stopped_because": dict(reasons),
        },
    }
    Path("reports/real_names.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))


class _Nobody:
    def load(self):
        return {}


if __name__ == "__main__":
    main()
