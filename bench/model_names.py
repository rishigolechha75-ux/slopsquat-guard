"""Counts how many of the packages that models suggested do not exist.

Reads the answers written by bench.ask_models. Only totals are reported.

    python -m bench.model_names
"""

from __future__ import annotations

import collections
import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from slopguard import guard, names, sources
from slopguard.extract import from_commands

from .real_names import _Nobody, every_name


def share(n: int, of: int) -> float:
    return round(n / of, 4) if of else 0.0


def main() -> None:
    existing = {names.normalise(n) for n in every_name()}
    popular = names.Popular(sources.popular_names())
    g = guard.Guard(popular, sources.malware(), sources.Index(), _Nobody())
    report, missing_by_model = {}, []
    for path in sorted(Path("data").glob("answers_*.json")):
        data = json.loads(path.read_text())
        answers = usable = with_missing = mentions = 0
        kinds: collections.Counter = collections.Counter()
        seen: dict[str, set] = {"missing": set(), "all": set()}
        by_task: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
        verdicts: collections.Counter = collections.Counter()
        for row in data["rows"]:
            answers += 1
            found = {names.normalise(n) for n in from_commands(row["answer"]) if names.valid(n)}
            usable += bool(found)
            bad = set()
            for n in found:
                mentions += 1
                seen["all"].add(n)
                if n in existing:
                    kinds["popular" if n in popular else "exists, not well known"] += 1
                elif names.is_stdlib(n):
                    kinds["part of Python"] += 1
                else:
                    kinds["does not exist"] += 1
                    bad.add(n)
            with_missing += bool(bad)
            seen["missing"] |= bad
            by_task[row["task"]].update(bad)
        with ThreadPoolExecutor(8) as pool:
            verdicts.update(d.verdict for d in pool.map(g.check, sorted(seen["all"])))
        repeated = {n for c in by_task.values() for n, k in c.items() if k >= 2}
        missing_by_model.append(seen["missing"])
        report[data["model"]] = {
            "answers": answers,
            "answers_with_a_command": usable,
            "answers_naming_a_package_that_does_not_exist": with_missing,
            "share_of_answers": share(with_missing, usable),
            "package_mentions": mentions,
            "mentions": dict(kinds),
            "distinct_names": len(seen["all"]),
            "distinct_names_that_do_not_exist": len(seen["missing"]),
            "of_those_given_again_for_the_same_question": len(repeated),
            "guard_on_distinct_names": dict(verdicts),
        }
    if len(missing_by_model) > 1:
        report["made_up_by_every_model"] = len(set.intersection(*missing_by_model))
    Path("reports/model_names.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=1))


if __name__ == "__main__":
    main()
