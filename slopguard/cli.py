"""Command line.

    slopguard run -- pip install flask         check everything pip asks for
    slopguard check flask some-package          look up names
    slopguard check -r requirements.txt
    slopguard check --text answer.md            packages named in an AI's answer
    slopguard serve                             leave it running for all projects
    slopguard allow some-package --note "read the code"
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

from . import extract
from .guard import BLOCK, HOLD, OK, Approvals, Decision, Rules, default_guard
from .proxy import make_server, running
from .sources import Unavailable

LABEL = {OK: ("ok", "32"), HOLD: ("HOLD", "33"), BLOCK: ("BLOCK", "31")}


def line(d: Decision) -> str:
    word, colour = LABEL[d.verdict]
    word = f"{word:<6}"
    if sys.stderr.isatty():
        word = f"\x1b[1;{colour}m{word}\x1b[0m"
    text = d.message
    if d.verdict == HOLD:
        text += f"\n       To allow it: slopguard allow {d.name}"
    return f"{word} {text}"


def report(d: Decision) -> None:
    if d.verdict != OK or d.hidden:
        print(line(d), file=sys.stderr)


def check(args, rules: Rules) -> int:
    wanted = list(args.names)
    if args.requirements:
        wanted += extract.from_requirements(Path(args.requirements).read_text())
    if args.text:
        text = sys.stdin.read() if args.text == "-" else Path(args.text).read_text()
        wanted += extract.from_commands(text)
    if not wanted:
        print("slopguard: no packages found", file=sys.stderr)
        return 2
    guard = default_guard(rules)
    decisions = [guard.check(n) for n in dict.fromkeys(wanted)]
    if args.json:
        keys = ("name", "verdict", "why", "suggestion", "hidden")
        print(json.dumps([{k: getattr(d, k) for k in keys} for d in decisions], indent=2))
    else:
        for d in decisions:
            print(line(d))
    return int(any(d.verdict != OK for d in decisions))


def run(args, rules: Rules) -> int:
    command = args.command_line[1:] if args.command_line[:1] == ["--"] else args.command_line
    if not command:
        print("slopguard: nothing to run", file=sys.stderr)
        return 2
    with running(make_server(default_guard(rules), on_decision=report)) as url:
        env = {**os.environ, "PIP_INDEX_URL": url, "UV_DEFAULT_INDEX": url, "UV_INDEX_URL": url}
        # A second index would be a way around the guard. pip's cache of old
        # index pages would be another.
        for name in ("PIP_EXTRA_INDEX_URL", "UV_EXTRA_INDEX_URL", "UV_INDEX", "PIP_FIND_LINKS"):
            env.pop(name, None)
        env["PIP_CONFIG_FILE"] = os.devnull
        try:
            return subprocess.run(command, env=env).returncode
        except FileNotFoundError:
            print(f"slopguard: {command[0]} is not installed", file=sys.stderr)
            return 127


def serve(args, rules: Rules) -> int:
    server = make_server(default_guard(rules), args.port, on_decision=report)
    url = f"http://127.0.0.1:{server.server_port}/simple/"
    print(f"Listening on {url}\n\n  pip config set global.index-url {url}\n"
          f"  export UV_DEFAULT_INDEX={url}\n")  # fmt: skip
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print()
    return 0


def main(argv: list[str] | None = None) -> int:
    a = argparse.ArgumentParser(prog="slopguard", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)  # fmt: skip
    a.add_argument("--new-project-days", type=int, default=Rules.new_project_days)
    a.add_argument("--new-release-days", type=int, default=Rules.new_release_days)
    sub = a.add_subparsers(dest="command", required=True)
    c = sub.add_parser("check", help="look up packages")
    c.add_argument("names", nargs="*")
    c.add_argument("-r", "--requirements")
    c.add_argument("--text", help="a file with commands in it, or - for standard input")
    c.add_argument("--json", action="store_true")
    r = sub.add_parser("run", help="run a command with the guard in front of PyPI")
    r.add_argument("command_line", nargs=argparse.REMAINDER)
    s = sub.add_parser("serve", help="keep the guard running")
    s.add_argument("--port", type=int, default=8377)
    w = sub.add_parser("allow", help="say yes to a package that was held")
    w.add_argument("name")
    w.add_argument("--note", default="")
    f = sub.add_parser("forget", help="take back an allow")
    f.add_argument("name")
    args = a.parse_args(argv)
    rules = Rules(args.new_project_days, args.new_release_days)
    try:
        if args.command == "allow":
            Approvals().add(args.name, args.note)
            print(f"{args.name} is allowed from now on")
            return 0
        if args.command == "forget":
            found = Approvals().remove(args.name)
            print(f"{args.name} {'is checked again' if found else 'was not allowed'}")
            return int(not found)
        return {"check": check, "run": run, "serve": serve}[args.command](args, rules)
    except (Unavailable, OSError) as e:
        print(f"slopguard: {e}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())
