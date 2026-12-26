"""Where the facts come from: PyPI, the list of popular packages, and known malware.

Lists are downloaded once and kept for a while. If one cannot be fetched and
there is no older copy, that is an error, and nothing is let through.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import re
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

PYPI = "https://pypi.org/simple/"
POPULAR = "https://hugovk.dev/top-pypi-packages/top-pypi-packages.min.json"
MALWARE = (
    "https://raw.githubusercontent.com/DataDog/malicious-software-packages-dataset/main/"
    "samples/pypi/manifest.json"
)
JSON_TYPE = "application/vnd.pypi.simple.v1+json"
AGENT = "slopsquat-guard/0.1"
DAY = 86_400


class Unavailable(Exception):
    """A source could not be reached, so nothing can be said."""


def home() -> Path:
    return Path(os.environ.get("SLOPGUARD_HOME") or Path.home() / ".slopsquat-guard")


def get(url: str, accept: str = "*/*", limit: int = 1 << 27) -> bytes | None:
    """The body at ``url``, or None if there is nothing there."""
    req = urllib.request.Request(url, headers={"User-Agent": AGENT, "Accept": accept})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            data = r.read(limit + 1)
    except urllib.error.HTTPError as e:
        if e.code in (404, 410):
            return None
        raise Unavailable(f"{url} answered {e.code}") from None
    except OSError as e:
        raise Unavailable(f"cannot reach {url}: {e}") from None
    if len(data) > limit:
        raise Unavailable(f"{url} sent too much data")
    return data


def cached_json(name: str, url: str, days: float):
    path = home() / "cache" / name
    if path.exists() and time.time() - path.stat().st_mtime < days * DAY:
        return json.loads(path.read_text())
    try:
        data = get(url)
        if data is None:
            raise Unavailable(f"{url} is gone")
        value = json.loads(data)
    except (Unavailable, ValueError):
        if path.exists():
            return json.loads(path.read_text())  # an old list is better than none
        raise Unavailable(f"cannot download {url}") from None
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(f".{os.getpid()}.tmp")
    temporary.write_text(json.dumps(value))
    temporary.replace(path)
    return value


def popular_names() -> list[str]:
    return [r["project"] for r in cached_json("popular.json", POPULAR, 7)["rows"]]


def malware() -> dict[str, list[str] | None]:
    """Known malicious packages: the bad versions, or None if all of them are."""
    return cached_json("malware.json", MALWARE, 1)


class Index:
    """PyPI's file listings, remembered for a few minutes."""

    def __init__(self, url: str = PYPI, keep: float = 600):
        self.url, self.keep = url, keep
        self.seen: dict[str, tuple[float, dict | None]] = {}
        self.lock = threading.Lock()

    def project(self, name: str) -> dict | None:
        """PyPI's JSON page for a project, or None if there is no such project."""
        with self.lock:
            hit = self.seen.get(name)
        if hit and time.monotonic() - hit[0] < self.keep:
            return hit[1]
        data = get(f"{self.url}{name}/", JSON_TYPE)
        try:
            page = json.loads(data) if data is not None else None
        except ValueError:
            raise Unavailable(f"{self.url} sent something that is not JSON") from None
        with self.lock:
            self.seen[name] = (time.monotonic(), page)
        return page


def uploaded(file: dict) -> dt.datetime | None:
    text = file.get("upload-time")
    if not isinstance(text, str):
        return None
    try:
        return dt.datetime.fromisoformat(re.sub(r"\.\d+", "", text).replace("Z", "+00:00"))
    except ValueError:
        return None


def version_of(filename: str, project: str) -> str | None:
    """The version in a wheel's or source archive's file name."""
    if filename.endswith(".whl"):
        parts = filename.split("-")
        return parts[1] if len(parts) >= 5 else None
    stem = re.sub(r"\.(tar\.(gz|bz2|xz|Z)|tgz|zip|egg|exe|msi|rpm|deb)$", "", filename)
    words = re.sub(r"[-_.]+", "[-_.]+", re.escape(project).replace(r"\-", "-"))
    m = re.match(rf"{words}-(.+)$", stem, re.I)
    return m[1] if m else None
