"""A package index that sits between pip and PyPI.

pip and uv ask an index for the list of a package's files before anything else,
so this is the one place where every install passes, including the packages
that other packages need. The files themselves still come straight from PyPI.
"""

from __future__ import annotations

import html
import json
import re
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import names
from .guard import OK, Decision, Guard
from .sources import JSON_TYPE, Unavailable


def as_html(page: dict) -> str:
    """The older HTML form of an index page (PEP 503), for clients that want it."""
    rows = []
    for f in page["files"]:
        hashes = f.get("hashes") or {}
        kind = next((k for k in ("sha256", *hashes) if k in hashes), None)
        href = f["url"] + (f"#{kind}={hashes[kind]}" if kind else "")
        extra = ""
        if f.get("requires-python"):
            extra += f' data-requires-python="{html.escape(f["requires-python"])}"'
        if f.get("yanked"):
            reason = f["yanked"] if isinstance(f["yanked"], str) else ""
            extra += f' data-yanked="{html.escape(reason)}"'
        rows.append(f'<a href="{html.escape(href)}"{extra}>{html.escape(f["filename"])}</a><br>')
    title = html.escape(str(page.get("name", "")))
    return f"<!DOCTYPE html><html><head><title>{title}</title></head><body>\n" + "\n".join(
        rows
    ) + "\n</body></html>\n"


class Handler(BaseHTTPRequestHandler):
    server_version = "slopsquat-guard"
    protocol_version = "HTTP/1.1"
    guard: Guard
    on_decision = staticmethod(lambda d: None)

    def do_GET(self) -> None:
        m = re.fullmatch(r"/simple/([^/?#]+)/?", self.path)
        if not m:
            return self._send(404, "text/plain", "Use /simple/<package>/", "Not Found")
        name = m[1]
        if names.valid(name) and (name != names.normalise(name) or not self.path.endswith("/")):
            return self._send(301, "text/plain", "", "Moved",
                              {"Location": f"/simple/{names.normalise(name)}/"})  # fmt: skip
        try:
            d = self.guard.check(name)
        except Unavailable as e:
            # Not knowing is not a reason to let something through.
            return self._send(503, "text/plain", str(e), "slopsquat-guard cannot check this now")
        self.on_decision(d)
        if d.verdict != OK:
            return self._refuse(d)
        if JSON_TYPE in self.headers.get("Accept", ""):
            return self._send(200, JSON_TYPE, json.dumps(d.page))
        return self._send(200, "text/html; charset=utf-8", as_html(d.page))

    do_HEAD = do_GET

    def _refuse(self, d: Decision) -> None:
        text = d.message
        if d.verdict == "hold":
            text += f" To allow it: slopguard allow {d.name}"
        # pip only says that nothing was found, so whoever runs the server should
        # show the explanation too. See on_decision.
        self._send(403, "text/plain; charset=utf-8", text, text)

    def _send(self, code, kind, body, reason=None, headers=None) -> None:
        data = body.encode()
        reason = reason and "".join(c for c in reason if " " <= c <= "~")[:300]
        self.send_response(code, reason)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def log_message(self, *_) -> None:
        pass


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address) -> None:
        """pip closes connections early when it has what it needs. That is fine."""
        if not isinstance(sys.exc_info()[1], ConnectionError):
            super().handle_error(request, client_address)


def make_server(guard: Guard, port: int = 0, on_decision=None) -> ThreadingHTTPServer:
    """Listens on this machine only."""
    body = {"guard": guard}
    if on_decision:
        body["on_decision"] = staticmethod(on_decision)
    return Server(("127.0.0.1", port), type("H", (Handler,), body))


class running:
    """``with running(server) as url:`` serves in the background."""

    def __init__(self, server: ThreadingHTTPServer):
        self.server = server

    def __enter__(self) -> str:
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return f"http://127.0.0.1:{self.server.server_port}/simple/"

    def __exit__(self, *_) -> None:
        self.server.shutdown()
        self.server.server_close()
