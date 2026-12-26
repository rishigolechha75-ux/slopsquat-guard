"""A tiny stand-in for PyPI, with real wheels, served on this machine."""

import base64
import datetime as dt
import hashlib
import http.server
import io
import json
import threading
import zipfile

NOW = dt.datetime.now(dt.timezone.utc)


def wheel(name: str, version: str, needs=()) -> bytes:
    module, info = name.replace("-", "_"), f"{name.replace('-', '_')}-{version}.dist-info"
    files = {
        f"{module}.py": f"version = {version!r}\n",
        f"{info}/METADATA": f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n"
        + "".join(f"Requires-Dist: {n}\n" for n in needs),
        f"{info}/WHEEL": "Wheel-Version: 1.0\nGenerator: t\nRoot-Is-Purelib: true\n"
        "Tag: py3-none-any\n",
    }
    record = "".join(
        f"{n},sha256={base64.urlsafe_b64encode(hashlib.sha256(d.encode()).digest()).decode()[:-1]},"
        f"{len(d)}\n"
        for n, d in files.items()
    )
    files[f"{info}/RECORD"] = record + f"{info}/RECORD,,\n"
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        for n, d in files.items():
            z.writestr(n, d)
    return out.getvalue()


class PyPI:
    """``add("name", {"1.0": age in days})`` publishes a package."""

    def __init__(self):
        self.pages, self.blobs, self.asked, self.down = {}, {}, [], False
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                outer.asked.append(self.path)
                name = self.path.strip("/").split("/")[-1]
                if outer.down:
                    code, body = 500, b""
                elif self.path.startswith("/simple/") and name in outer.pages:
                    code, body = 200, json.dumps(outer.pages[name]).encode()
                elif name in outer.blobs:
                    code, body = 200, outer.blobs[name]
                else:
                    code, body = 404, b""
                self.send_response(code)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.root = f"http://127.0.0.1:{self.server.server_port}/"
        self.url = self.root + "simple/"

    def add(self, name: str, versions: dict[str, float], needs=()) -> None:
        files = []
        for v, days in versions.items():
            filename = f"{name.replace('-', '_')}-{v}-py3-none-any.whl"
            data = self.blobs[filename] = wheel(name, v, needs)
            files.append({
                "filename": filename, "url": f"{self.root}files/{filename}", "size": len(data),
                "hashes": {"sha256": hashlib.sha256(data).hexdigest()}, "yanked": False,
                "requires-python": ">=3.8",
                "upload-time": (NOW - dt.timedelta(days=days)).isoformat().replace("+00:00", "Z"),
            })  # fmt: skip
        self.pages[name] = {"meta": {"api-version": "1.4"}, "name": name, "files": files,
                            "versions": list(versions)}  # fmt: skip
