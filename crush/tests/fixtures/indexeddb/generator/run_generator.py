# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Dev-only: runs generate.js in a real browser and collects the result.

Not used by the tests (they read the committed fixtures). Serves this folder
on http://127.0.0.1:<port>/, starts the browser with a fresh profile, waits
for the page to POST its description of what it wrote, then stops the browser
(SIGTERM after 5 s, or SIGKILL at once with --kill), and leaves the profile
and the description in the output folder:

    python run_generator.py chromium OUT_DIR [--port 8765] [--kill] [--extra-arg ARG ...]
    python run_generator.py firefox OUT_DIR --kill --pref dom.indexedDB.dataThreshold=75000

--pref NAME=VALUE (Firefox, repeatable) goes into the fresh profile's user.js
as an integer, boolean or string preference.

The origin includes the port, so the same port gives the same folder names.
Which files of the profile become the committed fixture is documented in
../README.md.
"""
from __future__ import annotations

import argparse
import http.server
import json
import os
import shutil
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent

BROWSERS = {
    "chromium": lambda profile, url, extra: [
        "chromium", "--headless=new", f"--user-data-dir={profile}", "--no-first-run",
        "--no-default-browser-check", "--disable-gpu", "--disable-sync",
        "--disable-background-networking", *extra, url,
    ],
    # Chromium's SQLite backend (content/browser/indexed_db/instance/
    # bucket_context.cc: kIdbSqliteBackingStore -> SqliteRolloutStage::kUseSqliteOnly).
    "chromium-sqlite": lambda profile, url, extra: [
        "chromium", "--headless=new", f"--user-data-dir={profile}", "--no-first-run",
        "--no-default-browser-check", "--disable-gpu", "--disable-sync",
        "--disable-background-networking", "--enable-features=IdbSqliteBackingStore", *extra, url,
    ],
    "firefox": lambda profile, url, extra: [
        "firefox-esr", "--headless", "--no-remote", "--profile", str(profile), *extra, url,
    ],
    # WebKitGTK; Epiphany needs a display, so it runs under Xvfb.
    "webkitgtk": lambda profile, url, extra: [
        "xvfb-run", "-a", "epiphany-browser", f"--profile={profile}", *extra, url,
    ],
}


def _serve(port: int, result_path: Path, got: threading.Event) -> http.server.ThreadingHTTPServer:
    class Handler(http.server.SimpleHTTPRequestHandler):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, directory=str(HERE), **kwargs)

        def do_POST(self):  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length)
            result_path.write_bytes(body)
            self.send_response(200)
            self.end_headers()
            got.set()

        def log_message(self, fmt, *args):  # noqa: ARG002
            return

    server = http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("browser", choices=sorted(BROWSERS))
    ap.add_argument("out", type=Path)
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--extra-arg", action="append", default=[])
    ap.add_argument("--timeout", type=int, default=600)
    ap.add_argument("--pref", action="append", default=[], metavar="NAME=VALUE",
                    help="Firefox: a preference written to the profile's user.js")
    ap.add_argument(
        "--kill", action="store_true",
        help="SIGKILL the browser right after the page reported (an unclean exit: "
        "the browser gets no chance to compact or flush on shutdown)",
    )
    args = ap.parse_args()

    out: Path = args.out
    if out.exists():
        shutil.rmtree(out)
    profile = out / "profile"
    profile.mkdir(parents=True)
    if args.pref:
        if args.browser != "firefox":
            ap.error("--pref is for Firefox")
        lines = []
        for item in args.pref:
            name, _, value = item.partition("=")
            literal = value if value.lstrip("-").isdigit() or value in ("true", "false") else json.dumps(value)
            lines.append(f"user_pref({json.dumps(name)}, {literal});\n")
        (profile / "user.js").write_text("".join(lines), encoding="utf-8")
    result_path = out / "result.json"
    got = threading.Event()
    server = _serve(args.port, result_path, got)
    url = f"http://127.0.0.1:{args.port}/index.html"
    cmd = BROWSERS[args.browser](profile, url, args.extra_arg)
    print("running:", " ".join(cmd), flush=True)
    log = (out / "browser.log").open("wb")
    proc = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
    try:
        if not got.wait(args.timeout):
            print("timeout: no result posted", file=sys.stderr)
            return 1
        if not args.kill:
            time.sleep(5)  # let the browser finish its writes
    finally:
        try:
            os.killpg(proc.pid, signal.SIGKILL if args.kill else signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            proc.wait(30)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGKILL)
        server.shutdown()
        log.close()
    status = json.loads(result_path.read_text(encoding="utf-8")).get("status")
    print("page status:", status)
    return 0 if status == "ok" else 2


if __name__ == "__main__":
    raise SystemExit(main())
