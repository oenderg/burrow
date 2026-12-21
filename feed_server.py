#!/usr/bin/env python3
"""Tiny localhost static server for the Burrow Sparkle feed.

Serves the build output directory (dist/ by default) on 127.0.0.1:8765, so an
app whose SUFeedURL is http://127.0.0.1:8765/appcast.xml can use Sparkle's
update checks locally. Once pushed to GitHub, the same build output can be
hosted there instead (GitHub Releases + raw appcast.xml).

Usage: feed_server.py [--dir dist] [--port 8765]
"""
import argparse
import functools
import http.server
from pathlib import Path

ROOT = Path(__file__).resolve().parent


class Handler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, fmt, *args):
        print("[feed] " + (fmt % args), flush=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--dir", default=str(ROOT / "dist"), help="directory to serve")
    ap.add_argument("--bind", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8765)
    args = ap.parse_args()
    directory = Path(args.dir).resolve()
    if not directory.is_dir():
        raise SystemExit("ERROR: no such directory: %s" % directory)
    handler = functools.partial(Handler, directory=str(directory))
    httpd = http.server.ThreadingHTTPServer((args.bind, args.port), handler)
    print("serving %s at http://%s:%d/" % (directory, args.bind, args.port), flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()
