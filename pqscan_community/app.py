"""PQScan Community: a local web page with two offline analysers.

Uploads are parsed in memory and dropped after the response. Nothing is stored
and no connection is opened to anything found in a file.
"""

import argparse
from http.server import ThreadingHTTPServer
from pathlib import Path

from . import web_audit
from .public_demo import DemoHandler

MIB = 1024 * 1024


class CommunityHandler(DemoHandler):
    server_version = "PQScanCommunity"
    page = Path(__file__).with_name("static") / "index.html"
    # The page shows these limits; the tests keep the two in step.
    max_capture_bytes = 20 * MIB
    max_findings = 500
    audit_limits = web_audit.Limits(upload_bytes=10 * MIB, unpacked_bytes=40 * MIB,
                                    files=5000, findings=2000)


class Server(ThreadingHTTPServer):
    # Browsers open spare connections; one thread each keeps the page responsive.
    daemon_threads = True


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="pqscan-community", description="Open the local PQScan Community page")
    parser.add_argument("--host", default="127.0.0.1",
                        help="address to listen on; there is no login, so keep it local")
    parser.add_argument("--port", type=int, default=8080)
    args = parser.parse_args(argv)
    with Server((args.host, args.port), CommunityHandler) as server:
        print(f"PQScan Community: http://{args.host}:{server.server_port}/", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
