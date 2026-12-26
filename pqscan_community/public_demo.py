"""Small, stateless public demo for uploaded packet captures.

This service never opens a network connection to a captured endpoint. It
accepts at most 400 KiB, parses the capture in memory, and returns passive
observations. It has no database, upload directory, or active probe routes.
"""

import argparse
import json
import os
import struct
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from . import sniff
from . import web_audit


MAX_UPLOAD_BYTES = 400 * 1024
MAX_RESULT_FINDINGS = 20
PAGE = Path(__file__).with_name("static") / "pcap-demo.html"


class InvalidUpload(ValueError):
    """The uploaded bytes cannot be analyzed by this demo."""


def synthetic_example_capture():
    """A small illustrative TLS 1.3 hybrid hello pair with dummy key bytes."""
    def extension(code, body):
        return struct.pack("!HH", code, len(body)) + body

    def record(kind, body):
        handshake = bytes([kind]) + len(body).to_bytes(3, "big") + body
        return b"\x16\x03\x03" + struct.pack("!H", len(handshake)) + handshake

    host = b"demo.example"
    session = b"\x09" * 32
    client_share = struct.pack("!HH", 0x11EC, 1216) + b"\x42" * 1216
    groups = struct.pack("!HHH", 4, 0x11EC, 0x001D)
    client_ext = (
        extension(0, struct.pack("!HBH", len(host) + 3, 0, len(host)) + host)
        + extension(43, b"\x02\x03\x04")
        + extension(10, groups)
        + extension(13, struct.pack("!HH", 2, 0x0403))
        + extension(51, struct.pack("!H", len(client_share)) + client_share)
    )
    client_body = (
        b"\x03\x03" + b"\x11" * 32 + bytes([len(session)]) + session
        + struct.pack("!HH", 2, 0x1301) + b"\x01\x00"
        + struct.pack("!H", len(client_ext)) + client_ext)
    server_share = struct.pack("!HH", 0x11EC, 1120) + b"\x77" * 1120
    server_ext = (extension(43, b"\x03\x04")
                  + extension(51, server_share))
    server_body = (
        b"\x03\x03" + b"\x22" * 32 + bytes([len(session)]) + session
        + struct.pack("!H", 0x1301) + b"\x00"
        + struct.pack("!H", len(server_ext)) + server_ext)

    def frame(src, dst, sport, dport, seq, flags, payload):
        ethernet = b"\x02" * 6 + b"\x03" * 6 + b"\x08\x00"
        tcp = (struct.pack("!HHIIBBHHH", sport, dport, seq, 0, 5 << 4,
                           flags, 65535, 0, 0) + payload)
        ip = (struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(tcp), 0, 0x4000,
                          64, 6, 0) + bytes(map(int, src.split(".")))
              + bytes(map(int, dst.split("."))))
        packet = ethernet + ip + tcp
        return struct.pack("<IIII", 1, 0, len(packet), len(packet)) + packet

    client, server = "192.0.2.10", "198.51.100.20"
    data = b"".join([
        struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1),
        frame(client, server, 50000, 443, 1000, 0x02, b""),
        frame(server, client, 443, 50000, 2000, 0x12, b""),
        frame(client, server, 50000, 443, 1001, 0x18, record(1, client_body)),
        frame(server, client, 443, 50000, 2001, 0x18, record(2, server_body)),
    ])
    assert len(data) <= MAX_UPLOAD_BYTES
    return data


def size_text(limit):
    return f"{limit // 1024} KiB" if limit < 1024 * 1024 else f"{limit // (1024 * 1024)} MiB"


def analyze_capture(data, max_bytes=MAX_UPLOAD_BYTES, max_findings=MAX_RESULT_FINDINGS):
    """Analyze a small capture in memory, without a policy or persistent store."""
    if not data:
        raise InvalidUpload("Choose a pcap or pcapng file.")
    if len(data) > max_bytes:
        raise InvalidUpload(f"The capture exceeds the {size_text(max_bytes)} limit.")
    try:
        fmt = sniff.capture_format_bytes(data)
    except ValueError as exc:
        raise InvalidUpload("The file is not a pcap or pcapng capture.") from exc

    findings = []

    def keep(finding):
        if len(findings) < max_findings:
            findings.append({
                "protocol": finding.proto,
                "server": finding.dst,
                "hostname": finding.sni,
                "tls_version": finding.tls_version,
                "selected_group": finding.selected_group,
                "key_exchange_class": finding.kex_class,
                "authentication_class": finding.auth_class,
                "observation": finding.verdict,
                "evidence": finding.evidence,
                "client_pq_groups": finding.client_pq_groups,
            })

    sensor = sniff.Sensor(
        tls_ports=sniff.DEFAULT_TLS_PORTS, ssh_ports=sniff.DEFAULT_SSH_PORTS,
        udp_ports=sniff.DEFAULT_UDP_PORTS, all_ports=True, on_finding=keep)
    truncated = False
    try:
        for linktype, ts, frame in sniff.read_capture_bytes(data):
            sensor.handle_packet(frame, linktype, ts=ts)
    except sniff.TruncatedCapture:
        truncated = True
    except (ValueError, IndexError, OverflowError, struct.error) as exc:
        raise InvalidUpload("The capture structure is malformed.") from exc
    finally:
        sensor.flush()

    warnings = []
    if truncated:
        warnings.append("The file ends inside a capture record. Later traffic is unknown.")
    if sensor.stats.get("parse_errors") or sensor.stats.get("handler_errors"):
        warnings.append("Some packets could not be parsed. Results may be incomplete.")
    if not sensor.stats["findings"]:
        warnings.append("No classifiable handshake was found. Capture the start of a connection and try again.")

    return {
        "format": fmt,
        "bytes": len(data),
        "packets": sensor.stats["packets"],
        "flows": sensor.stats["flows"],
        "finding_count": sensor.stats["findings"],
        "findings": findings,
        "omitted_findings": max(0, sensor.stats["findings"] - len(findings)),
        "incomplete": bool(truncated or sensor.stats.get("parse_errors")
                           or sensor.stats.get("handler_errors")),
        "warnings": warnings,
        "assurance": "Passive observations only; no server authentication or policy pass.",
    }


class DemoHandler(BaseHTTPRequestHandler):
    server_version = "PQScanDemo"
    sys_version = ""
    page = PAGE
    max_capture_bytes = MAX_UPLOAD_BYTES
    max_findings = MAX_RESULT_FINDINGS
    audit_limits = web_audit.DEFAULT_LIMITS

    def setup(self):
        super().setup()
        self.connection.settimeout(10)

    def _respond(self, status, body, content_type):
        self.close_connection = True
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy", (
            "default-src 'none'; script-src 'self' 'unsafe-inline'; "
            "style-src 'self' 'unsafe-inline'; connect-src 'self'; "
            "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, status, value):
        self._respond(status, json.dumps(value, separators=(",", ":")).encode(),
                      "application/json; charset=utf-8")

    def do_GET(self):
        if self.path == "/":
            self._respond(HTTPStatus.OK, self.page.read_bytes(), "text/html; charset=utf-8")
        elif self.path == "/api/example":
            result = analyze_capture(synthetic_example_capture())
            result["example"] = True
            self._json(HTTPStatus.OK, result)
        elif self.path == "/api/audit/example":
            result = web_audit.analyze_zip(web_audit.synthetic_example_zip())
            result["example"] = True
            result["cbom"] = web_audit.build_cbom(result)
            self._json(HTTPStatus.OK, result)
        elif self.path == "/healthz":
            self._json(HTTPStatus.OK, {"ok": True})
        else:
            self._json(HTTPStatus.NOT_FOUND, {"error": "Not found."})

    def do_POST(self):
        if self.path not in ("/api/analyze", "/api/audit"):
            return self._json(HTTPStatus.NOT_FOUND, {"error": "Not found."})
        if self.headers.get("Transfer-Encoding"):
            return self._json(HTTPStatus.BAD_REQUEST,
                              {"error": "A Content-Length is required."})
        lengths = self.headers.get_all("Content-Length", [])
        if len(lengths) != 1 or not lengths[0].isdigit():
            return self._json(HTTPStatus.LENGTH_REQUIRED,
                              {"error": "A valid Content-Length is required."})
        length = int(lengths[0])
        limit = (self.audit_limits.upload_bytes if self.path == "/api/audit"
                 else self.max_capture_bytes)
        if length > limit:
            return self._json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                              {"error": f"The {'ZIP' if self.path == '/api/audit' else 'capture'} "
                                        f"exceeds the {size_text(limit)} limit."})
        if length == 0:
            return self._json(HTTPStatus.BAD_REQUEST,
                              {"error": ("Choose a ZIP file." if self.path == "/api/audit"
                                         else "Choose a pcap or pcapng file.")})
        try:
            data = self.rfile.read(length)
        except OSError:
            return self._json(HTTPStatus.REQUEST_TIMEOUT,
                              {"error": "The upload did not finish."})
        if len(data) != length:
            return self._json(HTTPStatus.BAD_REQUEST,
                              {"error": "The upload ended early."})
        try:
            if self.path == "/api/audit":
                result = web_audit.analyze_zip(data, self.audit_limits)
                result["cbom"] = web_audit.build_cbom(result)
            else:
                result = analyze_capture(data, self.max_capture_bytes, self.max_findings)
        except (InvalidUpload, web_audit.InvalidAudit) as exc:
            return self._json(HTTPStatus.UNPROCESSABLE_ENTITY,
                              {"error": str(exc)})
        return self._json(HTTPStatus.OK, result)

    def log_message(self, format, *args):
        # Request paths are fixed; the uploaded filename and bytes are never logged.
        return


def main(argv=None):
    parser = argparse.ArgumentParser(description="Run the small public PCAP demo")
    parser.add_argument("--host", default=os.environ.get("HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8080")))
    args = parser.parse_args(argv)
    with HTTPServer((args.host, args.port), DemoHandler) as server:
        print(f"PQScan demo listening on http://{args.host}:{server.server_port}/", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
