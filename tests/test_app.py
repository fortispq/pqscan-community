import http.client
import io
import json
import re
import threading
import unittest
import zipfile

from pqscan_community import web_audit
from pqscan_community.app import MIB, CommunityHandler, Server
from pqscan_community.public_demo import synthetic_example_capture


class TestApp(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = Server(("127.0.0.1", 0), CommunityHandler)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def call(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=10)
        self.addCleanup(conn.close)
        conn.request(method, path, body=body, headers=headers or {})
        response = conn.getresponse()
        return response, response.read()

    def test_page_shows_the_real_limits(self):
        response, body = self.call("GET", "/")
        page = body.decode()
        self.assertEqual(response.status, 200)
        limits = CommunityHandler.audit_limits
        for text in (f"up to {CommunityHandler.max_capture_bytes // MIB} MiB",
                     f"up to {limits.upload_bytes // MIB} MiB",
                     f"{limits.files:,} entries", f"{limits.unpacked_bytes // MIB} MiB unpacked",
                     f"{web_audit.MAX_FILE_BYTES // 1024} KiB per file",
                     f'"capture", {CommunityHandler.max_capture_bytes // MIB} * MIB',
                     f'"audit", {limits.upload_bytes // MIB} * MIB'):
            self.assertIn(text, page)
        self.assertEqual(re.findall(r"https?://", page), [])

    def test_capture(self):
        response, body = self.call("POST", "/api/analyze", synthetic_example_capture())
        result = json.loads(body)
        self.assertEqual(response.status, 200)
        self.assertEqual(result["findings"][0]["observation"], "pq_ok")
        self.assertEqual(result["findings"][0]["selected_group"], "X25519MLKEM768")
        self.assertIn("no server authentication", result["assurance"])

    def test_project_with_more_files_than_the_small_default(self):
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w") as archive:
            for n in range(150):
                archive.writestr(f"src/f{n}.py", "k = x25519.X25519PrivateKey.generate()\n")
        response, body = self.call("POST", "/api/audit", out.getvalue())
        result = json.loads(body)
        self.assertEqual(response.status, 200)
        self.assertEqual(len(result["source_inventory"]), 150)
        self.assertEqual(result["cbom"]["bomFormat"], "CycloneDX")

    def test_bad_and_oversized_uploads(self):
        self.assertEqual(self.call("POST", "/api/analyze", b"not a capture")[0].status, 422)
        self.assertEqual(self.call("POST", "/api/audit", b"not a zip")[0].status, 422)
        for path in ("/api/analyze", "/api/audit"):
            response, body = self.call("POST", path, headers={"Content-Length": str(21 * MIB)})
            self.assertEqual(response.status, 413)
            self.assertIn("MiB limit", json.loads(body)["error"])


if __name__ == "__main__":
    unittest.main()
