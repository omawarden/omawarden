#!/usr/bin/env python3
"""Contract tests for scripts/verify-bitwarden-interop.sh and scripts/interop/interop.mjs."""

import http.server
import json
import stat
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
INTEROP_SH = REPO_ROOT / "scripts" / "verify-bitwarden-interop.sh"
INTEROP_JS = REPO_ROOT / "scripts" / "interop" / "interop.mjs"


class _RegisterCaptureServer:
    def __init__(self):
        self.requests = []
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length)
                outer.requests.append((self.path, json.loads(raw.decode("utf-8"))))
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b"{}")

            def log_message(self, format, *args):
                return

        self._server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    @property
    def url(self) -> str:
        host, port = self._server.server_address
        return f"http://{host}:{port}"

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, exc_type, exc, tb):
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2)


class TestInteropScriptHelpers(unittest.TestCase):
    def test_scripts_exist_and_are_executable(self):
        for path in (INTEROP_SH, INTEROP_JS):
            self.assertTrue(path.exists(), f"{path} does not exist")
            self.assertTrue(path.stat().st_mode & stat.S_IXUSR, f"{path} is not executable")

    def test_register_argon2_sends_valid_argon2id_payload(self):
        with _RegisterCaptureServer() as server:
            proc = subprocess.run(
                [
                    "node",
                    str(INTEROP_JS),
                    "register-argon2",
                    server.url,
                    "argon2@example.com",
                    "Argon2-Interop-Pa55",
                    "3",
                    "64",
                    "4",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
        self.assertEqual(proc.returncode, 0, f"stderr: {proc.stderr}\nstdout: {proc.stdout}")
        self.assertEqual(len(server.requests), 1)
        path, body = server.requests[0]
        self.assertEqual(path, "/api/accounts/register")
        self.assertEqual(body["email"], "argon2@example.com")
        self.assertEqual(body["kdf"], 1)
        self.assertEqual(body["kdfIterations"], 3)
        self.assertEqual(body["kdfMemory"], 64)
        self.assertEqual(body["kdfParallelism"], 4)
        self.assertTrue(body["key"].startswith("2."))
        self.assertTrue(body["masterPasswordHash"])

    def test_kdf_bounds_fixtures_generates_all_argon2_out_of_bounds_cases(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            valid_export = tmp_path / "valid-argon2.json"
            valid_export.write_text(
                json.dumps(
                    {
                        "encrypted": True,
                        "passwordProtected": True,
                        "salt": "dGVzdC1zYWx0",
                        "kdfType": 1,
                        "kdfIterations": 3,
                        "kdfMemory": 64,
                        "kdfParallelism": 4,
                        "encKeyValidation_DO_NOT_EDIT": "2.aXY=|Y3Q=|bWFj",
                        "data": "2.aXY=|Y3Q=|bWFj",
                    }
                ),
                encoding="utf-8",
            )
            out_dir = tmp_path / "bounds"
            proc = subprocess.run(
                [
                    "node",
                    str(INTEROP_JS),
                    "kdf-bounds-fixtures",
                    str(out_dir),
                    str(valid_export),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, f"stderr: {proc.stderr}\nstdout: {proc.stdout}")
            expected_cases = {
                "argon2-iter-too-low.json": ("kdfIterations", 1),
                "argon2-iter-too-high.json": ("kdfIterations", 11),
                "argon2-mem-too-low.json": ("kdfMemory", 15),
                "argon2-mem-too-high.json": ("kdfMemory", 1025),
                "argon2-par-too-low.json": ("kdfParallelism", 0),
                "argon2-par-too-high.json": ("kdfParallelism", 17),
                "argon2-mem-missing.json": ("kdfMemory", None),
                "argon2-par-missing.json": ("kdfParallelism", None),
            }
            for filename, (field, expected_value) in expected_cases.items():
                case_path = out_dir / filename
                self.assertTrue(case_path.exists(), f"missing bounds fixture: {filename}")
                doc = json.loads(case_path.read_text(encoding="utf-8"))
                self.assertEqual(doc["kdfType"], 1)
                if expected_value is None:
                    self.assertNotIn(field, doc)
                else:
                    self.assertEqual(doc[field], expected_value)

    def test_verify_script_help_and_kdf_flag_validation(self):
        syntax = subprocess.run(
            ["bash", "-n", str(INTEROP_SH)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(syntax.returncode, 0, f"bash -n failed: {syntax.stderr}")

        help_proc = subprocess.run(
            [str(INTEROP_SH), "--help"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(help_proc.returncode, 0, f"stderr: {help_proc.stderr}")
        self.assertIn("--argon2", help_proc.stdout)
        self.assertIn("--pbkdf2", help_proc.stdout)
        self.assertIn("--kdf", help_proc.stdout)
        self.assertIn("Argon2id", help_proc.stdout)

        bad_kdf = subprocess.run(
            [str(INTEROP_SH), "--kdf", "scrypt"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(bad_kdf.returncode, 2)
        self.assertIn("scrypt", bad_kdf.stderr)


if __name__ == "__main__":
    unittest.main()
