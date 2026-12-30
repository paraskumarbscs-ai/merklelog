"""End-to-end CLI tests including subprocess invocation."""

from __future__ import annotations

import contextlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from merklelog.cli import main as cli_main


class TestCLIWorkflow(unittest.TestCase):
    def _run_cli(self, argv: list[str]) -> tuple[int, str, str]:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = cli_main(argv)
        return code, stdout.getvalue(), stderr.getvalue()

    def test_end_to_end_cli_lifecycle_and_tamper_detection(self) -> None:
        secret_hex = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            log_dir = root / "auditlog"
            batch_file = root / "batch.txt"
            batch_file.write_text("deploy-2\ndeploy-3\ndeploy-4\n", encoding="utf-8")

            sth1_file = root / "sth1.json"
            sth4_file = root / "sth4.json"
            proof_file = root / "inc2.json"
            cons_file = root / "cons1_4.json"

            code, out, _ = self._run_cli(["init", str(log_dir), "--log-id", "ci-log", "--json"])
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out)["tree_size"], 0)

            code, out, _ = self._run_cli(
                ["append", str(log_dir), "deploy-1", "--sign", "--secret-hex", secret_hex, "--json"]
            )
            self.assertEqual(code, 0)
            append_data = json.loads(out)
            self.assertEqual(append_data["leaf_index"], 0)
            sth1_file.write_text(json.dumps(append_data["sth"]), encoding="utf-8")

            code, out, _ = self._run_cli(
                [
                    "append-batch",
                    str(log_dir),
                    "--lines-file",
                    str(batch_file),
                    "--sign",
                    "--secret-hex",
                    secret_hex,
                    "--json",
                ]
            )
            self.assertEqual(code, 0)
            batch_data = json.loads(out)
            self.assertEqual(batch_data["tree_size"], 4)
            sth4_file.write_text(json.dumps(batch_data["sth"]), encoding="utf-8")

            code, _, _ = self._run_cli(
                ["prove", str(log_dir), "--index", "2", "--out", str(proof_file)]
            )
            self.assertEqual(code, 0)

            code, out, _ = self._run_cli(
                [
                    "verify-inclusion",
                    "--proof",
                    str(proof_file),
                    "--data",
                    "deploy-3",
                    "--json",
                ]
            )
            self.assertEqual(code, 0)
            self.assertTrue(json.loads(out)["valid"])

            code, out, _ = self._run_cli(
                [
                    "verify-inclusion",
                    "--proof",
                    str(proof_file),
                    "--data",
                    "forged-deploy",
                    "--json",
                ]
            )
            self.assertEqual(code, 2)
            self.assertFalse(json.loads(out)["valid"])

            code, _, _ = self._run_cli(
                ["consistency", str(log_dir), "--first", "1", "--second", "4", "--out", str(cons_file)]
            )
            self.assertEqual(code, 0)

            code, out, _ = self._run_cli(
                ["verify-consistency", "--proof", str(cons_file), "--json"]
            )
            self.assertEqual(code, 0)
            self.assertTrue(json.loads(out)["valid"])

            code, out, _ = self._run_cli(
                [
                    "verify-heads",
                    "--older",
                    str(sth1_file),
                    "--newer",
                    str(sth4_file),
                    "--proof",
                    str(cons_file),
                    "--secret-hex",
                    secret_hex,
                    "--json",
                ]
            )
            self.assertEqual(code, 0)
            self.assertTrue(json.loads(out)["valid"])

            code, out, _ = self._run_cli(["inspect", str(log_dir), "--index", "1"])
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out)["entry"]["payload_utf8"], "deploy-2")

            code, out, _ = self._run_cli(["inspect", str(log_dir), "--ascii", "--index", "2"])
            self.assertEqual(code, 0)
            self.assertIn("TARGET LEAF", out)

            code, out, _ = self._run_cli(["audit", str(log_dir), "--secret-hex", secret_hex, "--json"])
            self.assertEqual(code, 0)
            self.assertTrue(json.loads(out)["ok"])

            # Simulate tamper and assert audit detects it with exit code 2.
            code, _, _ = self._run_cli(["tamper", str(log_dir), "--index", "1", "--mode", "payload"])
            self.assertEqual(code, 0)

            code, out, _ = self._run_cli(["audit", str(log_dir), "--secret-hex", secret_hex, "--json"])
            self.assertEqual(code, 2)
            self.assertFalse(json.loads(out)["ok"])

    def test_module_subprocess_entrypoint(self) -> None:
        repo_root = str(Path(__file__).resolve().parent.parent)
        with tempfile.TemporaryDirectory() as tmp:
            log_dir = Path(tmp) / "subproc-log"
            proc = subprocess.run(
                [sys.executable, "-m", "merklelog", "init", str(log_dir), "--json"],
                cwd=repo_root,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(json.loads(proc.stdout)["log_id"], "default-log")


if __name__ == "__main__":
    unittest.main()
