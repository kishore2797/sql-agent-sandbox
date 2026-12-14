"""CLI smoke tests for sql-agent-sandbox."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from tests.test_sandbox import _create_test_db

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestCLI(unittest.TestCase):
    def test_cli_demo_exits_zero(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-m", "src.cli", "demo"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        self.assertIn("SQL Agent Sandbox Demo", proc.stdout)
        self.assertIn("STATUS: ALLOWED", proc.stdout)
        self.assertIn("STATUS: BLOCKED", proc.stdout)
        self.assertIn("Audit log entries recorded: 7", proc.stdout)

    def test_cli_query_against_file_db(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "cli.db"
            conn = _create_test_db(db_path)
            conn.close()

            proc = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "src.cli",
                    "query",
                    "--db",
                    str(db_path),
                    "--sql",
                    "SELECT id, email FROM users WHERE id = 1",
                    "--allow-table",
                    "users",
                ],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["rows"], [[1, "a***@example.com"]])


if __name__ == "__main__":
    unittest.main()
