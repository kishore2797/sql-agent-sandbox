"""End-to-end tests for SandboxExecutor, row caps, timeouts, EXPLAIN guard, and audit logs."""

from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from src.policy import PolicyViolationError, QueryPolicy
from src.sandbox import QueryTimeoutError, SandboxExecutor
from src.validator import ValidationError


def _create_test_db(path: Path | None = None) -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:" if path is None else str(path))
    conn.executescript(
        """
        CREATE TABLE users (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            email TEXT NOT NULL,
            phone TEXT NOT NULL,
            ssn TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL
        );
        CREATE INDEX idx_users_role ON users(role);

        CREATE TABLE secrets (
            id INTEGER PRIMARY KEY,
            token TEXT NOT NULL
        );

        INSERT INTO users (id, name, email, phone, ssn, password_hash, role) VALUES
            (1, 'Alice', 'alice@example.com', '415-555-0101', '123-45-6789', 'hash1', 'admin'),
            (2, 'Bob', 'bob@example.com', '415-555-0102', '234-56-7890', 'hash2', 'user'),
            (3, 'Carol', 'carol@example.com', '415-555-0103', '345-67-8901', 'hash3', 'user'),
            (4, 'Dave', 'dave@example.com', '415-555-0104', '456-78-9012', 'hash4', 'user');

        INSERT INTO secrets (id, token) VALUES (1, 'super-secret');
        """
    )
    conn.commit()
    return conn


class TestSandboxExecutor(unittest.TestCase):
    def test_execute_returns_structured_result_and_redacts_pii(self) -> None:
        conn = _create_test_db()
        try:
            policy = QueryPolicy(
                allowed_tables={"users"},
                denied_columns={"password_hash"},
                pii_columns={"email": "email", "phone": "phone", "ssn": "ssn"},
                max_rows=10,
            )
            sandbox = SandboxExecutor(connection=conn, policy=policy)
            result = sandbox.execute(
                "SELECT id, name, email, phone, ssn FROM users WHERE role = 'admin'"
            )
            self.assertEqual(result.columns, ["id", "name", "email", "phone", "ssn"])
            self.assertEqual(len(result.rows), 1)
            self.assertEqual(
                result.rows[0],
                [1, "Alice", "a***@example.com", "***-***-0101", "***-**-6789"],
            )
            self.assertFalse(result.truncated)
            self.assertEqual(result.redactions, {"email": 1, "phone": 1, "ssn": 1})
            self.assertGreaterEqual(result.elapsed_ms, 0.0)
            self.assertTrue(result.audit_id)
        finally:
            conn.close()

    def test_row_cap_truncation(self) -> None:
        conn = _create_test_db()
        try:
            sandbox = SandboxExecutor(connection=conn, policy=QueryPolicy(max_rows=2))
            res = sandbox.execute("SELECT id, name FROM users ORDER BY id")
            self.assertEqual(len(res.rows), 2)
            self.assertTrue(res.truncated)
        finally:
            conn.close()

    def test_select_star_blocked_when_table_has_denied_column(self) -> None:
        conn = _create_test_db()
        try:
            sandbox = SandboxExecutor(
                connection=conn,
                policy=QueryPolicy(denied_columns={"password_hash"}),
            )
            with self.assertRaises(PolicyViolationError):
                sandbox.execute("SELECT * FROM users")
        finally:
            conn.close()

    def test_timeout_enforcement_via_progress_handler(self) -> None:
        conn = _create_test_db()
        try:
            sandbox = SandboxExecutor(
                connection=conn,
                policy=QueryPolicy(timeout_ms=5),
            )
            heavy_sql = (
                "WITH RECURSIVE cnt(x) AS ("
                "SELECT 1 UNION ALL SELECT x + 1 FROM cnt WHERE x < 10000000"
                ") SELECT count(*) FROM cnt"
            )
            with self.assertRaises(QueryTimeoutError):
                sandbox.execute(heavy_sql)
            self.assertEqual(sandbox.audit_log[-1].status, "timeout")
        finally:
            conn.close()

    def test_explain_query_plan_full_scan_guard(self) -> None:
        conn = _create_test_db()
        try:
            sandbox = SandboxExecutor(
                connection=conn,
                policy=QueryPolicy(block_full_table_scan=True),
            )
            # Indexed lookup on role uses SEARCH ... USING INDEX idx_users_role
            ok = sandbox.execute("SELECT id, name FROM users WHERE role = 'admin'")
            self.assertEqual(len(ok.rows), 1)

            # Unindexed filter on name triggers SCAN users
            with self.assertRaises(PolicyViolationError):
                sandbox.execute("SELECT id, name FROM users WHERE name = 'Alice'")
        finally:
            conn.close()

    def test_readonly_file_db_and_jsonl_audit_log(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "sample.db"
            audit_path = Path(tmpdir) / "audit.jsonl"
            conn = _create_test_db(db_path)
            conn.close()

            with SandboxExecutor(
                db_path=db_path,
                policy=QueryPolicy(allowed_tables={"users"}),
                audit_log_path=audit_path,
            ) as sandbox:
                res = sandbox.execute("SELECT id, name FROM users WHERE id = 1")
                self.assertEqual(res.rows, [[1, "Alice"]])

                with self.assertRaises(ValidationError):
                    sandbox.execute("DROP TABLE users")

                with self.assertRaises(PolicyViolationError):
                    sandbox.execute("SELECT token FROM secrets")

            lines = audit_path.read_text(encoding="utf-8").strip().splitlines()
            self.assertEqual(len(lines), 3)
            records = [json.loads(line) for line in lines]
            self.assertEqual([r["status"] for r in records], ["allowed", "blocked", "blocked"])


if __name__ == "__main__":
    unittest.main()
