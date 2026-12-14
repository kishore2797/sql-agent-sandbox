"""Runnable CLI and demo for sql-agent-sandbox."""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from typing import Sequence

from src.policy import PolicyViolationError, QueryPolicy
from src.sandbox import QueryTimeoutError, SandboxExecutor
from src.validator import ValidationError


def seed_demo_database() -> sqlite3.Connection:
    """Create and seed an in-memory SQLite database for the sandbox demo."""
    conn = sqlite3.connect(":memory:")
    conn.executescript(
        """
        CREATE TABLE customers (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            email TEXT NOT NULL,
            phone TEXT NOT NULL,
            ssn TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            tier TEXT NOT NULL
        );

        CREATE INDEX idx_customers_tier ON customers(tier);

        CREATE TABLE orders (
            id INTEGER PRIMARY KEY,
            customer_id INTEGER NOT NULL REFERENCES customers(id),
            product TEXT NOT NULL,
            amount_cents INTEGER NOT NULL,
            created_at TEXT NOT NULL
        );

        CREATE INDEX idx_orders_customer_id ON orders(customer_id);

        CREATE TABLE audit_secrets (
            id INTEGER PRIMARY KEY,
            api_key TEXT NOT NULL
        );

        INSERT INTO customers (id, name, email, phone, ssn, password_hash, tier) VALUES
            (1, 'Alice Chen', 'alice.chen@example.com', '+1-415-555-0192', '123-45-6789', 'sha256:aaa111', 'enterprise'),
            (2, 'Bob Patel', 'bob.patel@example.org', '(212) 555-0148', '987-65-4321', 'sha256:bbb222', 'pro'),
            (3, 'Carol Diaz', 'carol.diaz@example.net', '650-555-0177', '555-12-3456', 'sha256:ccc333', 'pro'),
            (4, 'Dan Kim', 'dan.kim@example.io', '312-555-0133', '444-98-7654', 'sha256:ddd444', 'free');

        INSERT INTO orders (id, customer_id, product, amount_cents, created_at) VALUES
            (101, 1, 'Sandbox Pro', 4900, '2026-01-10'),
            (102, 1, 'Audit Addon', 1900, '2026-01-12'),
            (103, 2, 'Sandbox Pro', 4900, '2026-01-15'),
            (104, 3, 'Starter Pack', 1500, '2026-01-18'),
            (105, 4, 'Starter Pack', 1500, '2026-01-20');

        INSERT INTO audit_secrets (id, api_key) VALUES
            (1, 'sk-live-secret-demo-key-0001');
        """
    )
    return conn


def run_demo() -> int:
    """Run an end-to-end demonstration of allowed, redacted, and blocked queries."""
    conn = seed_demo_database()
    policy = QueryPolicy(
        allowed_tables={"customers", "orders"},
        denied_tables={"audit_secrets"},
        denied_columns={"password_hash"},
        pii_columns={"email": "email", "phone": "phone", "ssn": "ssn"},
        max_rows=3,
        timeout_ms=1000,
    )
    sandbox = SandboxExecutor(connection=conn, policy=policy)

    scenarios: list[tuple[str, str]] = [
        (
            "Allowed JOIN with PII redaction",
            "SELECT c.name, c.email, c.phone, c.ssn, o.product, o.amount_cents "
            "FROM customers c JOIN orders o ON c.id = o.customer_id "
            "WHERE c.tier = 'enterprise'",
        ),
        (
            "Allowed CTE with row cap (max_rows=3)",
            "WITH top_orders AS (SELECT customer_id, product, amount_cents FROM orders) "
            "SELECT * FROM top_orders ORDER BY amount_cents DESC",
        ),
        (
            "Blocked multi-statement SQL injection",
            "SELECT name FROM customers; DROP TABLE customers;",
        ),
        (
            "Blocked PRAGMA metadata probe",
            "PRAGMA table_info(customers)",
        ),
        (
            "Blocked ATTACH database attempt",
            "ATTACH DATABASE ':memory:' AS extra_db",
        ),
        (
            "Blocked RBAC denied table (audit_secrets)",
            "SELECT api_key FROM audit_secrets",
        ),
        (
            "Blocked RBAC denied column (password_hash)",
            "SELECT name, password_hash FROM customers",
        ),
    ]

    print("=== SQL Agent Sandbox Demo ===\n")
    for title, sql in scenarios:
        print(f"[{title}]")
        print(f"  SQL: {sql}")
        try:
            result = sandbox.execute(sql)
            print("  STATUS: ALLOWED")
            print(f"  RESULT: {json.dumps(result.to_dict())}")
        except (ValidationError, PolicyViolationError, QueryTimeoutError) as exc:
            print(f"  STATUS: BLOCKED ({type(exc).__name__})")
            print(f"  REASON: {exc}")
        print()

    print(f"Audit log entries recorded: {len(sandbox.audit_log)}")
    conn.close()
    return 0


def run_query_cmd(args: argparse.Namespace) -> int:
    """Execute a single SQL query against a SQLite file under policy."""
    policy = QueryPolicy(
        allowed_tables=set(args.allow_table) if args.allow_table else None,
        denied_tables=set(args.deny_table or ()),
        denied_columns=set(args.deny_column or ()),
        max_rows=args.max_rows,
        timeout_ms=args.timeout_ms,
        block_full_table_scan=args.block_full_scan,
    )
    with SandboxExecutor(
        db_path=args.db,
        policy=policy,
        audit_log_path=args.audit_log,
    ) as sandbox:
        try:
            result = sandbox.execute(args.sql)
            print(json.dumps(result.to_dict(), indent=2))
            return 0
        except (ValidationError, PolicyViolationError, QueryTimeoutError) as exc:
            print(json.dumps({"error": type(exc).__name__, "detail": str(exc)}), file=sys.stderr)
            return 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sql-agent-sandbox",
        description="Read-only SQLite sandbox for AI agent SQL queries.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("demo", help="Run the interactive demo with a seeded in-memory database")

    q_parser = sub.add_parser("query", help="Run a single read-only query against a SQLite file")
    q_parser.add_argument("--db", required=True, help="Path to SQLite database file")
    q_parser.add_argument("--sql", required=True, help="SQL query to execute")
    q_parser.add_argument("--max-rows", type=int, default=100, help="Maximum rows to return")
    q_parser.add_argument("--timeout-ms", type=int, default=1000, help="Query timeout in ms")
    q_parser.add_argument("--allow-table", action="append", help="Allowed table (repeatable)")
    q_parser.add_argument("--deny-table", action="append", help="Denied table (repeatable)")
    q_parser.add_argument("--deny-column", action="append", help="Denied column (repeatable)")
    q_parser.add_argument("--block-full-scan", action="store_true", help="Block full table scans")
    q_parser.add_argument("--audit-log", help="Optional JSONL audit log file path")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "demo":
        return run_demo()
    if args.command == "query":
        return run_query_cmd(args)
    parser.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
