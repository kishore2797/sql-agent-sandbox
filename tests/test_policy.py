"""Tests for RBAC policy and PII redaction engine."""

from __future__ import annotations

import re
import unittest

from src.policy import PIIRule, PolicyViolationError, QueryPolicy


class TestQueryPolicy(unittest.TestCase):
    def test_table_allowlist_and_denylist(self) -> None:
        policy = QueryPolicy(
            allowed_tables={"customers", "orders"},
            denied_tables={"orders"},
        )
        policy.check_tables(("customers",))
        with self.assertRaises(PolicyViolationError):
            policy.check_tables(("orders",))
        with self.assertRaises(PolicyViolationError):
            policy.check_tables(("invoices",))

    def test_blocks_system_tables_by_default(self) -> None:
        policy = QueryPolicy()
        with self.assertRaises(PolicyViolationError):
            policy.check_tables(("sqlite_master",))
        with self.assertRaises(PolicyViolationError):
            policy.check_tables(("sqlite_schema",))

    def test_column_denylist_global_and_qualified(self) -> None:
        policy = QueryPolicy(denied_columns={"password_hash", "customers.secret_note"})
        with self.assertRaises(PolicyViolationError):
            policy.check_result_columns(["name", "password_hash"], ("customers",))
        with self.assertRaises(PolicyViolationError):
            policy.check_result_columns(["name", "secret_note"], ("customers",))
        policy.check_result_columns(["name", "secret_note"], ("orders",))

    def test_explicit_pii_column_redaction(self) -> None:
        policy = QueryPolicy(
            pii_columns={"email": "email", "phone": "phone", "ssn": "ssn", "tin": "tax_id"},
            auto_redact_pii=False,
        )
        rows = [
            ("Alice", "alice@example.com", "+1-415-555-0192", "123-45-6789", "98-7654321")
        ]
        redacted, counts = policy.redact_rows(
            ["name", "email", "phone", "ssn", "tin"],
            rows,
        )
        self.assertEqual(
            redacted[0],
            ["Alice", "a***@example.com", "***-***-0192", "***-**-6789", "***-**-4321"],
        )
        self.assertEqual(counts, {"email": 1, "phone": 1, "ssn": 1, "tax_id": 1})

    def test_auto_redact_pii_in_free_text(self) -> None:
        policy = QueryPolicy(auto_redact_pii=True)
        rows = [("Contact bob@corp.io or 212-555-0148, SSN 123-45-6789", 42)]
        redacted, counts = policy.redact_rows(["notes", "count"], rows)
        self.assertEqual(
            redacted[0][0],
            "Contact b***@corp.io or ***-***-0148, SSN ***-**-6789",
        )
        self.assertEqual(redacted[0][1], 42)
        self.assertEqual(counts, {"email": 1, "ssn": 1, "phone": 1})

    def test_custom_pii_rule(self) -> None:
        policy = QueryPolicy(
            auto_redact_pii=False,
            custom_pii_rules=[
                PIIRule("api_key", re.compile(r"sk-[A-Za-z0-9]{8,}"), "[KEY_REDACTED]")
            ],
        )
        redacted, counts = policy.redact_rows(["payload"], [("token=sk-abcd1234efgh",)])
        self.assertEqual(redacted[0][0], "token=[KEY_REDACTED]")
        self.assertEqual(counts, {"api_key": 1})


if __name__ == "__main__":
    unittest.main()
