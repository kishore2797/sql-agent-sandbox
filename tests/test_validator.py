"""Tests for SQL lexer and read-only validator."""

from __future__ import annotations

import unittest

from src.validator import SQLValidator, ValidationError


class TestSQLValidator(unittest.TestCase):
    def setUp(self) -> None:
        self.validator = SQLValidator()

    def test_allows_simple_select_and_trailing_semicolon(self) -> None:
        res = self.validator.validate("SELECT id, name FROM customers;")
        self.assertEqual(res.statement_type, "SELECT")
        self.assertEqual(res.tables, ("customers",))

    def test_allows_with_cte_select_and_excludes_cte_from_tables(self) -> None:
        sql = """
        WITH active AS (
            SELECT id, name FROM customers
        ),
        recent AS (
            SELECT customer_id FROM orders
        )
        SELECT a.name FROM active a JOIN recent r ON a.id = r.customer_id
        """
        res = self.validator.validate(sql)
        self.assertEqual(res.statement_type, "WITH")
        self.assertEqual(res.tables, ("customers", "orders"))

    def test_strips_line_and_block_comments_safely(self) -> None:
        sql = """
        -- leading comment with DROP TABLE customers
        SELECT /* inline comment; DELETE FROM orders */ id, 'DROP TABLE x' AS literal
        FROM customers /* trailing */
        """
        res = self.validator.validate(sql)
        self.assertEqual(res.tables, ("customers",))
        self.assertIn("'DROP TABLE x'", res.normalized_sql)

    def test_rejects_multi_statement_injection(self) -> None:
        with self.assertRaises(ValidationError):
            self.validator.validate("SELECT 1; DROP TABLE customers")

        with self.assertRaises(ValidationError):
            self.validator.validate("SELECT 1; SELECT 2;")

    def test_rejects_all_blocked_statements(self) -> None:
        blocked = [
            "INSERT INTO customers (id, name) VALUES (9, 'Mallory')",
            "UPDATE customers SET tier = 'enterprise' WHERE id = 4",
            "DELETE FROM customers WHERE id = 1",
            "DROP TABLE customers",
            "ALTER TABLE customers ADD COLUMN admin INTEGER",
            "CREATE TABLE evil (x TEXT)",
            "ATTACH DATABASE ':memory:' AS aux",
            "DETACH DATABASE aux",
            "PRAGMA table_info(customers)",
            "VACUUM",
            "REINDEX customers",
            "REPLACE INTO customers (id, name) VALUES (1, 'x')",
            "SAVEPOINT sp1",
        ]
        for sql in blocked:
            with self.subTest(sql=sql):
                with self.assertRaises(ValidationError):
                    self.validator.validate(sql)

    def test_rejects_cte_containing_write_keyword(self) -> None:
        sql = "WITH x AS (DELETE FROM customers) SELECT * FROM x"
        with self.assertRaises(ValidationError):
            self.validator.validate(sql)

    def test_rejects_unterminated_string_or_comment(self) -> None:
        with self.assertRaises(ValidationError):
            self.validator.validate("SELECT 'unterminated FROM customers")
        with self.assertRaises(ValidationError):
            self.validator.validate("SELECT /* unterminated")

    def test_rejects_empty_or_comment_only_query(self) -> None:
        with self.assertRaises(ValidationError):
            self.validator.validate("   ")
        with self.assertRaises(ValidationError):
            self.validator.validate("-- just a comment")


if __name__ == "__main__":
    unittest.main()
