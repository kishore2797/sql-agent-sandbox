"""SQL lexer and read-only query validator."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

TokenKind = Literal["WORD", "QUOTED_IDENT", "STRING", "NUMBER", "SYMBOL", "SEMICOLON"]

BLOCKED_KEYWORDS: frozenset[str] = frozenset(
    {
        "INSERT",
        "UPDATE",
        "DELETE",
        "DROP",
        "ALTER",
        "CREATE",
        "ATTACH",
        "DETACH",
        "PRAGMA",
        "VACUUM",
        "REINDEX",
        "REPLACE",
        "SAVEPOINT",
        "RELEASE",
        "BEGIN",
        "COMMIT",
        "ROLLBACK",
        "TRIGGER",
        "VIEW",
    }
)

ALLOWED_START_KEYWORDS: frozenset[str] = frozenset({"SELECT", "WITH"})


class ValidationError(ValueError):
    """Raised when a SQL query fails lexical or structural validation."""


@dataclass(frozen=True, slots=True)
class Token:
    """Single lexical token produced by the SQL lexer."""

    kind: TokenKind
    value: str
    pos: int

    @property
    def upper(self) -> str:
        return self.value.upper()


@dataclass(frozen=True, slots=True)
class ValidationResult:
    """Result of validating a SQL query."""

    normalized_sql: str
    statement_type: str
    tables: tuple[str, ...]


def tokenize_sql(sql: str) -> list[Token]:
    """Lex SQL into tokens while safely stripping comments and preserving strings.

    Raises ValidationError on empty input or unterminated literals/comments.
    """
    tokens: list[Token] = []
    n = len(sql)
    i = 0

    while i < n:
        ch = sql[i]

        if ch.isspace():
            i += 1
            continue

        # Line comment: -- ...
        if ch == "-" and i + 1 < n and sql[i + 1] == "-":
            newline = sql.find("\n", i + 2)
            i = n if newline == -1 else newline + 1
            continue

        # Block comment: /* ... */
        if ch == "/" and i + 1 < n and sql[i + 1] == "*":
            end = sql.find("*/", i + 2)
            if end == -1:
                raise ValidationError("Unterminated block comment in SQL query")
            i = end + 2
            continue

        # Single-quoted string literal: '...'
        if ch == "'":
            start = i
            i += 1
            buf: list[str] = []
            closed = False
            while i < n:
                if sql[i] == "'":
                    if i + 1 < n and sql[i + 1] == "'":
                        buf.append("'")
                        i += 2
                        continue
                    closed = True
                    i += 1
                    break
                buf.append(sql[i])
                i += 1
            if not closed:
                raise ValidationError("Unterminated string literal in SQL query")
            tokens.append(Token("STRING", "".join(buf), start))
            continue

        # Double-quoted or backtick-quoted identifier
        if ch in ('"', "`"):
            quote = ch
            start = i
            i += 1
            buf = []
            closed = False
            while i < n:
                if sql[i] == quote:
                    if i + 1 < n and sql[i + 1] == quote:
                        buf.append(quote)
                        i += 2
                        continue
                    closed = True
                    i += 1
                    break
                buf.append(sql[i])
                i += 1
            if not closed:
                raise ValidationError(f"Unterminated {quote}-quoted identifier in SQL query")
            tokens.append(Token("QUOTED_IDENT", "".join(buf), start))
            continue

        # Bracket-quoted identifier: [...]
        if ch == "[":
            start = i
            end = sql.find("]", i + 1)
            if end == -1:
                raise ValidationError("Unterminated bracketed identifier in SQL query")
            tokens.append(Token("QUOTED_IDENT", sql[i + 1 : end], start))
            i = end + 1
            continue

        # Semicolon
        if ch == ";":
            tokens.append(Token("SEMICOLON", ";", i))
            i += 1
            continue

        # Numbers
        if ch.isdigit() or (ch == "." and i + 1 < n and sql[i + 1].isdigit()):
            start = i
            i += 1
            while i < n and (sql[i].isalnum() or sql[i] in (".", "_")):
                i += 1
            tokens.append(Token("NUMBER", sql[start:i], start))
            continue

        # Unquoted words / keywords / identifiers
        if ch.isalpha() or ch == "_":
            start = i
            i += 1
            while i < n and (sql[i].isalnum() or sql[i] in ("_", "$")):
                i += 1
            tokens.append(Token("WORD", sql[start:i], start))
            continue

        # Two-char operators
        if i + 1 < n and sql[i : i + 2] in ("<=", ">=", "<>", "!=", "||", "=="):
            tokens.append(Token("SYMBOL", sql[i : i + 2], i))
            i += 2
            continue

        # Single-char symbol
        tokens.append(Token("SYMBOL", ch, i))
        i += 1

    return tokens


def _strip_trailing_semicolon(tokens: list[Token]) -> list[Token]:
    """Reject multi-statement queries and strip at most one trailing semicolon."""
    for idx, tok in enumerate(tokens):
        if tok.kind == "SEMICOLON":
            if idx != len(tokens) - 1:
                raise ValidationError("Multi-statement SQL queries are not allowed")
            return tokens[:-1]
    return tokens


def _extract_cte_names(tokens: list[Token]) -> set[str]:
    """Extract CTE names defined in a top-level WITH clause."""
    cte_names: set[str] = set()
    if not tokens or tokens[0].kind != "WORD" or tokens[0].upper != "WITH":
        return cte_names

    depth = 0
    i = 1
    if i < len(tokens) and tokens[i].kind == "WORD" and tokens[i].upper == "RECURSIVE":
        i += 1

    expect_cte_name = True
    while i < len(tokens):
        tok = tokens[i]
        if tok.kind == "SYMBOL" and tok.value == "(":
            depth += 1
        elif tok.kind == "SYMBOL" and tok.value == ")":
            depth = max(0, depth - 1)
        elif depth == 0:
            if expect_cte_name and tok.kind in ("WORD", "QUOTED_IDENT"):
                cte_names.add(tok.value.lower())
                expect_cte_name = False
            elif tok.kind == "SYMBOL" and tok.value == ",":
                expect_cte_name = True
            elif tok.kind == "WORD" and tok.upper == "SELECT":
                break
        i += 1

    return cte_names


def _extract_tables(tokens: list[Token], cte_names: set[str]) -> tuple[str, ...]:
    """Extract referenced table names from FROM and JOIN clauses."""
    tables: list[str] = []
    seen: set[str] = set()
    n = len(tokens)
    i = 0

    while i < n:
        tok = tokens[i]
        if tok.kind == "WORD" and tok.upper in ("FROM", "JOIN"):
            j = i + 1
            if j < n and tokens[j].kind in ("WORD", "QUOTED_IDENT"):
                ident = tokens[j].value
                # Handle schema.table syntax
                if j + 2 < n and tokens[j + 1].kind == "SYMBOL" and tokens[j + 1].value == ".":
                    if tokens[j + 2].kind in ("WORD", "QUOTED_IDENT"):
                        ident = tokens[j + 2].value
                norm = ident.lower()
                if norm not in cte_names and norm not in seen:
                    seen.add(norm)
                    tables.append(norm)
        i += 1

    return tuple(tables)


def _has_top_level_select(tokens: list[Token]) -> bool:
    """Return True if there is a SELECT keyword at parenthesis depth 0."""
    depth = 0
    for tok in tokens:
        if tok.kind == "SYMBOL" and tok.value == "(":
            depth += 1
        elif tok.kind == "SYMBOL" and tok.value == ")":
            depth = max(0, depth - 1)
        elif depth == 0 and tok.kind == "WORD" and tok.upper == "SELECT":
            return True
    return False


def _reconstruct_sql(tokens: list[Token]) -> str:
    """Reconstruct normalized SQL without comments for safe execution."""
    parts: list[str] = []
    for tok in tokens:
        if tok.kind == "STRING":
            escaped = tok.value.replace("'", "''")
            parts.append(f"'{escaped}'")
        elif tok.kind == "QUOTED_IDENT":
            escaped = tok.value.replace('"', '""')
            parts.append(f'"{escaped}"')
        else:
            parts.append(tok.value)
    return " ".join(parts)


class SQLValidator:
    """Validates that SQL is a single read-only SELECT or WITH...SELECT query."""

    def __init__(self, extra_blocked_keywords: frozenset[str] | None = None) -> None:
        self.blocked_keywords = BLOCKED_KEYWORDS | (extra_blocked_keywords or frozenset())

    def validate(self, sql: str) -> ValidationResult:
        """Validate SQL text and return normalized SQL plus extracted table names."""
        if not isinstance(sql, str) or not sql.strip():
            raise ValidationError("SQL query must be a non-empty string")

        raw_tokens = tokenize_sql(sql)
        if not raw_tokens:
            raise ValidationError("SQL query contains no executable tokens")

        tokens = _strip_trailing_semicolon(raw_tokens)
        if not tokens:
            raise ValidationError("SQL query contains no executable tokens")

        first = tokens[0]
        if first.kind != "WORD" or first.upper not in ALLOWED_START_KEYWORDS:
            raise ValidationError(
                f"Only SELECT and WITH...SELECT queries are allowed (got {first.value!r})"
            )

        for tok in tokens:
            if tok.kind == "WORD" and tok.upper in self.blocked_keywords:
                raise ValidationError(f"Blocked SQL keyword detected: {tok.upper}")

        if first.upper == "WITH" and not _has_top_level_select(tokens):
            raise ValidationError("WITH clause must terminate in a top-level SELECT statement")

        cte_names = _extract_cte_names(tokens)
        tables = _extract_tables(tokens, cte_names)
        normalized = _reconstruct_sql(tokens)

        return ValidationResult(
            normalized_sql=normalized,
            statement_type=first.upper,
            tables=tables,
        )
