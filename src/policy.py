"""Policy, RBAC, and PII redaction engine for SQL agent queries."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Callable

SYSTEM_TABLES: frozenset[str] = frozenset(
    {
        "sqlite_master",
        "sqlite_schema",
        "sqlite_temp_master",
        "sqlite_temp_schema",
        "sqlite_sequence",
    }
)

_EMAIL_RE = re.compile(r"\b([A-Za-z0-9._%+-])[A-Za-z0-9._%+-]*@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-(\d{4})\b")
_PHONE_RE = re.compile(r"(?<!\d)(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?(\d{4})(?!\d)")


class PolicyViolationError(PermissionError):
    """Raised when a query violates table/column RBAC or execution policy."""


def mask_email(value: str) -> str:
    """Mask email local-part while preserving domain, e.g. a***@example.com."""
    if "@" not in value:
        return "***"
    local, domain = value.split("@", 1)
    prefix = local[0] if local else ""
    return f"{prefix}***@{domain}"


def mask_phone(value: str) -> str:
    """Mask phone number preserving last 4 digits, e.g. ***-***-4567."""
    digits = re.sub(r"\D", "", value)
    if len(digits) >= 4:
        return f"***-***-{digits[-4:]}"
    return "***-***-****"


def mask_ssn(value: str) -> str:
    """Mask SSN/tax-id preserving last 4 digits, e.g. ***-**-6789."""
    digits = re.sub(r"\D", "", value)
    if len(digits) >= 4:
        return f"***-**-{digits[-4:]}"
    return "***-**-****"


def mask_generic(_: str) -> str:
    """Fully redact sensitive string value."""
    return "[REDACTED]"


PII_MASKERS: dict[str, Callable[[str], str]] = {
    "email": mask_email,
    "phone": mask_phone,
    "ssn": mask_ssn,
    "tax_id": mask_ssn,
    "redact": mask_generic,
}


@dataclass(frozen=True, slots=True)
class PIIRule:
    """Custom regex-based PII redaction rule."""

    name: str
    pattern: re.Pattern[str]
    replacement: str


def _auto_redact_text(text: str) -> tuple[str, list[str]]:
    """Apply automatic regex-based PII masking to free-form text."""
    hits: list[str] = []
    updated = text

    if _EMAIL_RE.search(updated):
        updated = _EMAIL_RE.sub(lambda m: f"{m.group(1)}***@{m.group(2)}", updated)
        hits.append("email")

    if _SSN_RE.search(updated):
        updated = _SSN_RE.sub(lambda m: f"***-**-{m.group(1)}", updated)
        hits.append("ssn")

    if _PHONE_RE.search(updated):
        updated = _PHONE_RE.sub(lambda m: f"***-***-{m.group(1)}", updated)
        hits.append("phone")

    return updated, hits


@dataclass(slots=True)
class QueryPolicy:
    """Access control, PII masking, and resource-limit policy for SQL queries."""

    allowed_tables: set[str] | None = None
    denied_tables: set[str] = field(default_factory=set)
    denied_columns: set[str] = field(default_factory=set)
    pii_columns: dict[str, str] = field(default_factory=dict)
    auto_redact_pii: bool = True
    custom_pii_rules: list[PIIRule] = field(default_factory=list)
    max_rows: int = 100
    timeout_ms: int = 1000
    block_full_table_scan: bool = False
    block_system_tables: bool = True

    def __post_init__(self) -> None:
        if self.allowed_tables is not None:
            self.allowed_tables = {t.lower() for t in self.allowed_tables}
        self.denied_tables = {t.lower() for t in self.denied_tables}
        self.denied_columns = {c.lower() for c in self.denied_columns}
        self.pii_columns = {k.lower(): v.lower() for k, v in self.pii_columns.items()}
        if self.max_rows <= 0:
            raise ValueError("max_rows must be positive")
        if self.timeout_ms <= 0:
            raise ValueError("timeout_ms must be positive")

    def check_tables(self, tables: tuple[str, ...] | list[str]) -> None:
        """Verify all referenced tables comply with allowlist/denylist rules."""
        for table in tables:
            t = table.lower()
            if self.block_system_tables and t in SYSTEM_TABLES:
                raise PolicyViolationError(f"Access to system table {t!r} is denied")
            if t in self.denied_tables:
                raise PolicyViolationError(f"Access to table {t!r} is denied by policy")
            if self.allowed_tables is not None and t not in self.allowed_tables:
                raise PolicyViolationError(f"Table {t!r} is not in allowed_tables")

    def is_column_denied(self, column: str, table: str | None = None) -> bool:
        """Return True if column is denied globally or for the given table."""
        col = column.lower()
        if col in self.denied_columns:
            return True
        if table is not None and f"{table.lower()}.{col}" in self.denied_columns:
            return True
        return False

    def check_result_columns(
        self, columns: list[str], tables: tuple[str, ...] | list[str]
    ) -> None:
        """Verify no denied columns appear in query result projections."""
        norm_tables = [t.lower() for t in tables]
        for col in columns:
            if self.is_column_denied(col):
                raise PolicyViolationError(f"Access to column {col!r} is denied by policy")
            for tbl in norm_tables:
                if self.is_column_denied(col, tbl):
                    raise PolicyViolationError(
                        f"Access to column {tbl}.{col} is denied by policy"
                    )

    def redact_rows(
        self, columns: list[str], rows: list[tuple[Any, ...]]
    ) -> tuple[list[list[Any]], dict[str, int]]:
        """Mask PII values in result rows and return (redacted_rows, redaction_counts)."""
        redactions: dict[str, int] = {}
        norm_cols = [c.lower() for c in columns]
        out_rows: list[list[Any]] = []

        for row in rows:
            new_row: list[Any] = []
            for idx, val in enumerate(row):
                if not isinstance(val, str):
                    new_row.append(val)
                    continue

                col_name = norm_cols[idx] if idx < len(norm_cols) else ""
                pii_kind = self.pii_columns.get(col_name)
                if pii_kind is not None:
                    masker = PII_MASKERS.get(pii_kind, mask_generic)
                    masked = masker(val)
                    if masked != val:
                        redactions[pii_kind] = redactions.get(pii_kind, 0) + 1
                    new_row.append(masked)
                    continue

                updated = val
                if self.auto_redact_pii:
                    updated, hits = _auto_redact_text(updated)
                    for hit in hits:
                        redactions[hit] = redactions.get(hit, 0) + 1

                for rule in self.custom_pii_rules:
                    if rule.pattern.search(updated):
                        updated = rule.pattern.sub(rule.replacement, updated)
                        redactions[rule.name] = redactions.get(rule.name, 0) + 1

                new_row.append(updated)
            out_rows.append(new_row)

        return out_rows, redactions
