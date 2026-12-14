"""Read-only SQLite sandbox executor with policy enforcement and audit logging."""

from __future__ import annotations

import json
import sqlite3
import time
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from src.policy import PolicyViolationError, QueryPolicy
from src.validator import SQLValidator, ValidationError


class QueryTimeoutError(TimeoutError):
    """Raised when a query exceeds the configured execution timeout."""


@dataclass(frozen=True, slots=True)
class QueryResult:
    """Structured result returned by SandboxExecutor.execute()."""

    columns: list[str]
    rows: list[list[Any]]
    truncated: bool
    redactions: dict[str, int]
    elapsed_ms: float
    audit_id: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class AuditRecord:
    """Audit log entry for every query attempted against the sandbox."""

    audit_id: str
    timestamp: str
    sql: str
    status: str
    reason: str | None
    row_count: int
    truncated: bool
    redactions: dict[str, int]
    elapsed_ms: float
    tables: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["tables"] = list(self.tables)
        return data


class SandboxExecutor:
    """Executes validated read-only SQL queries against SQLite under a QueryPolicy."""

    def __init__(
        self,
        *,
        db_path: str | Path | None = None,
        connection: sqlite3.Connection | None = None,
        policy: QueryPolicy | None = None,
        validator: SQLValidator | None = None,
        audit_log_path: str | Path | None = None,
    ) -> None:
        if (db_path is None) == (connection is None):
            raise ValueError("Provide exactly one of db_path or connection")

        self._owns_connection = db_path is not None
        if db_path is not None:
            resolved = Path(db_path).resolve()
            if not resolved.exists():
                raise FileNotFoundError(f"SQLite database not found: {resolved}")
            uri = f"file:{resolved}?mode=ro"
            self._conn = sqlite3.connect(uri, uri=True, check_same_thread=False)
        else:
            assert connection is not None
            self._conn = connection

        self.policy = policy or QueryPolicy()
        self.validator = validator or SQLValidator()
        self.audit_log_path = Path(audit_log_path) if audit_log_path is not None else None
        self.audit_log: list[AuditRecord] = []

    def close(self) -> None:
        """Close the owned SQLite connection if opened from db_path."""
        if self._owns_connection:
            self._conn.close()

    def __enter__(self) -> SandboxExecutor:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _record_audit(
        self,
        *,
        audit_id: str,
        sql: str,
        status: str,
        reason: str | None,
        row_count: int,
        truncated: bool,
        redactions: dict[str, int],
        elapsed_ms: float,
        tables: tuple[str, ...],
    ) -> None:
        record = AuditRecord(
            audit_id=audit_id,
            timestamp=datetime.now(timezone.utc).isoformat(),
            sql=sql,
            status=status,
            reason=reason,
            row_count=row_count,
            truncated=truncated,
            redactions=redactions,
            elapsed_ms=round(elapsed_ms, 3),
            tables=tables,
        )
        self.audit_log.append(record)
        if self.audit_log_path is not None:
            self.audit_log_path.parent.mkdir(parents=True, exist_ok=True)
            with self.audit_log_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(record.to_dict()) + "\n")

    def _make_authorizer(
        self, denied_reason: list[str]
    ) -> Any:
        policy = self.policy

        def authorizer(
            action: int,
            arg1: str | None,
            arg2: str | None,
            _db_name: str | None,
            _trigger_name: str | None,
        ) -> int:
            allowed_actions = {
                sqlite3.SQLITE_SELECT,
                sqlite3.SQLITE_FUNCTION,
                getattr(sqlite3, "SQLITE_RECURSIVE", 33),
            }
            if action in allowed_actions:
                return sqlite3.SQLITE_OK

            if action == sqlite3.SQLITE_READ:
                table = arg1 or ""
                column = arg2 or ""
                if table:
                    try:
                        policy.check_tables((table,))
                    except PolicyViolationError as exc:
                        denied_reason.append(str(exc))
                        return sqlite3.SQLITE_DENY
                if column and policy.is_column_denied(column, table or None):
                    denied_reason.append(
                        f"Access to column {table}.{column} is denied by policy"
                        if table
                        else f"Access to column {column!r} is denied by policy"
                    )
                    return sqlite3.SQLITE_DENY
                return sqlite3.SQLITE_OK

            denied_reason.append(f"SQLite operation {action} is denied in read-only sandbox")
            return sqlite3.SQLITE_DENY

        return authorizer

    def _check_query_plan(self, normalized_sql: str) -> None:
        """Inspect EXPLAIN QUERY PLAN and block unindexed full table scans."""
        cursor = self._conn.execute(f"EXPLAIN QUERY PLAN {normalized_sql}")
        plan_rows = cursor.fetchall()
        for row in plan_rows:
            detail = str(row[-1]) if row else ""
            upper = detail.upper()
            if upper.startswith("SCAN "):
                # Allow virtual subquery/constant scans, block real table scans
                if upper.startswith(("SCAN SUBQUERY", "SCAN CONSTANT")):
                    continue
                raise PolicyViolationError(
                    f"Full table scan blocked by policy: {detail}"
                )

    def execute(self, sql: str) -> QueryResult:
        """Validate, authorize, execute, and redact a SQL query."""
        audit_id = uuid.uuid4().hex[:12]
        start = time.monotonic()
        tables: tuple[str, ...] = ()

        try:
            validation = self.validator.validate(sql)
            tables = validation.tables
            self.policy.check_tables(tables)

            denied_reason: list[str] = []
            deadline = time.monotonic() + (self.policy.timeout_ms / 1000.0)

            def progress_handler() -> int:
                return 1 if time.monotonic() > deadline else 0

            self._conn.set_authorizer(self._make_authorizer(denied_reason))
            self._conn.set_progress_handler(progress_handler, 100)
            try:
                if self.policy.block_full_table_scan:
                    self._check_query_plan(validation.normalized_sql)

                cursor = self._conn.execute(validation.normalized_sql)
                columns = [desc[0] for desc in (cursor.description or ())]
                self.policy.check_result_columns(columns, tables)

                raw_rows = cursor.fetchmany(self.policy.max_rows + 1)
            except sqlite3.OperationalError as exc:
                msg = str(exc).lower()
                if "interrupted" in msg:
                    raise QueryTimeoutError(
                        f"Query exceeded timeout of {self.policy.timeout_ms} ms"
                    ) from exc
                if denied_reason:
                    raise PolicyViolationError(denied_reason[0]) from exc
                raise
            except sqlite3.DatabaseError as exc:
                if denied_reason:
                    raise PolicyViolationError(denied_reason[0]) from exc
                raise
            finally:
                self._conn.set_progress_handler(None, 0)
                self._conn.set_authorizer(None)

            truncated = len(raw_rows) > self.policy.max_rows
            bounded_rows = raw_rows[: self.policy.max_rows]
            redacted_rows, redactions = self.policy.redact_rows(columns, bounded_rows)
            elapsed_ms = round((time.monotonic() - start) * 1000.0, 3)

            self._record_audit(
                audit_id=audit_id,
                sql=sql,
                status="allowed",
                reason=None,
                row_count=len(redacted_rows),
                truncated=truncated,
                redactions=redactions,
                elapsed_ms=elapsed_ms,
                tables=tables,
            )

            return QueryResult(
                columns=columns,
                rows=redacted_rows,
                truncated=truncated,
                redactions=redactions,
                elapsed_ms=elapsed_ms,
                audit_id=audit_id,
            )

        except (ValidationError, PolicyViolationError, QueryTimeoutError) as exc:
            elapsed_ms = round((time.monotonic() - start) * 1000.0, 3)
            status = "timeout" if isinstance(exc, QueryTimeoutError) else "blocked"
            self._record_audit(
                audit_id=audit_id,
                sql=sql,
                status=status,
                reason=str(exc),
                row_count=0,
                truncated=False,
                redactions={},
                elapsed_ms=elapsed_ms,
                tables=tables,
            )
            raise
        except Exception as exc:
            elapsed_ms = round((time.monotonic() - start) * 1000.0, 3)
            self._record_audit(
                audit_id=audit_id,
                sql=sql,
                status="error",
                reason=str(exc),
                row_count=0,
                truncated=False,
                redactions={},
                elapsed_ms=elapsed_ms,
                tables=tables,
            )
            raise
