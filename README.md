# sql-agent-sandbox

[![CI](https://github.com/kishore2797/sql-agent-sandbox/actions/workflows/ci.yml/badge.svg)](https://github.com/kishore2797/sql-agent-sandbox/actions/workflows/ci.yml)

Zero-dependency, read-only SQLite query sandbox for AI agents. Enforces lexical SQL validation, table/column RBAC, PII masking, row caps, `set_progress_handler` execution timeouts, `EXPLAIN QUERY PLAN` full-scan guards, and structured JSONL audit logging using Python 3 stdlib only.

## Architecture

```mermaid
flowchart LR
    A["AI Agent SQL"] --> B["SQLValidator (src/validator.py)"]
    B -->|"Single SELECT / WITH...SELECT"| C["QueryPolicy RBAC (src/policy.py)"]
    B -->|"Multi-stmt / DDL / DML / PRAGMA"| X["Blocked + Audit Log"]
    C -->|"Allowed tables & columns"| D["SandboxExecutor (src/sandbox.py)"]
    C -->|"Denied table/column"| X
    D -->|"EXPLAIN QUERY PLAN + Authorizer + Progress Handler"| E[("SQLite RO Mode")]
    E -->|"Bounded rows"| F["PII Redaction & Audit"]
    F --> G["QueryResult JSON"]
```

## Quickstart

Run the built-in demo (seeds an in-memory SQLite database and runs allowed, redacted, and blocked queries):

```bash
python3 -m src.cli demo
```

Run a single query against a SQLite file:

```bash
python3 -m src.cli query \
  --db path/to/app.db \
  --sql "SELECT id, email FROM customers WHERE tier = 'pro'" \
  --allow-table customers \
  --deny-column password_hash \
  --max-rows 50 \
  --timeout-ms 500 \
  --audit-log audit.jsonl
```

## Python API

```python
from src import QueryPolicy, SandboxExecutor

policy = QueryPolicy(
    allowed_tables={"customers", "orders"},
    denied_columns={"password_hash"},
    pii_columns={"email": "email", "phone": "phone", "ssn": "ssn"},
    max_rows=100,
    timeout_ms=1000,
    block_full_table_scan=True,
)

with SandboxExecutor(db_path="app.db", policy=policy, audit_log_path="audit.jsonl") as sandbox:
    result = sandbox.execute(
        "SELECT id, name, email FROM customers WHERE tier = 'enterprise'"
    )
    print(result.to_dict())
    # {
    #   "columns": ["id", "name", "email"],
    #   "rows": [[1, "Alice Chen", "a***@example.com"]],
    #   "truncated": false,
    #   "redactions": {"email": 1},
    #   "elapsed_ms": 0.18,
    #   "audit_id": "..."
    # }
```

## Security Controls

- **Lexical SQL Validator (`src/validator.py`)**: Tokenizes SQL while safely stripping `--` and `/* */` comments, preserving string literals, rejecting multi-statement queries, and allowing only `SELECT` or `WITH ... SELECT`. Blocks `INSERT`, `UPDATE`, `DELETE`, `DROP`, `ALTER`, `CREATE`, `ATTACH`, `DETACH`, `PRAGMA`, `VACUUM`, `REINDEX`, `REPLACE`, `SAVEPOINT`, and transaction control keywords.
- **Policy & RBAC (`src/policy.py`)**: Enforces table allowlists/denylists, blocks `sqlite_master` / `sqlite_schema` by default, enforces column denylists (including `SELECT *` via SQLite's `set_authorizer`), and masks PII (`email`, `phone`, `ssn`, `tax_id`, plus custom regex rules).
- **Execution Guardrails (`src/sandbox.py`)**: Opens file databases with `?mode=ro`, attaches `conn.set_authorizer(...)` as defense-in-depth, enforces `max_rows` truncation, enforces `timeout_ms` via `conn.set_progress_handler(...)`, optionally blocks unindexed full table scans via `EXPLAIN QUERY PLAN`, and records every attempt in-memory and to JSONL.

## Testing

```bash
python3 -m unittest discover -s tests -v
```

## License

MIT — Copyright (c) 2026 Kishore K.
