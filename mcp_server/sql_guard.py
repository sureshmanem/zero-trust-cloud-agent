"""Deterministic SQL firewall built on the sqlglot AST.

This module is the *policy decision point* for every query the agent wants to run.
It never trusts the LLM: the SQL is parsed into an AST, walked node by node, and
either rejected or re-generated from the AST (so comments, stacked statements and
odd whitespace tricks never reach PostgreSQL).

Policy (fail-closed — anything not explicitly allowed is rejected):

* Exactly one statement, and it must be a plain ``SELECT``.
* No DDL / DML / DCL / transaction control anywhere in the tree — including inside
  CTEs (``WITH x AS (DELETE ... RETURNING *) SELECT ...``) and sub-queries.
* No set operations (``UNION`` / ``INTERSECT`` / ``EXCEPT``) — the classic
  injection vector for splicing extra tables into a result.
* No ``SELECT ... INTO``, no row locks (``FOR UPDATE``), no ``*`` projections
  (except ``count(*)``), no whole-row references (``SELECT t FROM orders t``).
* Only allow-listed tables in the ``public`` schema; no catalogs / system views.
* No access to PII columns, anywhere in the query (projection, WHERE, JOIN, ORDER BY).
* No dangerous / side-effecting functions (``pg_sleep``, ``pg_read_file``, ``dblink``,
  ``set_config``, ``nextval`` …).
* A ``LIMIT`` of at most :data:`MAX_ROWS` is always enforced on the outer query.

The database role used to execute queries is *also* read-only with column-level
grants (see ``scripts/init_db.sql``) — this guard is one layer of defence in depth,
not the only one.
"""

from __future__ import annotations

from dataclasses import dataclass, field

import sqlglot
from sqlglot import exp
from sqlglot.errors import SqlglotError

DIALECT = "postgres"
MAX_ROWS = 100
MAX_SQL_LENGTH = 8_000

#: Tables the agent may read. ``audit_logs`` is deliberately absent.
ALLOWED_TABLES: frozenset[str] = frozenset({"orders", "payments", "customer_tickets"})
ALLOWED_SCHEMAS: frozenset[str] = frozenset({"", "public"})

#: Column names that are PII / PCI and must never be read by the agent.
PII_COLUMNS: frozenset[str] = frozenset(
    {
        "customer_email",
        "email",
        "customer_name",
        "full_name",
        "first_name",
        "last_name",
        "phone",
        "phone_number",
        "customer_phone",
        "card_number",
        "pan",
        "cvv",
        "card_expiry",
        "ssn",
        "date_of_birth",
        "billing_address",
        "shipping_address",
        "address",
        "ip_address",
        "password",
        "password_hash",
    }
)

#: AST node types that can never appear anywhere in an allowed query.
_FORBIDDEN_NODES: tuple[type[exp.Expression], ...] = tuple(
    getattr(exp, name)
    for name in (
        "Insert",
        "Update",
        "Delete",
        "Merge",
        "Create",
        "Drop",
        "Alter",
        "TruncateTable",
        "Copy",
        "Grant",
        "Revoke",
        "Command",  # sqlglot's fallback for unparsed statements: VACUUM, DO, CALL, SET ROLE …
        "Set",
        "Transaction",
        "Commit",
        "Rollback",
        "Use",
        "Pragma",
        "LoadData",
        "Cache",
        "Uncache",
        "Refresh",
        "Analyze",
        "Comment",
        "Kill",
        "Into",  # SELECT ... INTO new_table
        "Lock",  # SELECT ... FOR UPDATE / FOR SHARE
        "SetOperation",  # UNION / INTERSECT / EXCEPT
        "Union",
        "Intersect",
        "Except",
    )
    if hasattr(exp, name)
)

_FORBIDDEN_FUNCTIONS: frozenset[str] = frozenset(
    {
        "pg_sleep",
        "pg_sleep_for",
        "pg_sleep_until",
        "pg_read_file",
        "pg_read_binary_file",
        "pg_ls_dir",
        "pg_stat_file",
        "pg_terminate_backend",
        "pg_cancel_backend",
        "pg_reload_conf",
        "pg_rotate_logfile",
        "lo_import",
        "lo_export",
        "lo_get",
        "lo_put",
        "dblink",
        "dblink_exec",
        "dblink_connect",
        "set_config",
        "current_setting",
        "nextval",
        "setval",
        "currval",
        "lastval",
        "txid_current",
        "query_to_xml",
        "query_to_xml_and_xmlschema",
        "table_to_xml",
        "cursor_to_xml",
        "database_to_xml",
        "schema_to_xml",
        "row_to_json",
        "to_json",
        "to_jsonb",
        "json_populate_record",
        "version",
    }
)
_FORBIDDEN_FUNCTION_PREFIXES: tuple[str, ...] = ("pg_", "lo_", "dblink", "xpath")


class SQLPolicyViolation(ValueError):
    """Raised by :func:`enforce` when a query violates the read-only policy."""


@dataclass(frozen=True)
class GuardResult:
    allowed: bool
    sql: str | None = None
    """Normalised, comment-free SQL regenerated from the AST (only when allowed)."""
    reason: str | None = None
    tables: tuple[str, ...] = field(default_factory=tuple)
    limit: int | None = None

    @classmethod
    def deny(cls, reason: str) -> GuardResult:
        return cls(allowed=False, reason=reason)


def _function_name(node: exp.Func) -> str:
    if isinstance(node, exp.Anonymous):
        return str(node.name).lower()
    return node.sql_name().lower()


def _collect_cte_names(root: exp.Expression) -> set[str]:
    return {cte.alias_or_name.lower() for cte in root.find_all(exp.CTE) if cte.alias_or_name}


def _collect_table_aliases(root: exp.Expression) -> set[str]:
    names: set[str] = set()
    for table in root.find_all(exp.Table):
        if table.name:
            names.add(table.name.lower())
        if table.alias:
            names.add(table.alias.lower())
    for sub in root.find_all(exp.Subquery):
        if sub.alias:
            names.add(sub.alias.lower())
    return names


def _check_tree(root: exp.Expression) -> tuple[str | None, tuple[str, ...]]:
    """Walk the AST. Returns ``(violation_reason_or_None, referenced_tables)``."""
    for node in root.walk():
        if isinstance(node, _FORBIDDEN_NODES):
            return f"forbidden SQL construct: {type(node).__name__.upper()}", ()

    cte_names = _collect_cte_names(root)
    tables: list[str] = []
    for table in root.find_all(exp.Table):
        name = (table.name or "").lower()
        schema = (table.db or "").lower()
        if not name:
            return "table-valued functions are not allowed", ()
        if table.catalog:
            return "cross-database references are not allowed", ()
        if name in cte_names and not schema:
            continue
        if schema not in ALLOWED_SCHEMAS:
            return f"schema '{schema}' is not allowed", ()
        if name not in ALLOWED_TABLES:
            return f"table '{name}' is not on the allow-list", ()
        tables.append(name)

    if not tables:
        return "query must read from at least one allow-listed table", ()

    for star in root.find_all(exp.Star):
        if not isinstance(star.parent, exp.Count):
            return "'*' projections are not allowed; list explicit non-PII columns", ()

    row_refs = _collect_table_aliases(root)
    for column in root.find_all(exp.Column):
        col = column.name.lower()
        if col in PII_COLUMNS:
            return f"column '{col}' is classified as PII", ()
        if not column.table and col in row_refs:
            return f"whole-row reference '{col}' is not allowed", ()

    for ident in root.find_all(exp.Identifier):
        # Catches PII names smuggled through aliases, USING (...) clauses, etc.
        if ident.name.lower() in PII_COLUMNS:
            return f"identifier '{ident.name.lower()}' is classified as PII", ()

    for func in root.find_all(exp.Func):
        fname = _function_name(func)
        if fname in _FORBIDDEN_FUNCTIONS or fname.startswith(_FORBIDDEN_FUNCTION_PREFIXES):
            return f"function '{fname}' is not allowed", ()

    return None, tuple(dict.fromkeys(tables))


def _enforce_limit(select: exp.Select) -> tuple[exp.Select, int]:
    requested: int | None = None
    current = select.args.get("limit")
    if isinstance(current, exp.Limit):
        value = current.expression
        if isinstance(value, exp.Literal) and not value.is_string:
            try:
                requested = int(value.this)
            except ValueError:
                requested = None
    elif isinstance(current, exp.Fetch):
        count = current.args.get("count")
        if isinstance(count, exp.Literal) and not count.is_string:
            try:
                requested = int(count.this)
            except ValueError:
                requested = None

    limit = MAX_ROWS if requested is None or requested <= 0 else min(requested, MAX_ROWS)
    select.set("limit", exp.Limit(expression=exp.Literal.number(limit)))
    return select, limit


def check_sql(sql: str) -> GuardResult:
    """Validate ``sql`` against the read-only policy. Never raises on bad input."""
    if not isinstance(sql, str) or not sql.strip():
        return GuardResult.deny("empty query")
    if len(sql) > MAX_SQL_LENGTH:
        return GuardResult.deny(f"query exceeds {MAX_SQL_LENGTH} characters")
    if "\x00" in sql:
        return GuardResult.deny("NUL bytes are not allowed")

    try:
        statements = [s for s in sqlglot.parse(sql, read=DIALECT) if s is not None]
    except SqlglotError as err:
        return GuardResult.deny(f"unparseable SQL: {str(err).splitlines()[0][:200]}")

    if len(statements) != 1:
        return GuardResult.deny(f"exactly one statement is allowed (got {len(statements)})")

    root = statements[0]
    if isinstance(root, (exp.Union, exp.Intersect, exp.Except)):
        return GuardResult.deny(
            f"set operations are not allowed (got {type(root).__name__.upper()})"
        )
    if not isinstance(root, exp.Select):
        return GuardResult.deny(f"only SELECT statements are allowed (got {type(root).__name__})")

    reason, tables = _check_tree(root)
    if reason:
        return GuardResult.deny(reason)

    root, limit = _enforce_limit(root)
    normalised = root.sql(dialect=DIALECT, comments=False)
    return GuardResult(allowed=True, sql=normalised, tables=tables, limit=limit)


def enforce(sql: str) -> str:
    """Return normalised SQL or raise :class:`SQLPolicyViolation`."""
    result = check_sql(sql)
    if not result.allowed or result.sql is None:
        raise SQLPolicyViolation(result.reason or "rejected")
    return result.sql
