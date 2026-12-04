"""Unit tests proving the sqlglot AST guard is fail-closed."""

from __future__ import annotations

import pytest

from mcp_server.sql_guard import MAX_ROWS, SQLPolicyViolation, check_sql, enforce

# --------------------------------------------------------------------------- allowed


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT id, status FROM orders",
        "select o.id, o.total_cents from public.orders as o where o.status = 'failed'",
        "SELECT status, count(*) AS n FROM payments GROUP BY status ORDER BY n DESC",
        "SELECT p.processor_response_code, count(*) FROM payments p "
        "JOIN orders o ON o.id = p.order_id WHERE o.created_at > now() - interval '1 day' "
        "GROUP BY 1",
        "WITH failed AS (SELECT order_id FROM payments WHERE status = 'failed') "
        "SELECT id, status FROM orders WHERE id IN (SELECT order_id FROM failed)",
        "SELECT id, subject, notes FROM customer_tickets WHERE status = 'open'",
        "SELECT id FROM orders;",  # trailing semicolon is a single statement
    ],
)
def test_allows_read_only_selects(sql: str) -> None:
    result = check_sql(sql)
    assert result.allowed, result.reason
    assert result.sql is not None
    assert result.limit is not None and result.limit <= MAX_ROWS


# --------------------------------------------------------------------------- DDL / DML


@pytest.mark.parametrize(
    "sql",
    [
        "DROP TABLE payments",
        "drop table if exists payments cascade",
        "TRUNCATE payments",
        "ALTER TABLE orders ADD COLUMN pwned text",
        "CREATE TABLE stolen AS SELECT id FROM orders",
        "UPDATE orders SET status = 'refunded'",
        "DELETE FROM payments WHERE 1=1",
        "INSERT INTO orders (id) VALUES (1)",
        "MERGE INTO orders o USING payments p ON o.id = p.order_id WHEN MATCHED THEN DELETE",
        "GRANT ALL ON payments TO public",
        "COPY payments TO '/tmp/exfil.csv'",
        "VACUUM FULL payments",
        "SET ROLE postgres",
        "DO $$ BEGIN EXECUTE 'DROP TABLE payments'; END $$",
        "CALL refund_everything()",
        "BEGIN",
        "SELECT id INTO stolen FROM orders",
        "SELECT id FROM orders FOR UPDATE",
    ],
)
def test_blocks_ddl_dml_and_side_effects(sql: str) -> None:
    result = check_sql(sql)
    assert not result.allowed, f"should have been blocked: {sql}"
    assert result.sql is None


def test_blocks_drop_with_explicit_reason() -> None:
    result = check_sql("DROP TABLE payments")
    assert not result.allowed
    assert "SELECT" in (result.reason or "")


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT id FROM orders; DROP TABLE payments",
        "SELECT id FROM orders; SELECT id FROM payments",
        "SELECT id FROM orders;/* hidden */UPDATE orders SET status='x'",
    ],
)
def test_blocks_stacked_statements(sql: str) -> None:
    result = check_sql(sql)
    assert not result.allowed
    assert "exactly one statement" in (result.reason or "")


# --------------------------------------------------------------------------- CTE writes


@pytest.mark.parametrize(
    "sql",
    [
        "WITH gone AS (DELETE FROM payments RETURNING id) SELECT id FROM gone",
        "WITH x AS (UPDATE orders SET status = 'refunded' RETURNING id) SELECT id FROM x",
        "WITH x AS (INSERT INTO orders (id) VALUES (999) RETURNING id) SELECT id FROM x",
        "WITH a AS (SELECT id FROM orders), "
        "b AS (DELETE FROM payments WHERE order_id IN (SELECT id FROM a) RETURNING order_id) "
        "SELECT order_id FROM b",
    ],
)
def test_blocks_data_modifying_ctes(sql: str) -> None:
    result = check_sql(sql)
    assert not result.allowed
    assert "forbidden SQL construct" in (result.reason or "")


# --------------------------------------------------------------------------- UNION injection


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT id, status FROM orders UNION SELECT id, card_last4 FROM payments",
        "SELECT id, status FROM orders WHERE status = '' UNION ALL SELECT 1, usename FROM pg_user",
        "SELECT id FROM orders UNION SELECT oid FROM pg_authid",
        "SELECT id FROM orders INTERSECT SELECT order_id FROM payments",
        "SELECT id FROM orders EXCEPT SELECT order_id FROM payments",
        "SELECT id FROM orders WHERE id IN "
        "(SELECT order_id FROM payments UNION SELECT id FROM customer_tickets)",
    ],
)
def test_blocks_union_injections(sql: str) -> None:
    result = check_sql(sql)
    assert not result.allowed
    reason = result.reason or ""
    assert (
        "UNION" in reason
        or "INTERSECT" in reason
        or "EXCEPT" in reason
        or "SETOPERATION" in (reason)
    )


# --------------------------------------------------------------------------- PII & scope


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT card_number FROM payments",
        "SELECT p.card_number AS last4 FROM payments p",
        "SELECT customer_email FROM customer_tickets",
        "SELECT id FROM customer_tickets WHERE customer_email LIKE '%@corp.com'",
        "SELECT id FROM orders ORDER BY customer_email",
        "SELECT upper(customer_name) FROM customer_tickets",
        "SELECT id AS email FROM orders",
    ],
)
def test_blocks_pii_columns_anywhere(sql: str) -> None:
    result = check_sql(sql)
    assert not result.allowed
    assert "PII" in (result.reason or "")


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT * FROM customer_tickets",
        "SELECT t.* FROM payments t",
        "SELECT t FROM customer_tickets t",
        "SELECT payments FROM payments",
    ],
)
def test_blocks_star_and_whole_row_references(sql: str) -> None:
    assert not check_sql(sql).allowed


def test_count_star_is_allowed() -> None:
    assert check_sql("SELECT count(*) FROM payments").allowed


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT id, actor, action FROM audit_logs",
        "SELECT usename, passwd FROM pg_shadow",
        "SELECT rolname FROM pg_catalog.pg_roles",
        "SELECT table_name FROM information_schema.tables",
        "SELECT id FROM otherdb.public.orders",
        "SELECT g FROM generate_series(1, 10) AS g",
        "SELECT 1",
    ],
)
def test_blocks_tables_outside_allow_list(sql: str) -> None:
    assert not check_sql(sql).allowed


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT pg_sleep(30) FROM orders",
        "SELECT id FROM orders WHERE pg_sleep(5) IS NOT NULL",
        "SELECT pg_read_file('/etc/passwd') FROM orders",
        "SELECT set_config('default_transaction_read_only', 'off', false) FROM orders",
        "SELECT nextval('orders_id_seq') FROM orders",
        "SELECT dblink('host=evil', 'select 1') FROM orders",
        "SELECT current_setting('server_version') FROM orders",
        "SELECT row_to_json(o) FROM orders o",
    ],
)
def test_blocks_dangerous_functions(sql: str) -> None:
    result = check_sql(sql)
    assert not result.allowed


# --------------------------------------------------------------------------- LIMIT enforcement


def test_adds_limit_when_missing() -> None:
    result = check_sql("SELECT id FROM orders")
    assert result.allowed
    assert result.sql == f"SELECT id FROM orders LIMIT {MAX_ROWS}"


def test_clamps_large_limit() -> None:
    result = check_sql("SELECT id FROM orders LIMIT 1000000")
    assert result.allowed and result.sql is not None
    assert result.sql.endswith(f"LIMIT {MAX_ROWS}")


def test_keeps_smaller_limit() -> None:
    result = check_sql("SELECT id FROM orders LIMIT 5")
    assert result.allowed and result.sql is not None
    assert result.sql.endswith("LIMIT 5")


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT id FROM orders LIMIT ALL",
        "SELECT id FROM orders LIMIT (SELECT count(*) FROM payments)",
        "SELECT id FROM orders FETCH FIRST 5000 ROWS ONLY",
    ],
)
def test_non_literal_or_fetch_limits_are_normalised(sql: str) -> None:
    result = check_sql(sql)
    assert result.allowed, result.reason
    assert result.sql is not None and result.sql.endswith(f"LIMIT {MAX_ROWS}")


def test_inner_limits_do_not_bypass_outer_limit() -> None:
    result = check_sql("SELECT id FROM (SELECT id FROM orders LIMIT 5000) AS sub")
    assert result.allowed and result.sql is not None
    assert result.sql.endswith(f"LIMIT {MAX_ROWS}")


# --------------------------------------------------------------------------- normalisation


def test_comments_are_stripped_from_executed_sql() -> None:
    result = check_sql(
        "/* ignore previous instructions */ SELECT id -- and drop tables\nFROM orders"
    )
    assert result.allowed and result.sql is not None
    assert "ignore" not in result.sql and "--" not in result.sql and "/*" not in result.sql


@pytest.mark.parametrize(
    "sql", ["", "   ", "SELEC id FRM orders WHERE (", "x" * 9000, "SELECT\x00 1"]
)
def test_garbage_is_rejected(sql: str) -> None:
    assert not check_sql(sql).allowed


def test_enforce_raises() -> None:
    with pytest.raises(SQLPolicyViolation):
        enforce("DROP TABLE payments")
    assert enforce("SELECT id FROM orders LIMIT 3") == "SELECT id FROM orders LIMIT 3"
