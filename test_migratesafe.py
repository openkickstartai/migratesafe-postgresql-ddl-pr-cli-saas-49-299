"""Tests for MigrateSafe analyzer — 15 test cases covering all rules."""
import pytest
from analyzer import analyze, split_sql, extract_table


def test_index_without_concurrently():
    findings = analyze("CREATE INDEX idx_email ON users (email);")
    assert len(findings) == 1
    assert findings[0].rule_id == "MS001"
    assert findings[0].risk_level == "high"


def test_index_concurrently_is_safe():
    assert len(analyze("CREATE INDEX CONCURRENTLY idx ON users (email);")) == 0


def test_alter_column_type_is_critical():
    findings = analyze("ALTER TABLE orders ALTER COLUMN amount TYPE numeric(20,4);")
    assert len(findings) == 1
    assert findings[0].rule_id == "MS002"
    assert findings[0].risk_level == "critical"


def test_drop_table_data_loss():
    findings = analyze("DROP TABLE users;")
    assert findings[0].data_loss is True
    assert findings[0].risk_level == "critical"
    assert findings[0].rule_id == "MS003"


def test_drop_column_detected():
    findings = analyze("ALTER TABLE users DROP COLUMN email;")
    assert any(f.data_loss and f.rule_id == "MS004" for f in findings)


def test_add_fk_constraint():
    sql = "ALTER TABLE orders ADD CONSTRAINT fk_user FOREIGN KEY (user_id) REFERENCES users(id);"
    assert any(f.rule_id == "MS005" for f in analyze(sql))


def test_set_not_null():
    sql = "ALTER TABLE users ALTER COLUMN name SET NOT NULL;"
    assert any(f.rule_id == "MS006" for f in analyze(sql))


def test_rename_table():
    findings = analyze("ALTER TABLE users RENAME TO customers;")
    assert any(f.rule_id == "MS007" for f in findings)


def test_add_column_with_default():
    sql = "ALTER TABLE users ADD COLUMN status text DEFAULT 'active';"
    assert any(f.rule_id == "MS008" for f in analyze(sql))


def test_safe_add_column_no_default():
    sql = "ALTER TABLE users ADD COLUMN bio text;"
    assert len(analyze(sql)) == 0


def test_safe_migration_no_findings():
    sql = "CREATE INDEX CONCURRENTLY idx ON users (email); ALTER TABLE users ADD COLUMN bio text;"
    assert len(analyze(sql)) == 0


def test_multiple_issues_detected():
    sql = "DROP TABLE logs; CREATE INDEX idx ON users (name); ALTER TABLE t ALTER COLUMN c TYPE int;"
    findings = analyze(sql)
    assert len(findings) == 3
    rule_ids = {f.rule_id for f in findings}
    assert rule_ids == {"MS001", "MS002", "MS003"}


def test_table_stats_scale_lock_estimate():
    sql = "CREATE INDEX idx ON users (email);"
    small = analyze(sql, {"users": {"rows": 100}})
    large = analyze(sql, {"users": {"rows": 10_000_000}})
    assert large[0].estimated_lock_ms > small[0].estimated_lock_ms


def test_split_sql_removes_comments():
    sql = "-- comment\nCREATE INDEX idx ON t (c);\n/* block */\nDROP TABLE x;"
    assert len(split_sql(sql)) == 2


def test_extract_table_names():
    assert extract_table("ALTER TABLE users DROP COLUMN x") == "users"
    assert extract_table("DROP TABLE IF EXISTS old_logs") == "old_logs"
    assert extract_table("CREATE INDEX idx ON orders (id)") == "orders"
