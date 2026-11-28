import pytest

from services import migrations, mysql_client


@pytest.mark.skipif(not mysql_client.is_available(), reason="MySQL not available")
def test_migrations_apply_once_and_record():
    # First run applies pending migrations (or none if already applied).
    migrations.run()
    with mysql_client._conn() as db:
        with db.cursor() as cur:
            cur.execute("SELECT filename FROM schema_migrations")
            recorded = {r["filename"] for r in cur.fetchall()}
    assert "001_metrics_snapshots.sql" in recorded
    # Second run is idempotent: nothing new applied.
    assert migrations.run() == []


def test_statement_splitter():
    stmts = migrations._statements("CREATE TABLE a (x INT);\n\nCREATE TABLE b (y INT);\n")
    assert len(stmts) == 2
    assert stmts[0].startswith("CREATE TABLE a")


def test_semicolon_inside_comment_does_not_split():
    from services.migrations import _statements
    sql = "-- one row per day; upserted on load\nCREATE TABLE a (x INT);\n-- next; one\nCREATE TABLE b (y INT);\n"
    assert _statements(sql) == ["CREATE TABLE a (x INT)", "CREATE TABLE b (y INT)"]


def test_shipped_migrations_split_cleanly():
    from pathlib import Path
    from services.migrations import _statements
    root = Path(__file__).resolve().parents[2] / "mysql" / "migrations"
    for f in sorted(root.glob("*.sql")):
        for stmt in _statements(f.read_text()):
            assert stmt.upper().startswith(("CREATE", "ALTER", "INSERT", "DROP", "UPDATE")), (f.name, stmt[:60])
