"""Student task: atomic additive migration and all five audit triggers."""
from pathlib import Path
import re
import sqlite3
from app.db.connection import DB_PATH
from app.db.connection import open_database, write_transaction
from app.practice06.migration import (
    _require_index, _require_new_table, _validate_source,
)

TABLE_SQL = """CREATE TABLE IF NOT EXISTS grade_audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor_id INTEGER NOT NULL CHECK(actor_id > 0),
    occurred_at TEXT NOT NULL,
    operation TEXT NOT NULL CHECK(operation IN ('INSERT','UPDATE','DELETE')),
    request_id TEXT NOT NULL,
    old_values TEXT,
    new_values TEXT,
    CHECK((operation='INSERT' AND old_values IS NULL AND new_values IS NOT NULL)
       OR (operation='UPDATE' AND old_values IS NOT NULL AND new_values IS NOT NULL)
       OR (operation='DELETE' AND old_values IS NOT NULL AND new_values IS NULL))
)"""
TRIGGER_NAMES = {
    "p07_grade_insert", "p07_grade_update", "p07_grade_delete",
    "p07_audit_no_update", "p07_audit_no_delete",
}


def trigger_statements() -> tuple[str, ...]:
    """Return five CREATE TRIGGER IF NOT EXISTS statements.

    grade AFTER INSERT/UPDATE/DELETE: require active existing p07_actor_id(),
    use p07_request_id()/p07_now(), and before/after p07_snapshot() values.
    UPDATE compares all four OLD/NEW fields with IS NOT, not UPDATE OF.
    Identical full-row UPDATE creates no history. INSERT/DELETE always do.
    grade_audit BEFORE UPDATE/DELETE: RAISE(ABORT,'audit history is append only').
    No REPLACE or manual audit insertion from an HTTP handler.
    """
    insert = """CREATE TRIGGER IF NOT EXISTS p07_grade_insert AFTER INSERT ON grade BEGIN
        SELECT CASE WHEN p07_actor_id() IS NULL OR p07_request_id() IS NULL
            OR NOT EXISTS (SELECT 1 FROM "user" WHERE id=p07_actor_id() AND status_id=1)
            THEN RAISE(ABORT,'active audit actor required') END;
        INSERT INTO grade_audit(actor_id,occurred_at,operation,request_id,old_values,new_values)
        VALUES(p07_actor_id(),p07_now(),'INSERT',p07_request_id(),NULL,
            p07_snapshot(NEW.student_id,NEW.teacher_id,NEW.course_id,NEW.grade));
    END"""
    update = """CREATE TRIGGER IF NOT EXISTS p07_grade_update AFTER UPDATE ON grade
        WHEN OLD.student_id IS NOT NEW.student_id OR OLD.teacher_id IS NOT NEW.teacher_id
          OR OLD.course_id IS NOT NEW.course_id OR OLD.grade IS NOT NEW.grade BEGIN
        SELECT CASE WHEN p07_actor_id() IS NULL OR p07_request_id() IS NULL
            OR NOT EXISTS (SELECT 1 FROM "user" WHERE id=p07_actor_id() AND status_id=1)
            THEN RAISE(ABORT,'active audit actor required') END;
        INSERT INTO grade_audit(actor_id,occurred_at,operation,request_id,old_values,new_values)
        VALUES(p07_actor_id(),p07_now(),'UPDATE',p07_request_id(),
            p07_snapshot(OLD.student_id,OLD.teacher_id,OLD.course_id,OLD.grade),
            p07_snapshot(NEW.student_id,NEW.teacher_id,NEW.course_id,NEW.grade));
    END"""
    delete = """CREATE TRIGGER IF NOT EXISTS p07_grade_delete AFTER DELETE ON grade BEGIN
        SELECT CASE WHEN p07_actor_id() IS NULL OR p07_request_id() IS NULL
            OR NOT EXISTS (SELECT 1 FROM "user" WHERE id=p07_actor_id() AND status_id=1)
            THEN RAISE(ABORT,'active audit actor required') END;
        INSERT INTO grade_audit(actor_id,occurred_at,operation,request_id,old_values,new_values)
        VALUES(p07_actor_id(),p07_now(),'DELETE',p07_request_id(),
            p07_snapshot(OLD.student_id,OLD.teacher_id,OLD.course_id,OLD.grade),NULL);
    END"""
    no_update = """CREATE TRIGGER IF NOT EXISTS p07_audit_no_update
        BEFORE UPDATE ON grade_audit BEGIN
        SELECT RAISE(ABORT,'audit history is append only'); END"""
    no_delete = """CREATE TRIGGER IF NOT EXISTS p07_audit_no_delete
        BEFORE DELETE ON grade_audit BEGIN
        SELECT RAISE(ABORT,'audit history is append only'); END"""
    return insert, update, delete, no_update, no_delete


def _normalized(sql: str | None) -> str:
    value = re.sub(r"\s+", " ", (sql or "").strip()).rstrip(";").lower()
    value = value.replace("create trigger if not exists ", "create trigger ")
    return value.replace("create table if not exists ", "create table ")


def _verify_audit_table(connection: sqlite3.Connection) -> None:
    row = connection.execute(
        "SELECT type,sql FROM sqlite_master WHERE name='grade_audit'"
    ).fetchone()
    if row is None or row[0] != "table":
        raise ValueError("несумісна таблиця grade_audit")
    info = connection.execute("PRAGMA table_info(grade_audit)").fetchall()
    expected = (("id", "INTEGER", 0, 1), ("actor_id", "INTEGER", 1, 0),
                ("occurred_at", "TEXT", 1, 0), ("operation", "TEXT", 1, 0),
                ("request_id", "TEXT", 1, 0), ("old_values", "TEXT", 0, 0),
                ("new_values", "TEXT", 0, 0))
    actual = tuple((r[1], r[2].upper(), r[3], r[5]) for r in info)
    if actual != expected or _normalized(row[1]) != _normalized(TABLE_SQL):
        raise ValueError("несумісна схема таблиці grade_audit")


def _verify_trigger(connection: sqlite3.Connection, name: str, expected: str) -> None:
    row = connection.execute(
        "SELECT sql FROM sqlite_master WHERE type='trigger' AND name=?", (name,)
    ).fetchone()
    if row is None or _normalized(row[0]) != _normalized(expected):
        raise ValueError(f"несумісний тригер {name}")


def migrate_database(path: Path = DB_PATH) -> None:
    """Require complete P6 schema and clean FKs; one explicit write transaction.

    Create TABLE_SQL, triggers and index ix_p07_audit_request(request_id).
    Verify expected audit columns, trigger definitions and index on rerun;
    reject conflicting pre-existing objects without removing/replacing them.
    Preserve users, password records, enrollments and grades, with no backfill
    of invented past events. Failure rolls back DDL and all changes.
    """
    with open_database(Path(path)) as connection:
        with write_transaction(connection):
            _validate_source(connection)
            _require_new_table(connection, "course_teacher", ("course_id", "teacher_id"), "teacher_id")
            _require_new_table(connection, "course_student", ("course_id", "student_id"), "student_id")
            _require_index(connection, "ux_p06_user_one_role", "user_role", "user_id", True)
            _require_index(connection, "ix_p06_teacher", "course_teacher", "teacher_id", False)
            _require_index(connection, "ix_p06_student", "course_student", "student_id", False)
            connection.execute(TABLE_SQL)
            connection.execute("CREATE INDEX IF NOT EXISTS ix_p07_audit_request ON grade_audit(request_id)")
            for statement in trigger_statements():
                connection.execute(statement)

            _verify_audit_table(connection)
            _require_index(connection, "ix_p07_audit_request", "grade_audit", "request_id", False)
            index_sql = connection.execute(
                "SELECT sql FROM sqlite_master WHERE type='index' AND name='ix_p07_audit_request'"
            ).fetchone()[0]
            if _normalized(index_sql) != _normalized(
                    "CREATE INDEX ix_p07_audit_request ON grade_audit(request_id)"):
                raise ValueError("несумісне визначення індексу ix_p07_audit_request")
            statements = trigger_statements()
            for statement in statements:
                match = re.search(r"CREATE TRIGGER IF NOT EXISTS (\w+)", statement, re.I)
                assert match is not None
                _verify_trigger(connection, match.group(1), statement)
            violations = connection.execute("PRAGMA foreign_key_check").fetchall()
            if violations:
                raise ValueError("порушення зовнішніх ключів після міграції")


if __name__ == "__main__":
    migrate_database()
    print("Practical 7 audit migration completed")
