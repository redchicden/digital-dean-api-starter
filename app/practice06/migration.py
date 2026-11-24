"""Атомарна адитивна міграція бази даних завершеної практичної роботи №5."""
from pathlib import Path
import sqlite3

from app.db.connection import DB_PATH, open_database, write_transaction
from app.db.schema import ROLE_ROWS, STATUS_ROWS

STATEMENTS = (
    """CREATE TABLE IF NOT EXISTS course_teacher (
        course_id INTEGER NOT NULL,
        teacher_id INTEGER NOT NULL,
        PRIMARY KEY (course_id, teacher_id),
        FOREIGN KEY (course_id) REFERENCES course(id) ON DELETE CASCADE,
        FOREIGN KEY (teacher_id) REFERENCES "user"(id) ON DELETE RESTRICT
    )""",
    """CREATE TABLE IF NOT EXISTS course_student (
        course_id INTEGER NOT NULL,
        student_id INTEGER NOT NULL,
        PRIMARY KEY (course_id, student_id),
        FOREIGN KEY (course_id) REFERENCES course(id) ON DELETE CASCADE,
        FOREIGN KEY (student_id) REFERENCES "user"(id) ON DELETE RESTRICT
    )""",
    "CREATE UNIQUE INDEX IF NOT EXISTS ux_p06_user_one_role ON user_role(user_id)",
    "CREATE INDEX IF NOT EXISTS ix_p06_teacher ON course_teacher(teacher_id)",
    "CREATE INDEX IF NOT EXISTS ix_p06_student ON course_student(student_id)",
)

_P5_COLUMNS = {
    "status": ("id", "name"),
    "user": ("id", "name", "email", "login", "password", "salt", "status_id"),
    "role": ("id", "name"),
    "user_role": ("user_id", "role_id"),
    "course": ("id", "name"),
    "grade": ("student_id", "teacher_id", "course_id", "grade"),
}
_P5_KEYS = {
    "status": (("id",), set()),
    "user": (("id",), {("status_id", "status", "id", "RESTRICT")}),
    "role": (("id",), set()),
    "user_role": (("user_id", "role_id"), {
        ("user_id", "user", "id", "CASCADE"),
        ("role_id", "role", "id", "RESTRICT"),
    }),
    "course": (("id",), set()),
    "grade": (("student_id", "course_id"), {
        ("student_id", "user", "id", "RESTRICT"),
        ("teacher_id", "user", "id", "RESTRICT"),
        ("course_id", "course", "id", "RESTRICT"),
    }),
}


def _require_table(connection: sqlite3.Connection, table: str,
                   columns: tuple[str, ...]) -> None:
    row = connection.execute(
        "SELECT type FROM sqlite_master WHERE name = ?", (table,)
    ).fetchone()
    if row is None or row[0] != "table":
        raise ValueError(f"required practice 5 table is missing: {table}")
    actual = tuple(r[1] for r in connection.execute(f'PRAGMA table_info("{table}")'))
    if actual != columns:
        raise ValueError(f"incompatible columns in {table}")


def _validate_source(connection: sqlite3.Connection) -> None:
    for table, columns in _P5_COLUMNS.items():
        _require_table(connection, table, columns)
        info = connection.execute(f'PRAGMA table_info("{table}")').fetchall()
        pk = tuple(row[1] for row in sorted((r for r in info if r[5]), key=lambda r: r[5]))
        expected_pk, expected_fks = _P5_KEYS[table]
        if pk != expected_pk:
            raise ValueError(f"incompatible primary key in {table}")
        foreign_keys = {
            (row[3], row[2], row[4], row[6].upper())
            for row in connection.execute(f'PRAGMA foreign_key_list("{table}")')
        }
        if foreign_keys != expected_fks:
            raise ValueError(f"incompatible foreign keys in {table}")

    for table, expected in (("status", STATUS_ROWS), ("role", ROLE_ROWS)):
        rows = tuple(tuple(row) for row in connection.execute(
            f"SELECT id, name FROM {table} ORDER BY id"
        ).fetchall())
        if rows != expected:
            raise ValueError(f"{table} lookup does not match expected rows")

    violations = connection.execute("PRAGMA foreign_key_check").fetchall()
    if violations:
        raise ValueError("foreign key violations in existing database")

    duplicates = connection.execute(
        "SELECT user_id FROM user_role GROUP BY user_id HAVING count(*) > 1 LIMIT 1"
    ).fetchone()
    if duplicates is not None:
        raise ValueError("user has multiple roles")


def _require_new_table(connection: sqlite3.Connection, table: str,
                       columns: tuple[str, ...], second_column: str) -> None:
    _require_table(connection, table, columns)
    info = connection.execute(f'PRAGMA table_info("{table}")').fetchall()
    pk = tuple(row[1] for row in sorted((r for r in info if r[5]), key=lambda r: r[5]))
    if pk != ("course_id", second_column):
        raise ValueError(f"incompatible primary key in {table}")
    foreign_keys = {
        (row[3], row[2], row[4], row[6].upper())
        for row in connection.execute(f'PRAGMA foreign_key_list("{table}")')
    }
    expected = {
        (second_column, "user", "id", "RESTRICT"),
        ("course_id", "course", "id", "CASCADE"),
    }
    if foreign_keys != expected:
        raise ValueError(f"incompatible foreign keys in {table}")


def _require_index(connection: sqlite3.Connection, name: str, table: str,
                    column: str, unique: bool) -> None:
    row = connection.execute(
        "SELECT tbl_name, sql FROM sqlite_master WHERE type='index' AND name=?", (name,)
    ).fetchone()
    if row is None or row[0] != table:
        raise ValueError(f"incompatible index: {name}")
    info = connection.execute(f'PRAGMA index_list("{table}")').fetchall()
    match = next((item for item in info if item[1] == name), None)
    columns = tuple(item[2] for item in connection.execute(f'PRAGMA index_info("{name}")'))
    if match is None or bool(match[2]) != unique or columns != (column,):
        raise ValueError(f"incompatible index: {name}")


def migrate_database(path: Path = DB_PATH) -> None:
    """Перевірити дані ПР5 та атомарно додати зв'язки, потрібні для ПР6."""
    with open_database(Path(path)) as connection:
        with write_transaction(connection):
            _validate_source(connection)
            for statement in STATEMENTS:
                connection.execute(statement)

            _require_new_table(connection, "course_teacher",
                               ("course_id", "teacher_id"), "teacher_id")
            _require_new_table(connection, "course_student",
                               ("course_id", "student_id"), "student_id")
            _require_index(connection, "ux_p06_user_one_role", "user_role", "user_id", True)
            _require_index(connection, "ix_p06_teacher", "course_teacher", "teacher_id", False)
            _require_index(connection, "ix_p06_student", "course_student", "student_id", False)
            violations = connection.execute("PRAGMA foreign_key_check").fetchall()
            if violations:
                raise ValueError("foreign key violations after migration")


if __name__ == "__main__":
    migrate_database()
    print("Міграцію практичної роботи №6 завершено")
