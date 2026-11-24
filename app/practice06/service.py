"""Role-aware service with current authorization and object checks in SQL transactions."""
from contextlib import contextmanager
from pathlib import Path
import sqlite3

from app.db.connection import open_database, write_transaction
from app.schemas.user_account import UserCreate, UserPublic
from app.security.passwords import make_password_record, verify_password
from .models import (
    Principal, Me, Role, CourseInput, CoursePublic, GradeCreate, GradeChange,
    GradePublic, EnrollmentPublic,
)
from .policy import (
    Action, AuthenticationRequired, Forbidden, NotFound, Conflict, role_allows,
)


@contextmanager
def _read_transaction(connection: sqlite3.Connection):
    """Keep authorization and scoped reads in one SQLite snapshot."""
    connection.execute("BEGIN")
    try:
        yield connection
        connection.execute("COMMIT")
    except BaseException:
        if connection.in_transaction:
            connection.execute("ROLLBACK")
        raise


def _public_user(row: sqlite3.Row) -> UserPublic:
    return UserPublic.model_validate(dict(row))


def _course(row: sqlite3.Row) -> CoursePublic:
    return CoursePublic.model_validate(dict(row))


def _grade(row: sqlite3.Row) -> GradePublic:
    return GradePublic.model_validate(dict(row))


class DeanService:
    def __init__(self, database_path: Path):
        self.database_path = Path(database_path)

    @staticmethod
    def _current_role(connection: sqlite3.Connection, user_id: int) -> Role:
        row = connection.execute(
            'SELECT status_id FROM "user" WHERE id = ?', (user_id,)
        ).fetchone()
        if row is None or row["status_id"] != 1:
            raise AuthenticationRequired
        roles = connection.execute(
            "SELECT r.name FROM user_role AS ur "
            "JOIN role AS r ON r.id = ur.role_id WHERE ur.user_id = ?",
            (user_id,),
        ).fetchall()
        if len(roles) != 1:
            raise Forbidden
        try:
            return Role(roles[0]["name"])
        except (TypeError, ValueError):
            raise Forbidden from None

    @staticmethod
    def _require_action(connection: sqlite3.Connection, actor_id: int,
                        action: Action) -> Role:
        role = DeanService._current_role(connection, actor_id)
        if not role_allows(role, action):
            raise Forbidden
        return role

    @staticmethod
    def _require_course(connection: sqlite3.Connection, course_id: int) -> None:
        if connection.execute("SELECT 1 FROM course WHERE id = ?", (course_id,)).fetchone() is None:
            raise NotFound

    @staticmethod
    def _require_assignment(connection: sqlite3.Connection, course_id: int,
                            teacher_id: int) -> None:
        if connection.execute(
            "SELECT 1 FROM course_teacher WHERE course_id = ? AND teacher_id = ?",
            (course_id, teacher_id),
        ).fetchone() is None:
            raise NotFound

    @staticmethod
    def _target_role(connection: sqlite3.Connection, user_id: int,
                     expected: Role) -> None:
        if connection.execute('SELECT 1 FROM "user" WHERE id = ?', (user_id,)).fetchone() is None:
            raise NotFound
        rows = connection.execute(
            "SELECT r.name FROM user_role AS ur JOIN role AS r ON r.id = ur.role_id "
            "WHERE ur.user_id = ?", (user_id,),
        ).fetchall()
        if len(rows) != 1 or rows[0]["name"] != expected.value:
            raise Conflict

    def authenticate(self, login: str, password: str) -> int:
        """Verify the existing P5 password profile and require active status."""
        with open_database(self.database_path) as connection, _read_transaction(connection):
            row = connection.execute(
                'SELECT id, password, salt, status_id FROM "user" WHERE login = ?', (login,)
            ).fetchone()
            if row is None:
                raise AuthenticationRequired
            matches = verify_password(password, row["password"], row["salt"])
            if not matches or row["status_id"] != 1:
                raise AuthenticationRequired
            return row["id"]

    def principal(self, user_id: int) -> Principal:
        with open_database(self.database_path) as connection, _read_transaction(connection):
            role = self._current_role(connection, user_id)
            return Principal(id=user_id, role=role)

    def me(self, actor_id: int) -> Me:
        with open_database(self.database_path) as connection, _read_transaction(connection):
            role = self._current_role(connection, actor_id)
            row = connection.execute(
                'SELECT id, login, status_id FROM "user" WHERE id = ?', (actor_id,)
            ).fetchone()
            return Me(id=row["id"], login=row["login"], role=role, status_id=row["status_id"])

    def list_users(self, actor_id: int, limit: int, offset: int) -> list[UserPublic]:
        with open_database(self.database_path) as connection, _read_transaction(connection):
            self._require_action(connection, actor_id, Action.USER_READ)
            rows = connection.execute(
                'SELECT id, name, email, login, status_id FROM "user" '
                "ORDER BY id LIMIT ? OFFSET ?", (limit, offset),
            ).fetchall()
            return [_public_user(row) for row in rows]

    def get_user(self, actor_id: int, user_id: int) -> UserPublic:
        with open_database(self.database_path) as connection, _read_transaction(connection):
            self._require_action(connection, actor_id, Action.USER_READ)
            row = connection.execute(
                'SELECT id, name, email, login, status_id FROM "user" WHERE id = ?', (user_id,)
            ).fetchone()
            if row is None:
                raise NotFound
            return _public_user(row)

    def create_user(self, actor_id: int, data: UserCreate) -> UserPublic:
        # PBKDF2 is deliberately computed before acquiring the SQLite write lock.
        record, salt = make_password_record(data.password.get_secret_value())
        try:
            with open_database(self.database_path) as connection, write_transaction(connection):
                self._require_action(connection, actor_id, Action.USER_CREATE)
                cursor = connection.execute(
                    'INSERT INTO "user" (name,email,login,password,salt,status_id) '
                    "VALUES (?,?,?,?,?,?)",
                    (data.name, str(data.email), data.login, record, salt, 0),
                )
                row = connection.execute(
                    'SELECT id,name,email,login,status_id FROM "user" WHERE id = ?',
                    (cursor.lastrowid,),
                ).fetchone()
                return _public_user(row)
        except sqlite3.IntegrityError:
            raise Conflict from None

    def set_status(self, actor_id: int, user_id: int, status_id: int) -> UserPublic:
        if type(status_id) is not int or status_id not in (0, 1, 2):
            raise ValueError("invalid status")
        with open_database(self.database_path) as connection, write_transaction(connection):
            self._require_action(connection, actor_id, Action.USER_STATUS)
            cursor = connection.execute(
                'UPDATE "user" SET status_id = ? WHERE id = ?', (status_id, user_id)
            )
            if cursor.rowcount == 0:
                raise NotFound
            row = connection.execute(
                'SELECT id,name,email,login,status_id FROM "user" WHERE id = ?', (user_id,)
            ).fetchone()
            return _public_user(row)

    def list_courses(self, actor_id: int, limit: int, offset: int) -> list[CoursePublic]:
        with open_database(self.database_path) as connection, _read_transaction(connection):
            role = self._require_action(connection, actor_id, Action.COURSE_READ)
            if role is Role.MANAGER:
                rows = connection.execute(
                    "SELECT id,name FROM course ORDER BY id LIMIT ? OFFSET ?", (limit, offset)
                ).fetchall()
            elif role is Role.TEACHER:
                rows = connection.execute(
                    "SELECT c.id,c.name FROM course AS c JOIN course_teacher AS ct "
                    "ON ct.course_id=c.id WHERE ct.teacher_id=? "
                    "ORDER BY c.id LIMIT ? OFFSET ?", (actor_id, limit, offset),
                ).fetchall()
            elif role is Role.STUDENT:
                rows = connection.execute(
                    "SELECT c.id,c.name FROM course AS c JOIN course_student AS cs "
                    "ON cs.course_id=c.id WHERE cs.student_id=? "
                    "ORDER BY c.id LIMIT ? OFFSET ?", (actor_id, limit, offset),
                ).fetchall()
            else:
                raise Forbidden
            return [_course(row) for row in rows]

    def get_course(self, actor_id: int, course_id: int) -> CoursePublic:
        with open_database(self.database_path) as connection, _read_transaction(connection):
            role = self._require_action(connection, actor_id, Action.COURSE_READ)
            if role is Role.MANAGER:
                row = connection.execute(
                    "SELECT id,name FROM course WHERE id = ?", (course_id,)
                ).fetchone()
            elif role is Role.TEACHER:
                row = connection.execute(
                    "SELECT c.id,c.name FROM course AS c JOIN course_teacher AS ct "
                    "ON ct.course_id=c.id WHERE c.id=? AND ct.teacher_id=?",
                    (course_id, actor_id),
                ).fetchone()
            elif role is Role.STUDENT:
                row = connection.execute(
                    "SELECT c.id,c.name FROM course AS c JOIN course_student AS cs "
                    "ON cs.course_id=c.id WHERE c.id=? AND cs.student_id=?",
                    (course_id, actor_id),
                ).fetchone()
            else:
                raise Forbidden
            if row is None:
                raise NotFound
            return _course(row)

    def create_course(self, actor_id: int, data: CourseInput) -> CoursePublic:
        with open_database(self.database_path) as connection, write_transaction(connection):
            self._require_action(connection, actor_id, Action.COURSE_WRITE)
            cursor = connection.execute("INSERT INTO course(name) VALUES (?)", (data.name,))
            return CoursePublic(id=cursor.lastrowid, name=data.name)

    def update_course(self, actor_id: int, course_id: int,
                      data: CourseInput) -> CoursePublic:
        with open_database(self.database_path) as connection, write_transaction(connection):
            self._require_action(connection, actor_id, Action.COURSE_WRITE)
            cursor = connection.execute(
                "UPDATE course SET name = ? WHERE id = ?", (data.name, course_id)
            )
            if cursor.rowcount == 0:
                raise NotFound
            return CoursePublic(id=course_id, name=data.name)

    def delete_course(self, actor_id: int, course_id: int) -> None:
        with open_database(self.database_path) as connection, write_transaction(connection):
            self._require_action(connection, actor_id, Action.COURSE_WRITE)
            self._require_course(connection, course_id)
            if connection.execute(
                "SELECT 1 FROM grade WHERE course_id = ? LIMIT 1", (course_id,)
            ).fetchone() is not None:
                raise Conflict
            connection.execute("DELETE FROM course WHERE id = ?", (course_id,))

    def assign_teacher(self, actor_id: int, course_id: int, user_id: int) -> EnrollmentPublic:
        with open_database(self.database_path) as connection, write_transaction(connection):
            self._require_action(connection, actor_id, Action.TEACHER_ASSIGN)
            self._require_course(connection, course_id)
            self._target_role(connection, user_id, Role.TEACHER)
            exists = connection.execute(
                "SELECT 1 FROM course_teacher WHERE course_id=? AND teacher_id=?",
                (course_id, user_id),
            ).fetchone()
            if exists is None:
                connection.execute(
                    "INSERT INTO course_teacher(course_id,teacher_id) VALUES (?,?)",
                    (course_id, user_id),
                )
            return EnrollmentPublic(course_id=course_id, user_id=user_id, role="teacher")

    def remove_teacher(self, actor_id: int, course_id: int, user_id: int) -> None:
        with open_database(self.database_path) as connection, write_transaction(connection):
            self._require_action(connection, actor_id, Action.TEACHER_ASSIGN)
            self._require_course(connection, course_id)
            connection.execute(
                "DELETE FROM course_teacher WHERE course_id=? AND teacher_id=?",
                (course_id, user_id),
            )

    def enroll_student(self, actor_id: int, course_id: int, user_id: int) -> EnrollmentPublic:
        with open_database(self.database_path) as connection, write_transaction(connection):
            role = self._require_action(connection, actor_id, Action.STUDENT_ENROLL)
            self._require_course(connection, course_id)
            if role is Role.TEACHER:
                self._require_assignment(connection, course_id, actor_id)
            self._target_role(connection, user_id, Role.STUDENT)
            exists = connection.execute(
                "SELECT 1 FROM course_student WHERE course_id=? AND student_id=?",
                (course_id, user_id),
            ).fetchone()
            if exists is None:
                connection.execute(
                    "INSERT INTO course_student(course_id,student_id) VALUES (?,?)",
                    (course_id, user_id),
                )
            return EnrollmentPublic(course_id=course_id, user_id=user_id, role="student")

    def withdraw_student(self, actor_id: int, course_id: int, user_id: int) -> None:
        with open_database(self.database_path) as connection, write_transaction(connection):
            self._require_action(connection, actor_id, Action.STUDENT_WITHDRAW)
            self._require_course(connection, course_id)
            connection.execute(
                "DELETE FROM course_student WHERE course_id=? AND student_id=?",
                (course_id, user_id),
            )

    def list_grades(self, actor_id: int, course_id: int, limit: int,
                    offset: int) -> list[GradePublic]:
        with open_database(self.database_path) as connection, _read_transaction(connection):
            role = self._require_action(connection, actor_id, Action.GRADE_READ)
            self._require_course(connection, course_id)
            if role is Role.MANAGER:
                rows = connection.execute(
                    "SELECT student_id,teacher_id,course_id,grade FROM grade "
                    "WHERE course_id=? ORDER BY student_id LIMIT ? OFFSET ?",
                    (course_id, limit, offset),
                ).fetchall()
            elif role is Role.TEACHER:
                self._require_assignment(connection, course_id, actor_id)
                rows = connection.execute(
                    "SELECT student_id,teacher_id,course_id,grade FROM grade "
                    "WHERE course_id=? AND teacher_id=? ORDER BY student_id LIMIT ? OFFSET ?",
                    (course_id, actor_id, limit, offset),
                ).fetchall()
            else:
                raise Forbidden
            return [_grade(row) for row in rows]

    def create_grade(self, actor_id: int, course_id: int, data: GradeCreate) -> GradePublic:
        with open_database(self.database_path) as connection, write_transaction(connection):
            role = self._require_action(connection, actor_id, Action.GRADE_WRITE)
            if role is not Role.TEACHER:
                raise Forbidden
            self._require_course(connection, course_id)
            self._require_assignment(connection, course_id, actor_id)
            self._target_role(connection, data.student_id, Role.STUDENT)
            if connection.execute(
                "SELECT 1 FROM course_student WHERE course_id=? AND student_id=?",
                (course_id, data.student_id),
            ).fetchone() is None:
                raise Conflict
            try:
                connection.execute(
                    "INSERT INTO grade(student_id,teacher_id,course_id,grade) VALUES (?,?,?,?)",
                    (data.student_id, actor_id, course_id, data.grade),
                )
            except sqlite3.IntegrityError:
                raise Conflict from None
            row = connection.execute(
                "SELECT student_id,teacher_id,course_id,grade FROM grade "
                "WHERE student_id=? AND course_id=?", (data.student_id, course_id),
            ).fetchone()
            return _grade(row)

    def update_grade(self, actor_id: int, course_id: int, student_id: int,
                     data: GradeChange) -> GradePublic:
        with open_database(self.database_path) as connection, write_transaction(connection):
            role = self._require_action(connection, actor_id, Action.GRADE_WRITE)
            if role is not Role.TEACHER:
                raise Forbidden
            self._require_course(connection, course_id)
            self._require_assignment(connection, course_id, actor_id)
            if connection.execute(
                "SELECT 1 FROM course_student WHERE course_id=? AND student_id=?",
                (course_id, student_id),
            ).fetchone() is None:
                raise NotFound
            cursor = connection.execute(
                "UPDATE grade SET grade=? WHERE student_id=? AND course_id=? AND teacher_id=?",
                (data.grade, student_id, course_id, actor_id),
            )
            if cursor.rowcount == 0:
                raise NotFound
            row = connection.execute(
                "SELECT student_id,teacher_id,course_id,grade FROM grade "
                "WHERE student_id=? AND course_id=? AND teacher_id=?",
                (student_id, course_id, actor_id),
            ).fetchone()
            return _grade(row)

    def own_grades(self, actor_id: int, limit: int, offset: int) -> list[GradePublic]:
        with open_database(self.database_path) as connection, _read_transaction(connection):
            role = self._require_action(connection, actor_id, Action.OWN_GRADES)
            if role is not Role.STUDENT:
                raise Forbidden
            rows = connection.execute(
                "SELECT student_id,teacher_id,course_id,grade FROM grade "
                "WHERE student_id=? ORDER BY course_id LIMIT ? OFFSET ?",
                (actor_id, limit, offset),
            ).fetchall()
            return [_grade(row) for row in rows]
