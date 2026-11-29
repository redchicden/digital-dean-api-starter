"""Сервіс із перевіркою актуальних ролей і доступу до ресурсів у транзакціях."""
from contextlib import contextmanager
from functools import wraps
from inspect import signature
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
from app.practice07.context import audit_for_actor, require_context
from app.practice07.database import open_audited_database
from app.practice07.events import Event
from app.practice07.filelog import safe_emit


def _emit_operation(event: str, outcome: str, *, actor_id: int,
                    action: str, target_id: int | None = None,
                    course_id: int | None = None,
                    student_id: int | None = None) -> None:
    """Записати лише перевірені ідентифікатори з межі сервісу."""
    try:
        context = require_context()
    except RuntimeError:
        return
    if context.actor_id != actor_id or context.sink is None:
        return
    safe_emit(context.sink, Event(
        event, outcome, request_id=context.request_id, actor_id=context.actor_id,
        role=context.role, session_ref=context.session_ref, action=action,
        target_id=target_id, course_id=course_id, student_id=student_id,
    ))


def _emit_request_event(event: str, outcome: str, **fields) -> None:
    """Записати подію лише за наявності контексту поточного запиту."""
    try:
        context = require_context()
    except RuntimeError:
        return
    if context.sink is None:
        return
    safe_emit(context.sink, Event(
        event, outcome, request_id=context.request_id, actor_id=context.actor_id,
        role=context.role, session_ref=context.session_ref, **fields,
    ))


@contextmanager
def _grade_database(path: Path, actor_id: int):
    """Під'єднати оцінки з довіреним аудитом у запиті ПР7."""
    try:
        require_context()
    except RuntimeError:
        # Сумісність із прямими локальними тестами незміненої ПР6.
        with open_database(path) as connection:
            yield connection
        return
    context = audit_for_actor(actor_id)
    with open_audited_database(path, context) as connection:
        yield connection


def _operation_event(action, *, target=None, course=None, student=None):
    """Додати подію після COMMIT або після відкату предметної відмови."""
    def decorate(function):
        bound_signature = signature(function)

        @wraps(function)
        def wrapped(self, *args, **kwargs):
            bound = bound_signature.bind(self, *args, **kwargs)
            bound.apply_defaults()
            values = bound.arguments
            actor_id = values["actor_id"]
            operation = action(values) if callable(action) else action
            try:
                result = function(self, *args, **kwargs)
            except (AuthenticationRequired, Forbidden, NotFound, Conflict):
                _emit_operation(
                    "operation.failed", "failure", actor_id=actor_id,
                    action=operation,
                    target_id=(target(values, None) if callable(target) else
                               values.get(target) if isinstance(target, str) else None),
                    course_id=(course(values, None) if callable(course) else
                               values.get(course) if isinstance(course, str) else None),
                    student_id=(student(values, None) if callable(student) else
                                values.get(student) if isinstance(student, str) else None),
                )
                raise
            _emit_operation(
                "operation.succeeded", "success", actor_id=actor_id,
                action=operation,
                target_id=(target(values, result) if callable(target) else
                           result.id if target == "result.id" else
                           values.get(target) if isinstance(target, str) else None),
                course_id=(course(values, result) if callable(course) else
                           result.course_id if course == "result.course_id" else
                           result.id if course == "result.id" else
                           values.get(course) if isinstance(course, str) else None),
                student_id=(student(values, result) if callable(student) else
                            values.get(student) if isinstance(student, str) else None),
            )
            return result
        return wrapped
    return decorate


@contextmanager
def _read_transaction(connection: sqlite3.Connection):
    """Виконати авторизацію та читання в одному знімку SQLite."""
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
        """Перевірити профіль пароля ПР5 та вимагати активний статус."""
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

    @_operation_event("user.create", target="result.id")
    def create_user(self, actor_id: int, data: UserCreate) -> UserPublic:
        # Обчислюємо PBKDF2 до отримання блокування запису SQLite.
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

    @_operation_event(lambda values: {
        0: "user.deactivate", 1: "user.activate", 2: "user.block",
    }[values["status_id"]], target="user_id")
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

    @_operation_event("course.create", course="result.id")
    def create_course(self, actor_id: int, data: CourseInput) -> CoursePublic:
        with open_database(self.database_path) as connection, write_transaction(connection):
            self._require_action(connection, actor_id, Action.COURSE_WRITE)
            cursor = connection.execute("INSERT INTO course(name) VALUES (?)", (data.name,))
            return CoursePublic(id=cursor.lastrowid, name=data.name)

    @_operation_event("course.update", course="course_id")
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

    @_operation_event("course.delete", course="course_id")
    def delete_course(self, actor_id: int, course_id: int) -> None:
        with open_database(self.database_path) as connection, write_transaction(connection):
            self._require_action(connection, actor_id, Action.COURSE_WRITE)
            self._require_course(connection, course_id)
            if connection.execute(
                "SELECT 1 FROM grade WHERE course_id = ? LIMIT 1", (course_id,)
            ).fetchone() is not None:
                raise Conflict
            connection.execute("DELETE FROM course WHERE id = ?", (course_id,))

    @_operation_event("teacher.assign", target="user_id", course="course_id")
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

    @_operation_event("teacher.remove", target="user_id", course="course_id")
    def remove_teacher(self, actor_id: int, course_id: int, user_id: int) -> None:
        with open_database(self.database_path) as connection, write_transaction(connection):
            self._require_action(connection, actor_id, Action.TEACHER_ASSIGN)
            self._require_course(connection, course_id)
            connection.execute(
                "DELETE FROM course_teacher WHERE course_id=? AND teacher_id=?",
                (course_id, user_id),
            )

    @_operation_event("student.enroll", target="user_id", course="course_id", student="user_id")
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

    @_operation_event("student.withdraw", target="user_id", course="course_id", student="user_id")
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
            result = [_grade(row) for row in rows]
        _emit_request_event("grade.read", "success", course_id=course_id,
                            returned_count=len(result))
        return result

    def create_grade(self, actor_id: int, course_id: int, data: GradeCreate) -> GradePublic:
        try:
            with _grade_database(self.database_path, actor_id) as connection, write_transaction(connection):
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
                connection.execute(
                    "INSERT INTO grade(student_id,teacher_id,course_id,grade) VALUES (?,?,?,?)",
                    (data.student_id, actor_id, course_id, data.grade),
                )
                row = connection.execute(
                    "SELECT student_id,teacher_id,course_id,grade FROM grade "
                    "WHERE student_id=? AND course_id=?", (data.student_id, course_id),
                ).fetchone()
                result = _grade(row)
        except sqlite3.IntegrityError:
            _emit_operation("operation.failed", "failure", actor_id=actor_id,
                            action="grade.create", course_id=course_id,
                            target_id=data.student_id, student_id=data.student_id)
            raise Conflict from None
        except Conflict:
            _emit_operation("operation.failed", "failure", actor_id=actor_id,
                            action="grade.create", course_id=course_id,
                            target_id=data.student_id, student_id=data.student_id)
            raise
        _emit_request_event("grade.created", "success", course_id=course_id,
                            student_id=data.student_id, committed=True)
        return result

    def update_grade(self, actor_id: int, course_id: int, student_id: int,
                     data: GradeChange) -> GradePublic:
        changed = False
        with _grade_database(self.database_path, actor_id) as connection, write_transaction(connection):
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
            previous = connection.execute(
                "SELECT grade FROM grade WHERE student_id=? AND course_id=? AND teacher_id=?",
                (student_id, course_id, actor_id),
            ).fetchone()
            if previous is None:
                raise NotFound
            changed = previous["grade"] != data.grade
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
            result = _grade(row)
        if changed:
            _emit_request_event("grade.updated", "success", course_id=course_id,
                                student_id=student_id, committed=True)
        else:
            _emit_request_event("grade.unchanged", "unchanged", course_id=course_id,
                                student_id=student_id)
        return result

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
            result = [_grade(row) for row in rows]
        _emit_request_event("grade.read", "success", returned_count=len(result))
        return result
