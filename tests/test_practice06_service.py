"""Direct service checks that do not require the later app/main integration stage."""
import sqlite3

import pytest

from app.db.connection import open_database, write_transaction
from app.practice06.models import GradeChange, Role
from app.practice06.policy import AuthenticationRequired, Forbidden, NotFound
from app.practice06.service import DeanService
from app.practice06.bootstrap import assign_local_role

from tests.practice06_support import p06_seed


def _isolated_seed(p06_seed, tmp_path):
    source, ids = p06_seed
    path = tmp_path / "service.sqlite3"
    with sqlite3.connect(source) as src, sqlite3.connect(path) as dst:
        src.backup(dst)
    return path, ids


def test_service_reads_current_status_and_single_role(p06_seed, tmp_path):
    path, ids = _isolated_seed(p06_seed, tmp_path)
    service = DeanService(path)
    assert service.principal(ids["manager"]).role is Role.MANAGER
    with open_database(path) as con, write_transaction(con):
        con.execute('UPDATE "user" SET status_id=2 WHERE id=?', (ids["manager"],))
    with pytest.raises(AuthenticationRequired):
        service.principal(ids["manager"])
    with open_database(path) as con, write_transaction(con):
        con.execute('UPDATE "user" SET status_id=1 WHERE id=?', (ids["manager"],))
        con.execute("DELETE FROM user_role WHERE user_id=?", (ids["manager"],))
    with pytest.raises(Forbidden):
        service.principal(ids["manager"])


def test_service_scopes_courses_and_preserves_historical_grades(p06_seed, tmp_path):
    path, ids = _isolated_seed(p06_seed, tmp_path)
    service = DeanService(path)
    assert [course.id for course in service.list_courses(ids["teacher_a"], 100, 0)] == [11]
    assert [course.id for course in service.list_courses(ids["student_a"], 100, 0)] == [11]
    with pytest.raises(Forbidden):
        service.list_courses(ids["admin"], 100, 0)

    service.withdraw_student(ids["manager"], 11, ids["student_a"])
    assert service.list_courses(ids["student_a"], 100, 0) == []
    assert [grade.course_id for grade in service.own_grades(ids["student_a"], 100, 0)] == [11]
    assert service.list_grades(ids["manager"], 11, 100, 0)[0].student_id == ids["student_a"]


def test_service_grade_author_and_assignment_checks(p06_seed, tmp_path):
    path, ids = _isolated_seed(p06_seed, tmp_path)
    service = DeanService(path)
    # A teacher can see only their own grades, even when several teachers share a course.
    own = service.list_grades(ids["teacher_a"], 11, 100, 0)
    assert len(own) == 1 and own[0].teacher_id == ids["teacher_a"]
    with pytest.raises(NotFound):
        service.update_grade(ids["teacher_a"], 11, ids["student_b"], GradeChange(grade=99))
    service.remove_teacher(ids["manager"], 11, ids["teacher_a"])
    with pytest.raises(NotFound):
        service.list_grades(ids["teacher_a"], 11, 100, 0)
    # Removing the assignment never removes its historic grade.
    with open_database(path) as con:
        assert con.execute("SELECT count(*) FROM grade WHERE teacher_id=? AND course_id=11",
                           (ids["teacher_a"],)).fetchone()[0] == 1


def test_local_role_reassignment_is_atomic_and_preserves_records(p06_seed, tmp_path):
    path, ids = _isolated_seed(p06_seed, tmp_path)
    with open_database(path) as con:
        old_grade = tuple(con.execute(
            "SELECT student_id,teacher_id,course_id,grade FROM grade "
            "WHERE student_id=? AND course_id=11", (ids["student_a"],)
        ).fetchone())
    assign_local_role(path, ids["student_a"], Role.TEACHER)
    with open_database(path) as con:
        roles = con.execute(
            "SELECT role.name FROM user_role JOIN role ON role.id=user_role.role_id "
            "WHERE user_id=?", (ids["student_a"],)
        ).fetchall()
        grade = tuple(con.execute(
            "SELECT student_id,teacher_id,course_id,grade FROM grade "
            "WHERE student_id=? AND course_id=11", (ids["student_a"],)
        ).fetchone())
        assert [row[0] for row in roles] == ["teacher"]
        assert grade == old_grade
