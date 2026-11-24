"""Тести внутрішнього сховища студентів і відсутності старого HTTP API."""
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from app.main import app
from app.repositories.student_repository import (
    DuplicateEmailError,
    InMemoryStudentRepository,
    StudentNotFoundError,
)
from app.schemas.student import StudentCreate, StudentUpdate


def student_data(email="ivan.petrenko@example.com", study_program="Кібербезпека"):
    return StudentCreate(
        full_name="Іван Петренко",
        email=email,
        group_code="КН-31",
        study_program=study_program,
    )


def test_old_student_routes_are_not_registered_or_reachable():
    assert "/api/v1/students" not in app.openapi()["paths"]
    with TestClient(app) as client:
        assert client.get("/api/v1/students").status_code == 404
        assert client.post("/api/v1/students", json={}).status_code == 404
        assert client.get(f"/api/v1/students/{uuid4()}").status_code == 404


def test_student_repository_create_lookup_and_filtered_list():
    repository = InMemoryStudentRepository()
    first = repository.create(student_data())
    second = repository.create(student_data("olena.koval@example.com", "Комп'ютерні науки"))

    assert repository.get(first.id) == first
    assert repository.list() == [first, second]
    assert repository.list(variant_filter="Кібербезпека") == [first]
    with pytest.raises(StudentNotFoundError):
        repository.get(uuid4())


def test_student_repository_update_validation_and_immutable_id():
    repository = InMemoryStudentRepository()
    student = repository.create(student_data())
    updated = repository.update(student.id, StudentUpdate(group_code="КН-32"))
    assert updated.id == student.id
    assert updated.group_code == "КН-32"
    assert updated.full_name == student.full_name

    with pytest.raises(ValidationError):
        StudentUpdate()
    with pytest.raises(ValidationError):
        StudentUpdate(is_admin=True)
    with pytest.raises(ValidationError):
        StudentUpdate(id=str(uuid4()))
    with pytest.raises(ValidationError):
        student_data(email="not-an-email")
    with pytest.raises(ValidationError):
        student_data(study_program="І")
    with pytest.raises(ValidationError):
        student_data(study_program="А" * 101)


def test_student_repository_email_uniqueness_on_create_and_update():
    repository = InMemoryStudentRepository()
    repository.create(student_data())
    second = repository.create(student_data("olena.koval@example.com"))

    with pytest.raises(DuplicateEmailError):
        repository.create(student_data("IVAN.PETRENKO@example.com"))
    with pytest.raises(DuplicateEmailError):
        repository.update(second.id, StudentUpdate(email="IVAN.PETRENKO@example.com"))


def test_repository_rejects_empty_or_null_updates():
    repository = InMemoryStudentRepository()
    student = repository.create(student_data())
    with pytest.raises(ValidationError):
        StudentUpdate()
    with pytest.raises(ValidationError):
        StudentUpdate(study_program=None)
    with pytest.raises(ValueError):
        repository.update(student.id, StudentUpdate.model_construct())
