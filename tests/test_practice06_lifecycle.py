"""Перевірка повторного запуску застосунку на ізольованій базі."""
import secrets

from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.db.initialize import initialize_database
from app.practice06.bootstrap import create_local_account
from app.practice06.config import SecuritySettings
from app.practice06.integration import install_practice06
from app.practice06.migration import migrate_database
from app.practice06.models import Role
from app.schemas.user_account import UserCreate


def _application(database_path, settings):
    app = FastAPI(title="Ізольований стенд", version="0.6.0")

    @app.get("/health")
    def health():
        return {"status": "ok"}

    install_practice06(app, database_path=database_path, settings=settings)
    return app


def test_restart_with_same_database_and_key_then_reject_changed_key(tmp_path):
    database_path = tmp_path / "lifecycle.sqlite3"
    password = secrets.token_urlsafe(24)
    initialize_database(database_path)
    migrate_database(database_path)
    create_local_account(
        database_path,
        UserCreate(
            name="Lifecycle Student",
            email="lifecycle@example.com",
            login="lifecycle_student",
            password=password,
            status_id=1,
        ),
        Role.STUDENT,
    )
    stable_settings = SecuritySettings(secrets.token_bytes(32))

    with TestClient(_application(database_path, stable_settings)) as first_run:
        login = first_run.post(
            "/api/v1/auth/login",
            json={"login": "lifecycle_student", "password": password},
        )
        assert login.status_code == 200
        credentials = {"Authorization": "Bearer " + login.json()["access_token"]}
        assert first_run.get("/api/v1/auth/me", headers=credentials).status_code == 200

    # Створення нового екземпляра застосунку моделює перезапуск процесу.
    with TestClient(_application(database_path, stable_settings)) as restarted:
        assert restarted.get("/api/v1/health").status_code == 404
        assert restarted.get("/health").json() == {"status": "ok"}
        assert restarted.get("/api/v1/auth/me", headers=credentials).status_code == 200

    changed_settings = SecuritySettings(secrets.token_bytes(32))
    with TestClient(_application(database_path, changed_settings)) as changed_key_run:
        rejected = changed_key_run.get("/api/v1/auth/me", headers=credentials)
        assert rejected.status_code == 401
        assert rejected.json() == {"detail": "authentication required"}
