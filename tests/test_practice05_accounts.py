"""Перевірки змінених HTTP-контрактів облікових записів після ПР6."""
import secrets

from fastapi.testclient import TestClient

from app.main import app


def test_old_unauthenticated_account_routes_are_removed():
    paths = app.openapi()["paths"]
    assert "get" in paths["/health"]
    assert "post" in paths["/api/v1/auth/login"]
    assert "post" in paths["/api/v1/users"]
    assert "delete" not in paths["/api/v1/users/{user_id}"]
    assert "/api/v1/users/{user_id}/block" in paths
    assert paths["/api/v1/users/{user_id}/block"]["patch"]["security"]
    assert "/api/v1/students" not in paths
    assert "/api/v1/lab/crypto/hash-benchmark-results" not in paths


def test_user_creation_and_management_require_bearer_authentication():
    with TestClient(app) as client:
        payload = {
            "name": "Навчальний користувач",
            "email": "legacy@example.com",
            "login": "legacy_user",
            "password": secrets.token_urlsafe(24),
        }
        response = client.post("/api/v1/users", json=payload)
        assert response.status_code == 401
        assert response.json() == {"detail": "authentication required"}
        assert response.headers["www-authenticate"] == "Bearer"

        assert client.patch("/api/v1/users/1/block").status_code == 401
        assert client.delete("/api/v1/users/1").status_code == 405


def test_login_openapi_contract_returns_access_token_not_boolean():
    operation = app.openapi()["paths"]["/api/v1/auth/login"]["post"]
    response_schema = operation["responses"]["200"]["content"]["application/json"]["schema"]
    assert response_schema["$ref"].endswith("/TokenResponse")
