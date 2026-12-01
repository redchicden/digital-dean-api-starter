"""The actual app: early rejection, log evidence and retained security controls."""
import asyncio
from concurrent.futures import ThreadPoolExecutor
import json
from types import SimpleNamespace
import pytest
from app.db.connection import open_database
from app.practice06.tokens import issue_access_token
from app.practice07.events import canonical_request_id
from app.practice07.context import CURRENT, new_request_context
from app.practice07.middleware import SecurityLogMiddleware
from app.practice08.middleware import LoginThrottleMiddleware, LIMIT_DETAIL
from app.practice08.integration import install_practice08
from app.practice08.limiter import FixedWindowLimiter
from app.practice08.settings import LimitSettings, LOGIN_PATH
from tests.practice08_support import (
    p08_lab, p07_lab, p07_db, p06_seed, p06_settings,
    ManualClock, auth, login, events, rows, PASSWORD,
)


def exhaust(lab):
    for _ in range(2):
        assert login(lab, "absent", "wrong").status_code == 401


def test_429_contract_and_recovery(p08_lab):
    lab = p08_lab; exhaust(lab)
    result = login(lab)
    assert result.status_code == 429 and result.json() == {"detail": LIMIT_DETAIL}
    assert result.headers["Retry-After"] == "10"
    assert result.headers["Cache-Control"] == "no-store"
    assert "WWW-Authenticate" not in result.headers
    assert canonical_request_id(result.headers["X-Request-ID"])
    lab.clock.advance(10)
    assert login(lab).status_code == 200


def test_success_and_invalid_json_both_consume_slots(p08_lab):
    lab = p08_lab
    assert login(lab).status_code == 200
    assert lab.client.post(LOGIN_PATH, content="{").status_code == 422
    assert login(lab).status_code == 429


def test_health_protected_access_and_other_methods_do_not_consume(p08_lab):
    lab = p08_lab; token = auth(lab)
    for _ in range(4):
        assert lab.client.get("/health").status_code == 200
        assert lab.client.get("/api/v1/auth/me", headers=token).status_code == 200
        assert lab.client.get(LOGIN_PATH).status_code == 405
    assert login(lab).status_code == 200
    assert login(lab).status_code == 429


def test_headers_and_alternate_login_do_not_create_quota(p08_lab):
    lab = p08_lab; exhaust(lab)
    result = login(lab, "another", headers={
        "X-Forwarded-For": "203.0.113.99", "Forwarded": "for=203.0.113.100",
        "X-Request-ID": "CLIENT_SECRET_REQUEST_ID",
    })
    assert result.status_code == 429
    assert result.headers["X-Request-ID"] != "CLIENT_SECRET_REQUEST_ID"


def test_logs_correlate_without_fake_authentication(p08_lab):
    lab = p08_lab; exhaust(lab)
    before = events(lab.prior[4])
    token = issue_access_token(lab.prior[2]["teacher_a"], lab.prior[3])
    result = login(lab, "SECRET_LOGIN_08", "SECRET_PASSWORD_08",
                   headers={"Authorization": "Bearer " + token})
    after = events(lab.prior[4])
    added = after[len(before):]
    assert len(added) == 2
    assert {e["event"] for e in added} == {"auth.login_limited", "http.completed"}
    assert all(e["request_id"] == result.headers["X-Request-ID"] for e in added)
    found = [e for e in after
             if e["request_id"] == result.headers["X-Request-ID"]]
    limited = [e for e in found if e["event"] == "auth.login_limited"]
    completed = [e for e in found if e["event"] == "http.completed"]
    assert len(limited) == len(completed) == 1
    assert limited[0]["level"] == "WARNING"
    assert limited[0]["outcome"] == "denied"
    assert limited[0]["action"] == "login.limit"
    assert limited[0]["method"] == "POST"
    assert limited[0]["route"] == LOGIN_PATH and limited[0]["status"] == 429
    assert completed[0]["status"] == 429 and completed[0]["route"] == LOGIN_PATH
    assert all(e["actor_id"] is e["role"] is e["session_ref"] is None for e in found)
    assert not any(e["event"] in {"auth.login_failed", "auth.token_issued"} for e in found)
    assert not any(value in lab.prior[4].read_text() for value in (
        "SECRET_LOGIN_08", "SECRET_PASSWORD_08", token,
        lab.prior[3].key.hex(),
    ))
    assert CURRENT.get() is None


def test_rate_limited_request_never_calls_password_service(p08_lab, monkeypatch):
    lab = p08_lab; exhaust(lab)
    def forbidden(*args, **kwargs):
        raise AssertionError("перевірка пароля не має запускатися для 429")
    monkeypatch.setattr(lab.app.state.practice06_service, "authenticate", forbidden)
    result = login(lab, "SECRET_LOGIN_NO_AUTH", "SECRET_PASSWORD_NO_AUTH")
    assert result.status_code == 429


def test_file_write_failure_does_not_allow_limited_login(p08_lab):
    lab = p08_lab; exhaust(lab)
    handler = lab.app.state.practice07_sink.handler
    original_stream = handler.stream

    class НесправнийПотік:
        def tell(self):
            return 0

        def write(self, _):
            raise OSError("синтетична відмова запису")

        def flush(self):
            pass

    handler.stream = НесправнийПотік()
    try:
        result = login(lab, "SECRET_LOGIN_LOG_FAILURE", "SECRET_PASSWORD_LOG_FAILURE")
    finally:
        handler.stream = original_stream
    assert result.status_code == 429
    assert result.json() == {"detail": LIMIT_DETAIL}


def test_query_raw_path_and_headers_are_not_logged(p08_lab):
    lab = p08_lab; exhaust(lab)
    token = issue_access_token(lab.prior[2]["teacher_a"], lab.prior[3])
    secrets = (
        "SECRET_QUERY_08", "SECRET_RAW_PATH_08", token,
        "SECRET_FORWARDED_08", "SECRET_XFF_08", "SECRET_REQUEST_ID_08",
    )
    limiter_app = LoginThrottleMiddleware(
        lambda *_: (_ for _ in ()).throw(AssertionError("downstream має бути відхилено")),
        lambda: lab.limiter,
    )
    app = SecurityLogMiddleware(limiter_app, lambda: lab.app.state.practice07_sink)
    scope = {
        "type": "http", "method": "POST", "path": LOGIN_PATH,
        "raw_path": b"/api/v1/auth/login/SECRET_RAW_PATH_08",
        "query_string": b"value=SECRET_QUERY_08",
        "headers": [
            (b"authorization", ("Bearer " + token).encode("ascii")),
            (b"forwarded", b"SECRET_FORWARDED_08"),
            (b"x-forwarded-for", b"SECRET_XFF_08"),
            (b"x-request-id", b"SECRET_REQUEST_ID_08"),
        ],
    }
    messages = []
    async def receive():
        raise AssertionError("тіло відхиленого запиту не читається")
    async def send(message):
        messages.append(message)
    asyncio.run(app(scope, receive, send))
    assert next(m["status"] for m in messages if m["type"] == "http.response.start") == 429
    log_text = lab.prior[4].read_text(encoding="utf-8")
    assert not any(secret in log_text for secret in secrets)


def test_no_user_status_or_grade_history_changes_on_rejection(p08_lab):
    lab = p08_lab
    with open_database(lab.prior[1]) as con:
        before = con.execute('SELECT id,status_id FROM "user" ORDER BY id').fetchall()
    exhaust(lab)
    assert login(lab).status_code == 429
    with open_database(lab.prior[1]) as con:
        assert con.execute('SELECT id,status_id FROM "user" ORDER BY id').fetchall() == before
    assert rows(lab.prior[1]) == []


def test_parallel_http_does_not_overadmit(p08_lab):
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda _: login(p08_lab, "missing", "wrong"), range(8)))
    assert sorted(r.status_code for r in results) == [401, 401] + [429]*6
    assert len({r.headers["X-Request-ID"] for r in results}) == 8


def test_denial_reads_no_body_or_downstream():
    from app.practice08.events import register_limit_event
    register_limit_event()
    limiter = FixedWindowLimiter(LimitSettings(1, 10), ManualClock())
    assert limiter.admit().allowed
    async def forbidden(*args):
        raise AssertionError("body or downstream was accessed")
    class Sink:
        def __init__(self): self.items = []
        def emit(self, event): self.items.append(event); return True
    context = new_request_context(); context.sink = Sink()
    marker = CURRENT.set(context); messages = []
    async def send(message): messages.append(message)
    scope = dict(type="http", path=LOGIN_PATH, method="POST", headers=[])
    try:
        asyncio.run(LoginThrottleMiddleware(forbidden, lambda: limiter)(scope, forbidden, send))
    finally:
        CURRENT.reset(marker)
    assert messages[0]["status"] == 429
    assert len(context.sink.items) == 1


def test_non_http_scope_is_unchanged():
    seen = []
    async def downstream(scope, receive, send): seen.append(scope)
    def forbidden(): raise AssertionError("non-HTTP admission")
    scope = {"type": "lifespan"}
    asyncio.run(LoginThrottleMiddleware(downstream, forbidden)(scope, None, None))
    assert seen == [scope]


def test_catalog_and_21_operations_remain(p08_lab):
    schema = p08_lab.client.get("/openapi.json").json()
    assert schema["info"]["version"] == "0.8.0"
    operations = [(p, m) for p, v in schema["paths"].items()
                  for m in v if m in {"get", "post", "put", "patch", "delete"}]
    assert len(operations) == 21
    assert "429" in schema["paths"][LOGIN_PATH]["post"]["responses"]
    for route in ("/api/v1/students", "/api/v1/audit", "/api/v1/auth/reset-limit"):
        assert p08_lab.client.get(route).status_code == 404


def test_duplicate_install_does_not_change_state(p08_lab):
    lab = p08_lab; old = lab.app.state.practice08_limiter
    with pytest.raises(RuntimeError): install_practice08(lab.app)
    assert lab.app.state.practice08_limiter is old


@pytest.mark.parametrize("role,target,expected", [
    ("admin", "student_a", 403), ("manager", "student_a", 403),
    ("student_a", "student_a", 403), ("teacher_a", "student_b", 404),
])
def test_previous_rbac_and_authorship_survive(p08_lab, role, target, expected):
    lab = p08_lab
    result = lab.client.patch(
        f'/api/v1/courses/11/grades/{lab.prior[2][target]}',
        headers=auth(lab, role), json={"grade": 99},
    )
    assert result.status_code == expected and rows(lab.prior[1]) == []


def test_grade_audit_survives_and_422_has_no_write(p08_lab):
    lab = p08_lab; token = auth(lab)
    url = f'/api/v1/courses/11/grades/{lab.prior[2]["student_a"]}'
    rejected = lab.client.patch(url, headers=token, json={"grade": 99, "teacher_id": 1})
    assert rejected.status_code == 422 and rows(lab.prior[1]) == []
    accepted = lab.client.patch(url, headers=token, json={"grade": 81})
    history = rows(lab.prior[1])
    assert accepted.status_code == 200 and len(history) == 1
    assert history[0]["actor_id"] == lab.prior[2]["teacher_a"]
    assert history[0]["request_id"] == accepted.headers["X-Request-ID"]


def test_limited_login_does_not_disable_old_token(p08_lab):
    lab = p08_lab; token = auth(lab)
    assert login(lab, "absent", "wrong").status_code == 401
    assert login(lab).status_code == 429
    assert lab.client.get("/api/v1/auth/me", headers=token).status_code == 200
    assert lab.client.get("/api/v1/auth/me", headers={"Authorization": "Bearer forged"}).status_code == 401
