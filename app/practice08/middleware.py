"""Student task: pure ASGI admission inside P7 context and outside the router."""
import json

from .events import emit_limit_event
from .settings import LOGIN_PATH

LIMIT_DETAIL = "too many login attempts"


class LoginThrottleMiddleware:
    def __init__(self, app, limiter_provider):
        self.app, self.limiter_provider = app, limiter_provider

    async def __call__(self, scope, receive, send):
        """Рахувати лише POST login і відхиляти запит до читання його тіла."""
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        if scope.get("method") != "POST" or scope.get("path") != LOGIN_PATH:
            await self.app(scope, receive, send)
            return

        # Серверний маркер дає журналу безпечний шаблон до маршрутизації.
        scope["practice08_route_template"] = LOGIN_PATH
        decision = self.limiter_provider().admit()
        if decision.allowed:
            await self.app(scope, receive, send)
            return

        emit_limit_event()
        body = json.dumps({"detail": LIMIT_DETAIL}, separators=(",", ":")).encode("utf-8")
        headers = [
            (b"content-type", b"application/json"),
            (b"content-length", str(len(body)).encode("ascii")),
            (b"retry-after", str(decision.retry_after).encode("ascii")),
            (b"cache-control", b"no-store"),
        ]
        await send({"type": "http.response.start", "status": 429, "headers": headers})
        await send({"type": "http.response.body", "body": body})
