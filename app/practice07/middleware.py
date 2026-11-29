"""Student task: pure ASGI request boundary, safe metadata only, no body buffering."""
from time import perf_counter
from .context import CURRENT, new_request_context
from .events import Event
from .filelog import safe_emit


class SecurityLogMiddleware:
    def __init__(self, app, sink_provider):
        self.app, self.sink_provider = app, sink_provider

    async def __call__(self, scope, receive, send):
        """Non-HTTP scopes pass through unchanged.

        For HTTP create a fresh mutable RequestContext, set its sink from
        sink_provider() and set/reset CURRENT
        in try/finally. Never accept incoming X-Request-ID as your own id.
        Wrap response.start: replace any X-Request-ID with the server UUID.
        Forward messages unchanged otherwise. Do not read/store request/response
        bodies. On completion record http.completed or http.failed with status,
        method, route template (or '<unmatched>'), elapsed_ms from perf_counter.
        Use the same request object seen by sync FastAPI dependency threads.
        No raw path/query/IP/client headers, tracebacks or exception text.
        Log validation/denial once per relevant request; database.failed comes
        from the controlled DB error adapter, not from guessing every 500. If an
        unhandled exception occurs, record failure and reraise, do not invent
        successful completion. Do not duplicate domain events emitted by service.
        """
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        request = new_request_context()
        request.sink = self.sink_provider()
        token = CURRENT.set(request)
        started = perf_counter()
        status = None
        failed = False

        async def send_with_request_id(message):
            nonlocal status
            if message.get("type") == "http.response.start":
                status = message.get("status")
                headers = [
                    (key, value) for key, value in message.get("headers", [])
                    if key.lower() != b"x-request-id"
                ]
                headers.append((b"x-request-id", request.request_id.encode("ascii")))
                message = {**message, "headers": headers}
            await send(message)

        try:
            await self.app(scope, receive, send_with_request_id)
        except BaseException:
            failed = True
            raise
        finally:
            elapsed = max(0.0, (perf_counter() - started) * 1000.0)
            route = getattr(scope.get("route"), "path", "<unmatched>")
            if not isinstance(route, str) or len(route) > 256:
                route = "<unmatched>"
            method = scope.get("method")
            if not isinstance(method, str) or len(method) > 16:
                method = None
            safe_status = status if type(status) is int and 100 <= status <= 599 else None
            event_name = "http.failed" if failed or (safe_status is not None and safe_status >= 500) else "http.completed"
            outcome = "failure" if event_name == "http.failed" else "success"
            try:
                safe_emit(request.sink, Event(
                    event_name, outcome, request_id=request.request_id,
                    actor_id=request.actor_id, role=request.role,
                    session_ref=request.session_ref, method=method,
                    route=route, status=safe_status, elapsed_ms=elapsed,
                ))

                # Статусні події належать цій межі HTTP; тіло й заголовки не читаються.
                if not failed and safe_status is not None:
                    if safe_status == 401:
                        kind = "auth.login_failed" if route == "/api/v1/auth/login" else "auth.token_rejected"
                        safe_emit(request.sink, Event(
                            kind, "denied", request_id=request.request_id,
                            actor_id=request.actor_id, role=request.role,
                            session_ref=request.session_ref, method=method,
                            route=route, status=safe_status,
                        ))
                    elif safe_status in (403, 404):
                        safe_emit(request.sink, Event(
                            "access.denied", "denied", request_id=request.request_id,
                            actor_id=request.actor_id, role=request.role,
                            session_ref=request.session_ref, method=method,
                            route=route, status=safe_status,
                        ))
                    elif safe_status == 422:
                        safe_emit(request.sink, Event(
                            "input.rejected", "denied", request_id=request.request_id,
                            actor_id=request.actor_id, role=request.role,
                            session_ref=request.session_ref, method=method,
                            route=route, status=safe_status,
                        ))
            finally:
                CURRENT.reset(token)
