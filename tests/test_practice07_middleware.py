"""Додаткові перевірки ізоляції контексту HTTP."""
import asyncio
import json

from app.practice07.context import CURRENT
from app.practice07.events import canonical_request_id
from app.practice07.filelog import EventSink
from app.practice07.middleware import SecurityLogMiddleware
from app.practice07.settings import LogSettings


def test_parallel_requests_have_independent_server_ids(tmp_path):
    async def exercise():
        ready = 0
        both_ready = asyncio.Event()
        observed = []

        async def app(scope, receive, send):
            nonlocal ready
            context = CURRENT.get()
            observed.append(context)
            ready += 1
            if ready == 2:
                both_ready.set()
            await both_ready.wait()
            await send({
                "type": "http.response.start",
                "status": 200,
                "headers": [(b"x-request-id", b"client-value")],
            })
            await send({"type": "http.response.body", "body": b"ok"})

        sink = EventSink(LogSettings(tmp_path / "security.jsonl"))
        middleware = SecurityLogMiddleware(app, lambda: sink)
        replies = [[], []]

        async def request(index):
            async def receive():
                return {"type": "http.request", "body": b"", "more_body": False}

            async def send(message):
                replies[index].append(message)

            await middleware({
                "type": "http", "method": "GET", "path": "/safe",
                "headers": [(b"x-request-id", f"spoof-{index}".encode())],
            }, receive, send)

        try:
            await asyncio.gather(request(0), request(1))
            ids = [next(v for k, v in reply[0]["headers"] if k == b"x-request-id").decode()
                   for reply in replies]
            assert len(set(ids)) == 2
            assert all(canonical_request_id(value) for value in ids)
            assert {context.request_id for context in observed} == set(ids)
            assert observed[0] is not observed[1]
            assert CURRENT.get() is None
            entries = [json.loads(line) for line in (tmp_path / "security.jsonl").read_text(
                encoding="utf-8").splitlines()]
            assert {entry["request_id"] for entry in entries} == set(ids)
        finally:
            sink.close()

    asyncio.run(exercise())
