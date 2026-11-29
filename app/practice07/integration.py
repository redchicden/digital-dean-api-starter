"""Student task: extend the SAME integrated P6 app and preserve its lifecycle."""
from contextlib import asynccontextmanager
from fastapi import FastAPI
from .filelog import EventSink
from .events import Event
from .filelog import safe_emit
from .settings import LogSettings, get_log_settings
from .middleware import SecurityLogMiddleware


def install_practice07(app: FastAPI, *, log_settings: LogSettings | None = None,
                       sink: EventSink | None = None) -> None:
    """Require P6 installed; reject duplicate P7 installation before side effects.

    Install only middleware, state.practice07_sink and version0.7.0. Preserve
    every registered P6 business path/permission and the old lifespan context.
    State flag practice07_installed=True. Set openapi_schema=None.
    Lifespan must emit app.started successfully before serving, and emit
    app.stopped/close sink in finally. No background HTTP server, new app,
    audit HTTP routes or automatic schema/data modification at startup.
    Middleware sink_provider reads app.state.practice07_sink; lifecycle reads
    the same state on entry. Default sink uses get_log_settings(); tests can
    inject a separate sink without another application or runtime log path.
    """
    if not getattr(app.state, "practice06_installed", False):
        raise RuntimeError("Практичну роботу №6 не підключено")
    if getattr(app.state, "practice07_installed", False):
        raise RuntimeError("Практичну роботу №7 вже підключено")

    selected_settings = log_settings if log_settings is not None else get_log_settings()
    selected_sink = sink if sink is not None else EventSink(selected_settings)
    previous_lifespan = app.router.lifespan_context

    @asynccontextmanager
    async def lifespan(application):
        started = False
        try:
            if (sink is None and application.state.practice07_sink.closed):
                application.state.practice07_sink = EventSink(selected_settings)
            async with previous_lifespan(application):
                if not safe_emit(application.state.practice07_sink,
                                 Event("app.started", "success")):
                    raise RuntimeError("Не вдалося записати початкову подію журналу")
                started = True
                yield
        finally:
            active_sink = getattr(application.state, "practice07_sink", selected_sink)
            try:
                if started:
                    safe_emit(active_sink, Event("app.stopped", "success"))
            finally:
                active_sink.close()

    app.state.practice07_sink = selected_sink
    app.add_middleware(
        SecurityLogMiddleware,
        sink_provider=lambda: app.state.practice07_sink,
    )
    app.router.lifespan_context = lifespan
    app.version = "0.7.0"
    app.openapi_schema = None
    app.state.practice07_installed = True
