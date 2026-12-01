"""Student task: install into the actual existing application before startup."""
from fastapi import FastAPI
from starlette.middleware import Middleware
from app.practice07.middleware import SecurityLogMiddleware
from .events import register_limit_event
from .limiter import FixedWindowLimiter
from .middleware import LoginThrottleMiddleware
from .settings import LOGIN_PATH, LimitSettings, get_limit_settings


def _application_routes(routes):
    """Рекурсивно перелічити маршрути, зокрема вкладені FastAPI-роутери."""
    for route in routes:
        yield route
        nested = getattr(route, "original_router", None)
        if nested is not None:
            yield from _application_routes(nested.routes)


def install_practice08(app: FastAPI, *, settings: LimitSettings | None = None,
                       clock=None) -> None:
    """Підключити обмежувач до чинного застосунку до запуску."""
    if not isinstance(app, FastAPI):
        raise TypeError("Потрібен застосунок FastAPI")
    if not getattr(app.state, "practice07_installed", False):
        raise RuntimeError("Спочатку потрібно підключити практичну роботу 7")
    if getattr(app.state, "practice08_installed", False):
        raise RuntimeError("Практичну роботу 8 уже підключено")
    if app.middleware_stack is not None:
        raise RuntimeError("Практичну роботу 8 потрібно підключити до запуску")

    matches = [i for i, item in enumerate(app.user_middleware)
               if item.cls is SecurityLogMiddleware]
    if len(matches) != 1:
        raise RuntimeError("Потрібен рівно один middleware практичної роботи 7")
    if any(item.cls is LoginThrottleMiddleware for item in app.user_middleware):
        raise RuntimeError("Middleware практичної роботи 8 уже зареєстровано")
    login_route = next((route for route in _application_routes(app.routes)
                        if getattr(route, "path", None) == LOGIN_PATH
                        and "POST" in getattr(route, "methods", set())), None)
    if login_route is None:
        raise RuntimeError("Маршрут входу не знайдено")
    selected_settings = settings if settings is not None else get_limit_settings()
    if not isinstance(selected_settings, LimitSettings):
        raise TypeError("Потрібні коректні параметри обмеження")
    if clock is not None and not callable(clock):
        raise TypeError("Годинник має бути викличним об'єктом")

    # Усі умови встановлення перевірені до зміни застосунку.
    limiter = (FixedWindowLimiter(selected_settings, clock) if clock is not None
               else FixedWindowLimiter(selected_settings))
    register_limit_event()
    app.state.practice08_limiter = limiter
    app.user_middleware.insert(
        matches[0] + 1,
        Middleware(LoginThrottleMiddleware,
                   limiter_provider=lambda: app.state.practice08_limiter),
    )

    login_route.responses = {
        **(getattr(login_route, "responses", {}) or {}),
        429: {
            "description": "Перевищено кількість спроб входу",
            "content": {"application/json": {"schema": {
                "type": "object",
                "properties": {"detail": {"type": "string"}},
                "required": ["detail"],
            }}},
            "headers": {
                "Retry-After": {
                    "description": "Секунди до відновлення квоти",
                    "schema": {"type": "integer", "minimum": 1},
                },
                "Cache-Control": {"schema": {"type": "string"}},
                "X-Request-ID": {"schema": {"type": "string", "format": "uuid"}},
            },
        },
    }

    app.version = "0.8.0"
    app.openapi_schema = None
    app.state.practice08_installed = True
