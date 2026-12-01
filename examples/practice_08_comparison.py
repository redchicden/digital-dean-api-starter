"""Відтворюваний підрахунок вартості контрольного кроку для ПР8."""
import json

from app.practice08.limiter import FixedWindowLimiter
from app.practice08.settings import LimitSettings


REQUESTS = 8
FIXED_TIME = 0.0


def run_experiment() -> dict:
    """Порівняти вісім звернень без ліміту та з політикою N=5, T=60."""
    baseline_calls = 0

    def baseline_callback() -> None:
        nonlocal baseline_calls
        baseline_calls += 1

    for _ in range(REQUESTS):
        baseline_callback()

    limited_calls = 0
    allowed = 0
    denied = 0
    limiter = FixedWindowLimiter(
        LimitSettings(max_attempts=5, window_seconds=60),
        clock=lambda: FIXED_TIME,
    )

    def limited_callback() -> None:
        nonlocal limited_calls
        limited_calls += 1

    for _ in range(REQUESTS):
        decision = limiter.admit()
        if decision.allowed:
            allowed += 1
            limited_callback()
        else:
            denied += 1

    reduction = (baseline_calls - limited_calls) / baseline_calls * 100
    return {
        "requests": REQUESTS,
        "managed_time_seconds": FIXED_TIME,
        "policy": {"max_attempts": 5, "window_seconds": 60},
        "without_limiter": {
            "allowed": REQUESTS,
            "denied": 0,
            "control_callback_calls": baseline_calls,
        },
        "with_limiter": {
            "allowed": allowed,
            "denied": denied,
            "control_callback_calls": limited_calls,
        },
        "control_callback_reduction_percent": reduction,
    }


if __name__ == "__main__":
    result = run_experiment()
    assert result["without_limiter"] == {
        "allowed": 8, "denied": 0, "control_callback_calls": 8,
    }
    assert result["with_limiter"] == {
        "allowed": 5, "denied": 3, "control_callback_calls": 5,
    }
    assert result["control_callback_reduction_percent"] == 37.5
    print(json.dumps(result, ensure_ascii=False, indent=2))
