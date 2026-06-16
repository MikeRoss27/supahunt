from types import SimpleNamespace
import base64
import json

import pytest

from modules.base import BaseModule, RateLimiter


def make_jwt(payload):
    header = {"alg": "HS256", "typ": "JWT"}

    def encode(part):
        raw = json.dumps(part, separators=(",", ":")).encode()
        return base64.urlsafe_b64encode(raw).decode().rstrip("=")

    return f"{encode(header)}.{encode(payload)}.signature"


def test_rate_limiter_rejects_non_positive_rates():
    with pytest.raises(ValueError, match="greater than 0"):
        RateLimiter(0)

    with pytest.raises(ValueError, match="greater than 0"):
        RateLimiter(-1)


def test_rate_limiter_wait_does_not_sleep_on_first_request(monkeypatch):
    times = iter([100.0, 100.0])
    sleeps = []

    monkeypatch.setattr("modules.base.time.monotonic", lambda: next(times))
    monkeypatch.setattr("modules.base.time.sleep", sleeps.append)

    RateLimiter(10).wait()

    assert sleeps == []


def test_base_module_header_generation_for_publishable_key():
    target = SimpleNamespace(anon_key="sb_publishable_0123456789abcdef")
    module = BaseModule(target, rate_limit=100)

    assert module._anon_headers() == {
        "apikey": "sb_publishable_0123456789abcdef",
        "Content-Type": "application/json",
    }
    assert module._auth_headers("user-jwt") == {
        "apikey": "sb_publishable_0123456789abcdef",
        "Authorization": "Bearer user-jwt",
        "Content-Type": "application/json",
    }


def test_base_module_header_generation_for_legacy_key():
    key = make_jwt({"iss": "supabase", "ref": "abcdefghijklmnopqrst", "role": "anon"})
    target = SimpleNamespace(anon_key=key)
    module = BaseModule(target, rate_limit=100)

    assert module._anon_headers() == {
        "apikey": key,
        "Authorization": f"Bearer {key}",
        "Content-Type": "application/json",
    }
