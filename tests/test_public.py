"""Public smoke tests for credentialed CORS decisions."""

from __future__ import annotations

from corscred import build_response, check_actual, decide

ORIGIN = "https://app.example.com"

BASE_POLICY = {
    "allow_origins": [ORIGIN],
    "allow_credentials": True,
    "allow_methods": ["GET", "PUT"],
    "allow_headers": ["content-type", "x-token"],
    "max_age": 300,
}


def _policy(**overrides):
    policy = dict(BASE_POLICY)
    policy.update(overrides)
    return policy


def test_wildcard_policy_still_echoes_the_concrete_origin() -> None:
    decision = decide(
        ORIGIN,
        {"method": "GET", "headers": []},
        _policy(allow_origins=["*"]),
    )
    assert decision["allowed"] is True
    assert decision["origin"] == ORIGIN


def test_credentials_header_follows_the_policy() -> None:
    decision = decide(
        ORIGIN,
        {"method": "GET", "headers": []},
        _policy(allow_credentials=False),
    )
    response = build_response(decision)
    assert "Access-Control-Allow-Credentials" not in response


def test_method_outside_the_whitelist_is_rejected() -> None:
    assert decide(ORIGIN, {"method": "DELETE", "headers": []}, BASE_POLICY) == {
        "allowed": False
    }


def test_header_names_match_case_insensitively() -> None:
    decision = decide(
        ORIGIN,
        {"method": "PUT", "headers": ["X-Token", "Content-Type"]},
        BASE_POLICY,
    )
    assert decision["allowed"] is True
    assert decision["allow_headers"] == ["x-token", "content-type"]


def test_actual_request_origin_must_match_the_header() -> None:
    assert check_actual(ORIGIN, {"Origin": "https://evil.example.com"}, BASE_POLICY) == {
        "allowed": False
    }