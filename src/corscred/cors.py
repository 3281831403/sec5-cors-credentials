"""CORS preflight and actual-request decisions for a credentialed API gateway."""

from __future__ import annotations

from typing import Any, Dict, List, Mapping, Optional, Sequence

#: Upper bound enforced on Access-Control-Max-Age.
MAX_AGE_LIMIT = 600


def _header_map(headers: Optional[Mapping[str, Any]]) -> Dict[str, str]:
    """Lowercase every header name so lookups are case-insensitive."""
    result: Dict[str, str] = {}
    for name, value in (headers or {}).items():
        result[str(name).strip().lower()] = str(value).strip()
    return result


def _method_list(raw: Optional[Sequence[Any]]) -> List[str]:
    """Normalize methods to uppercase, dedupe while keeping policy order."""
    result: List[str] = []
    seen = set()
    for item in raw or []:
        text = str(item).strip().upper()
        if not text or text in seen:
            continue
        seen.add(text)
        result.append(text)
    return result


def _name_list(raw: Optional[Sequence[Any]]) -> List[str]:
    """Normalize header names to lowercase, dedupe while keeping order."""
    result: List[str] = []
    seen = set()
    for item in raw or []:
        text = str(item).strip().lower()
        if not text or text in seen:
            continue
        seen.add(text)
        result.append(text)
    return result


def _normalize_origin(value: Any) -> str:
    """Lowercase the whole origin and drop trailing slashes for exact compare."""
    return str(value).strip().lower().rstrip("/")


def _denied() -> Dict[str, Any]:
    return {"allowed": False}


def parse_preflight(headers: Mapping[str, Any]) -> Dict[str, Any]:
    """Read the preflight request headers with case-insensitive names."""
    mapping = _header_map(headers)
    origin = mapping.get("origin") or None
    method = mapping.get("access-control-request-method") or None
    raw = mapping.get("access-control-request-headers", "")
    # Comma-separated values: trim whitespace, lowercase, dedupe, keep order.
    names = _name_list(raw.split(","))
    return {
        "origin": origin,
        "method": method,
        "headers": names,
        # Missing origin or missing request method means this is not a preflight.
        "is_preflight": bool(origin and method),
    }


def _origin_allowed(origin: Optional[str], policy: Mapping[str, Any]) -> bool:
    """Exact origin match only; the wildcard never matches the null origin."""
    if not origin:
        return False
    candidate = _normalize_origin(origin)
    if not candidate:
        return False
    for entry in policy.get("allow_origins") or []:
        text = str(entry).strip()
        if text == "*":
            # The wildcard matches any concrete origin, but never "null".
            if candidate != "null":
                return True
            continue
        if _normalize_origin(text) == candidate:
            return True
    return False


def _max_age(policy: Mapping[str, Any]) -> Optional[int]:
    raw = policy.get("max_age")
    if raw is None:
        return None
    # Clamp to the 600 second ceiling; values above it become the ceiling.
    return min(MAX_AGE_LIMIT, int(raw))


def decide(
    origin: Optional[str],
    request: Mapping[str, Any],
    policy: Mapping[str, Any],
) -> Dict[str, Any]:
    """Decide one preflight request and describe the response headers."""
    payload = request or {}
    if not _origin_allowed(origin, policy):
        return _denied()

    method = str(payload.get("method") or "").strip().upper()
    policy_methods = _method_list(policy.get("allow_methods"))
    # The request method must itself be declared in the policy whitelist.
    if method not in policy_methods:
        return _denied()

    requested = _name_list(payload.get("headers") or [])
    policy_headers = _name_list(policy.get("allow_headers"))
    # Header names compare case-insensitively against the policy whitelist.
    if any(name not in policy_headers for name in requested):
        return _denied()

    return {
        "allowed": True,
        # Always echo the concrete request origin, never the wildcard.
        "origin": str(origin).strip(),
        "allow_credentials": bool(policy.get("allow_credentials")),
        # Policy methods only: normalized uppercase, deduped, policy order.
        "allow_methods": policy_methods,
        # Echo the requested header names: lowercase, deduped, request order.
        "allow_headers": requested,
        "max_age": _max_age(policy),
    }


def build_response(decision: Mapping[str, Any]) -> Dict[str, str]:
    """Render response headers for a decision."""
    payload = decision or {}
    # A denied decision renders zero CORS response headers.
    if not payload.get("allowed"):
        return {}

    headers: Dict[str, str] = {}
    # The allowed origin is always the concrete request origin.
    headers["Access-Control-Allow-Origin"] = str(payload.get("origin") or "").strip()

    # The credentials header is present only when the policy enables it.
    if payload.get("allow_credentials"):
        headers["Access-Control-Allow-Credentials"] = "true"

    methods = payload.get("allow_methods") or []
    if methods:
        headers["Access-Control-Allow-Methods"] = ", ".join(str(m) for m in methods)

    allow_headers = payload.get("allow_headers") or []
    if allow_headers:
        headers["Access-Control-Allow-Headers"] = ", ".join(
            str(h) for h in allow_headers
        )

    max_age = payload.get("max_age")
    # A missing max_age produces no header at all.
    if max_age is not None:
        headers["Access-Control-Max-Age"] = str(int(max_age))

    # Every allowed decision varies on Origin so caches never cross origins.
    headers["Vary"] = "Origin"
    return headers


def check_actual(
    origin: Optional[str],
    headers: Mapping[str, Any],
    policy: Mapping[str, Any],
) -> Dict[str, Any]:
    """Decide an actual (non-preflight) cross-origin request."""
    mapping = _header_map(headers)
    header_origin = mapping.get("origin") or None

    # The origin parameter and the Origin header must both be present...
    if not origin or not header_origin:
        return _denied()
    # ...and agree with each other...
    if _normalize_origin(origin) != _normalize_origin(header_origin):
        return _denied()
    # ...and the origin must be whitelisted by the policy.
    if not _origin_allowed(origin, policy):
        return _denied()

    return {
        "allowed": True,
        "origin": str(origin).strip(),
        "allow_credentials": bool(policy.get("allow_credentials")),
        "allow_methods": [],
        "allow_headers": [],
        "max_age": None,
    }


def batch_decide(items: Sequence[Mapping[str, Any]]) -> List[Dict[str, Any]]:
    """Decide several requests in order; every item is judged independently."""
    results: List[Dict[str, Any]] = []
    for item in items:
        # No caching: each item carries its own origin, request and policy,
        # and a shared policy object must never reuse another item's verdict.
        result = decide(
            item.get("origin"),
            item.get("request") or {},
            item.get("policy") or {},
        )
        results.append(result)
    return results
