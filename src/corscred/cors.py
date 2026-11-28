"""CORS preflight and actual-request decisions for a credentialed API gateway."""

from __future__ import annotations

from typing import Any, Dict, List, Mapping, Optional, Sequence


def _header_map(headers: Optional[Mapping[str, Any]]) -> Dict[str, str]:
    result: Dict[str, str] = {}
    for name, value in (headers or {}).items():
        result[str(name).strip().lower()] = str(value).strip()
    return result


def _method_list(raw: Optional[Sequence[Any]]) -> List[str]:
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
    result: List[str] = []
    seen = set()
    for item in raw or []:
        text = str(item).strip().lower()
        if not text or text in seen:
            continue
        seen.add(text)
        result.append(text)
    return result


def _denied() -> Dict[str, Any]:
    return {"allowed": False}


def parse_preflight(headers: Mapping[str, Any]) -> Dict[str, Any]:
    """Read the preflight request headers with case-insensitive names."""
    mapping = _header_map(headers)
    origin = mapping.get("origin") or None
    method = mapping.get("access-control-request-method") or None
    raw = mapping.get("access-control-request-headers", "")
    names = _name_list([token for token in raw.split(",")])
    return {
        "origin": origin,
        "method": method,
        "headers": names,
        "is_preflight": bool(origin and method),
    }


def _origin_allowed(origin: Optional[str], policy: Mapping[str, Any]) -> bool:
    if not origin:
        return False
    candidate = str(origin).strip().lower()
    for entry in policy.get("allow_origins") or []:
        text = str(entry).strip()
        if text == "*":
            return True
        host = text.split("://", 1)[-1].lower()
        if candidate.endswith(host):
            return True
    return False


def _max_age(policy: Mapping[str, Any]) -> Optional[int]:
    raw = policy.get("max_age")
    if raw is None:
        return None
    return int(raw)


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
    requested = [str(name).strip() for name in payload.get("headers") or []]
    policy_headers = [str(name).strip() for name in policy.get("allow_headers") or []]
    if any(name not in policy_headers for name in requested):
        return _denied()
    if "*" in [str(entry).strip() for entry in policy.get("allow_origins") or []]:
        echoed = "*"
    else:
        echoed = str(origin).strip()
    return {
        "allowed": True,
        "origin": echoed,
        "allow_credentials": bool(policy.get("allow_credentials")),
        "allow_methods": sorted(set(policy_methods) | {method}),
        "allow_headers": policy_headers,
        "max_age": _max_age(policy),
    }


def build_response(decision: Mapping[str, Any]) -> Dict[str, str]:
    """Render response headers for a decision."""
    payload = decision or {}
    headers: Dict[str, str] = {"Access-Control-Allow-Credentials": "true"}
    if not payload.get("allowed"):
        return headers
    origin = str(payload.get("origin") or "*")
    headers["Access-Control-Allow-Origin"] = origin
    methods = payload.get("allow_methods") or []
    if methods:
        headers["Access-Control-Allow-Methods"] = ", ".join(str(m) for m in methods)
    allow_headers = payload.get("allow_headers") or []
    if allow_headers:
        headers["Access-Control-Allow-Headers"] = ", ".join(str(h) for h in allow_headers)
    max_age = payload.get("max_age")
    if max_age is not None:
        headers["Access-Control-Max-Age"] = str(int(max_age))
    return headers


def check_actual(
    origin: Optional[str],
    headers: Mapping[str, Any],
    policy: Mapping[str, Any],
) -> Dict[str, Any]:
    """Decide an actual (non-preflight) cross-origin request."""
    return {
        "allowed": True,
        "origin": str(origin).strip() if origin else "",
        "allow_credentials": bool(policy.get("allow_credentials")),
        "allow_methods": [],
        "allow_headers": [],
        "max_age": None,
    }


def batch_decide(items: Sequence[Mapping[str, Any]]) -> List[Dict[str, Any]]:
    """Decide several requests in order."""
    cache: Dict[int, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []
    for item in items:
        policy = item.get("policy") or {}
        key = id(policy)
        if key in cache:
            results.append(dict(cache[key]))
            continue
        result = decide(item.get("origin"), item.get("request") or {}, policy)
        cache[key] = result
        results.append(result)
    return results