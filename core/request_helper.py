"""
Request Helper — build and send HTTP requests with one parameter replaced,
regardless of method (GET/POST) and body type (JSON/form/raw).
"""

import json as jsonlib
import time
import requests
from urllib.parse import parse_qs, parse_qsl, urlencode, urlparse, urlunparse


def detect_body_type(body: str, content_type: str = "") -> str:
    """Return 'json', 'form', or 'raw'."""
    if not body:
        return "raw"
    ct = (content_type or "").lower()
    if "json" in ct:
        return "json"
    if "urlencoded" in ct or "x-www-form" in ct:
        return "form"
    s = body.strip()
    if (s.startswith("{") and s.endswith("}")) or (s.startswith("[") and s.endswith("]")):
        return "json"
    if "=" in s:
        return "form"
    return "raw"


def build_request(method, url, param, value, body=None, content_type=None):
    """Build (final_url, final_body, headers) with param=value."""
    method = (method or "GET").upper()
    headers = {}
    if content_type:
        headers["Content-Type"] = content_type

    if method == "GET":
        parsed = urlparse(url)
        qs = parse_qs(parsed.query, keep_blank_values=True)
        qs[param] = [str(value)]
        new_query = urlencode(qs, doseq=True)
        final_url = urlunparse(parsed._replace(query=new_query))
        return final_url, None, headers

    # POST / PUT / etc.
    if not body:
        return url, str(value).encode(), headers

    btype = detect_body_type(body, content_type)

    if btype == "json":
        try:
            data = jsonlib.loads(body)
            if isinstance(data, dict):
                data[param] = value
                new_body = jsonlib.dumps(data)
                headers.setdefault("Content-Type", "application/json")
                return url, new_body.encode(), headers
        except Exception:
            pass  # fall through to form / raw

    if btype == "form":
        pairs = parse_qsl(body, keep_blank_values=True)
        replaced = False
        new_pairs = []
        for k, v in pairs:
            if k == param:
                new_pairs.append((k, str(value)))
                replaced = True
            else:
                new_pairs.append((k, v))
        if not replaced:
            new_pairs.append((param, str(value)))
        new_body = urlencode(new_pairs)
        headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
        return url, new_body.encode(), headers

    # raw fallback: replace {payload} placeholder
    new_body = str(body).replace("{payload}", str(value))
    return url, new_body.encode(), headers


def send_request(method, url, body=None, headers=None, timeout=15, max_redirects=5):
    """Send one scoped HTTP request. Return (response, elapsed, error).

    DNS is checked before each hop, but requests still resolves the hostname
    during connection. This is not DNS-rebinding-proof IP pinning.
    """
    from scope import check_url, ScopeError
    from urllib.parse import urljoin

    method = (method or "GET").upper()
    started = time.monotonic()
    current_url, current_method, current_body = url, method, body
    current_headers = dict(headers or {})
    initial = urlparse(url if "://" in url else "https://" + url)
    initial_origin = (initial.scheme.lower(), (initial.hostname or "").lower(), initial.port)
    sensitive = {"authorization", "cookie", "proxy-authorization", "x-api-key", "x-auth-token", "x-csrf-token"}
    session = requests.Session()
    session.trust_env = False
    try:
        for hop in range(max_redirects + 1):
            try:
                check_url(current_url, resolve_dns=True)
            except ScopeError as exc:
                return None, time.monotonic() - started, f"blocked: {exc}"

            try:
                response = session.request(
                    method=current_method, url=current_url, headers=current_headers,
                    data=current_body, timeout=timeout, allow_redirects=False,
                )
            except requests.Timeout:
                return None, time.monotonic() - started, "network: timeout"
            except requests.RequestException as exc:
                return None, time.monotonic() - started, f"network: {type(exc).__name__}: {exc}"

            location = response.headers.get("Location")
            if not (300 <= response.status_code < 400 and location):
                return response, time.monotonic() - started, None
            if hop >= max_redirects:
                response.close()
                return None, time.monotonic() - started, f"too many redirects ({max_redirects})"

            next_url = urljoin(current_url, location)
            try:
                check_url(next_url, resolve_dns=True)
                current = urlparse(current_url)
                nxt = urlparse(next_url)
                if current.scheme.lower() == "https" and nxt.scheme.lower() != "https":
                    raise ScopeError("HTTPS downgrade redirect blocked")
            except ScopeError as exc:
                return response, time.monotonic() - started, f"blocked redirect: {exc}"

            next_origin = (nxt.scheme.lower(), (nxt.hostname or "").lower(), nxt.port)
            if next_origin != initial_origin:
                current_headers = {k: v for k, v in current_headers.items() if k.lower() not in sensitive}

            # Browser-compatible redirect semantics: 303 -> GET (except HEAD);
            # 301/302 convert POST to GET; 307/308 preserve method and body.
            if response.status_code == 303 and current_method != "HEAD":
                current_method, current_body = "GET", None
            elif response.status_code in (301, 302) and current_method == "POST":
                current_method, current_body = "GET", None
            if current_body is None:
                current_headers = {k: v for k, v in current_headers.items()
                                   if k.lower() not in {"content-length", "content-type", "transfer-encoding"}}
            response.close()
            current_url = next_url
        return None, time.monotonic() - started, "redirect handling exhausted"
    finally:
        session.close()


def extract_params(url, method="GET", body=None, content_type=None):
    """Extract param names from URL query (GET) or body (POST)."""
    if method.upper() == "GET":
        parsed = urlparse(url)
        return list(parse_qs(parsed.query).keys())

    if not body:
        return []
    btype = detect_body_type(body, content_type)
    if btype == "json":
        try:
            data = jsonlib.loads(body)
            if isinstance(data, dict):
                return list(data.keys())
        except Exception:
            return []
    if btype == "form":
        return [k for k, _ in parse_qsl(body, keep_blank_values=True)]
    return []