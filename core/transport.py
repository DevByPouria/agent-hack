"""
Transport — unified HTTP path for all core/* engines.

One call does: build request (with param replaced) -> Scope check ->
send -> handle redirects -> return (response, elapsed, error).

Param can target:
  - query string:         "q"
  - nested JSON:          "user.email"  or  "items.0.name"
  - duplicate query:      "q[1]"  (second occurrence)
  - header:               "header:User-Agent"
  - cookie:               "cookie:session"

Body may be dict (auto-serialized) or string.
"""

import json as jsonlib
import re
import time
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse, urljoin

import requests

from scope import check_url, ScopeError


SENSITIVE_HEADERS = {
    "authorization", "cookie", "proxy-authorization",
    "x-api-key", "x-auth-token", "x-csrf-token",
}


# =====================================================================
# Helpers: param targeting
# =====================================================================
_DUP_RE = re.compile(r"^(\w+)\[(\d+)\]$")


def _parse_param(param: str):
    """Parse 'header:X' / 'cookie:X' / 'name[idx]' / 'a.b.c'.

    Returns dict:
        {location: 'query'|'json'|'form'|'header'|'cookie'|'auto',
         path: list of keys/indices,
         idx: int or None}
    """
    if param.startswith("header:"):
        return {"location": "header", "path": [param[7:]], "idx": None}
    if param.startswith("h:"):
        return {"location": "header", "path": [param[2:]], "idx": None}
    if param.startswith("cookie:"):
        return {"location": "cookie", "path": [param[7:]], "idx": None}
    if param.startswith("c:"):
        return {"location": "cookie", "path": [param[2:]], "idx": None}

    m = _DUP_RE.match(param)
    if m:
        return {"location": "auto", "path": [m.group(1)], "idx": int(m.group(2))}

    if "." in param:
        path = []
        for part in param.split("."):
            path.append(int(part) if part.isdigit() else part)
        return {"location": "auto", "path": path, "idx": None}

    return {"location": "auto", "path": [param], "idx": None}


def _set_nested(obj, path: list, value):
    """Set obj[path[0]][path[1]]... = value."""
    cur = obj
    for key in path[:-1]:
        if isinstance(key, int):
            if not isinstance(cur, list) or len(cur) <= key:
                raise KeyError(f"list index {key} out of range")
            cur = cur[key]
        else:
            if key not in cur or not isinstance(cur[key], (dict, list)):
                cur[key] = {}
            cur = cur[key]

    last = path[-1]
    if isinstance(last, int):
        if not isinstance(cur, list) or len(cur) <= last:
            raise KeyError(f"list index {last} out of range")
        cur[last] = value
    else:
        cur[last] = value


def _replace_param(method, url, param_info, value, body, content_type):
    """Build (final_url, final_body, headers) with param=value."""
    method = (method or "GET").upper()
    headers = {}
    if content_type:
        headers["Content-Type"] = content_type

    loc = param_info["location"]
    path = param_info["path"]
    idx = param_info["idx"]

    # --- header ---
    if loc == "header":
        headers[path[0]] = str(value)
        return url, body, headers

    # --- cookie ---
    if loc == "cookie":
        existing = headers.get("Cookie", "")
        sep = "; " if existing else ""
        headers["Cookie"] = f"{existing}{sep}{path[0]}={value}"
        return url, body, headers

    # --- auto: query for GET, body for POST ---
    if method == "GET":
        parsed = urlparse(url)
        qs_list = parse_qsl(parsed.query, keep_blank_values=True)
        key = path[0]

        if idx is not None:
            matches = [i for i, (k, _) in enumerate(qs_list) if k == key]
            if idx < len(matches):
                qs_list[matches[idx]] = (key, str(value))
            else:
                qs_list.append((key, str(value)))
        else:
            qs_list = [(k, str(value) if k == key else v) for k, v in qs_list]
            if not any(k == key for k, _ in qs_list):
                qs_list.append((key, str(value)))

        new_query = urlencode(qs_list)
        final_url = urlunparse(parsed._replace(query=new_query))
        return final_url, body, headers

    # --- POST/PUT: body ---
    if isinstance(body, dict):
        data = jsonlib.loads(jsonlib.dumps(body))  # deep copy
        try:
            _set_nested(data, path, value)
        except KeyError:
            data[path[-1]] = value
        new_body = jsonlib.dumps(data)
        headers.setdefault("Content-Type", "application/json")
        return url, new_body, headers

    # body is string
    btype = "json" if (body or "").strip().startswith(("{", "[")) else "form"

    if btype == "json":
        try:
            data = jsonlib.loads(body)
            try:
                _set_nested(data, path, value)
            except KeyError:
                data[path[-1]] = value
            headers.setdefault("Content-Type", "application/json")
            return url, jsonlib.dumps(data), headers
        except Exception:
            pass

    # form-encoded
    pairs = parse_qsl(body or "", keep_blank_values=True)
    key = path[0]

    if idx is not None:
        matches = [i for i, (k, _) in enumerate(pairs) if k == key]
        if idx < len(matches):
            pairs[matches[idx]] = (key, str(value))
        else:
            pairs.append((key, str(value)))
    else:
        pairs = [(k, str(value) if k == key else v) for k, v in pairs]
        if not any(k == key for k, _ in pairs):
            pairs.append((key, str(value)))

    headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
    return url, urlencode(pairs), headers


# =====================================================================
# Transport class
# =====================================================================
class Transport:
    """One HTTP client, one Scope gate, one redirect policy."""

    def __init__(self, session: requests.Session = None, timeout: int = 15):
        self._session = session or requests.Session()
        self._timeout = timeout

    def send(self, method, url, param=None, value=None,
             body=None, headers=None, content_type=None,
             timeout=None):
        """Send request with param replaced.

        Returns (response, elapsed_seconds, error_string).
        error_string is None on success, or 'blocked: ...' / 'network: ...'.
        """
        method = (method or "GET").upper()
        t0 = time.monotonic()
        timeout = timeout or self._timeout

        if param is not None and value is not None:
            pinfo = _parse_param(param)
            final_url, final_body, auto_headers = _replace_param(
                method, url, pinfo, value, body, content_type
            )
        else:
            final_url, final_body = url, body
            auto_headers = {}
            if content_type:
                auto_headers["Content-Type"] = content_type

        req_headers = dict(auto_headers)
        if headers:
            req_headers.update(headers)

        return self._send_with_policy(
            method, final_url, final_body, req_headers, timeout, t0
        )

    def _send_with_policy(self, method, url, body, headers, timeout, t0):
        try:
            check_url(url, resolve_dns=True)
        except ScopeError as e:
            return None, 0.0, f"blocked: {e}"

        current_url = url
        current_method = method
        current_body = body
        current_headers = dict(headers)
        max_hops = 5
        initial_host = (urlparse(url).hostname or "").lower()

        for _hop in range(max_hops + 1):
            try:
                r = self._session.request(
                    current_method, current_url,
                    headers=current_headers, data=current_body,
                    timeout=timeout, allow_redirects=False,
                    proxies={"http": None, "https": None},
                )
            except requests.Timeout:
                return None, time.monotonic() - t0, "network: timeout"
            except Exception as e:
                return None, time.monotonic() - t0, f"network: {e}"

            if not (300 <= r.status_code < 400 and "Location" in r.headers):
                return r, time.monotonic() - t0, None

            location = r.headers["Location"]
            next_url = urljoin(current_url, location)

            try:
                check_url(next_url, resolve_dns=True)
            except ScopeError as e:
                return r, time.monotonic() - t0, f"blocked redirect: {e}"

            next_host = (urlparse(next_url).hostname or "").lower()
            next_scheme = (urlparse(next_url).scheme or "").lower()
            cur_scheme = (urlparse(current_url).scheme or "").lower()

            if cur_scheme == "https" and next_scheme == "http":
                return r, time.monotonic() - t0, (
                    f"blocked redirect: https->http downgrade "
                    f"({current_url} -> {next_url})"
                )

            if next_host != initial_host:
                for h in list(current_headers.keys()):
                    if h.lower() in SENSITIVE_HEADERS:
                        del current_headers[h]

            if r.status_code in (301, 302, 303):
                current_method = "GET"
                current_body = None

            current_url = next_url

        return None, time.monotonic() - t0, f"too many redirects ({max_hops})"


# =====================================================================
# Module-level convenience (shared default session)
# =====================================================================
_default = Transport()


def send(method, url, **kwargs):
    """Shortcut: Transport.send() with default session."""
    return _default.send(method, url, **kwargs)


# =====================================================================
# CLI self-test
# =====================================================================
if __name__ == "__main__":
    import sys

    if len(sys.argv) < 3:
        print('usage: python -m core.transport <method> <url> [param value]')
        print('example: python -m core.transport GET '
              '"http://localhost:3000/rest/products/search" q test')
        sys.exit(1)

    method = sys.argv[1]
    url = sys.argv[2]
    param = sys.argv[3] if len(sys.argv) >= 5 else None
    value = sys.argv[4] if len(sys.argv) >= 5 else None

    t = Transport()
    r, elapsed, err = t.send(method, url, param=param, value=value)

    print(f"method: {method}")
    print(f"url:    {url}")
    if param:
        print(f"param:  {param} = {value!r}")
    print()
    if err:
        print(f"ERROR: {err}")
    else:
        print(f"status: {r.status_code}")
        print(f"elapsed: {elapsed:.2f}s")
        print(f"body[:300]: {r.text[:300]!r}")