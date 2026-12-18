"""
Context Detector — determines WHERE an input is interpreted.

Supports GET (query params) and POST (JSON / form / raw body).
"""

import re
from difflib import SequenceMatcher

from .request_helper import build_request, send_request


PROBE = "xq7z9k"

SQL_ERROR_PATTERNS = [
    r"sql syntax", r"sqlite_error", r"mysql_fetch", r"mysqli_",
    r"pg_query", r"ora-\d{5}", r"microsoft ole db",
    r"unclosed quotation mark", r"syntax error at or near",
    r"sqlstate\[", r"invalid query", r"sql command not properly ended",
    r"quoted string not properly terminated", r"unknown column",
    r"you have an error in your sql",
]
SQL_ERROR_RE = re.compile("|".join(SQL_ERROR_PATTERNS), re.IGNORECASE)

PATTERNS = {
    "html_attr_double": re.compile(r'=\s*"' + PROBE + r'"'),
    "html_attr_single": re.compile(r"=\s*'" + PROBE + r"'"),
    "js_string": re.compile(r"['\"]" + PROBE + r"['\"]"),
    "ssti_jinja": re.compile(r"\{\{[^}]*" + PROBE + r"[^}]*\}\}"),
    "ssti_smarty": re.compile(r"\{[^{]*" + PROBE + r"[^}]*\}"),
}


def detect_param_context(url: str, param: str, base_value: str = "1",
                         method: str = "GET", body=None,
                         content_type: str = None) -> dict:
    """Detect the context for a single parameter. GET or POST."""
    result = {"param": param, "context": "unknown",
              "confidence": 0.0, "evidence": ""}

    # --- 1. SQL error on quote injection (FIRST!) ---
    final_url, final_body, headers = build_request(
        method, url, param, base_value + "'", body, content_type
    )
    quote_resp, _, quote_err = send_request(method, final_url, final_body, headers)
    if quote_err:
        result["evidence"] = quote_err
        return result
    if quote_resp is None:
        result["evidence"] = "request failed"
        return result
    if quote_resp is not None:
        body_text = quote_resp.text or ""
        if SQL_ERROR_RE.search(body_text):
            result["context"] = "sql_string"
            result["confidence"] = 0.95
            result["evidence"] = "SQL error triggered by quote"
            return result

    # --- 2. Baseline with probe ---
    final_url, final_body, headers = build_request(
        method, url, param, PROBE, body, content_type
    )
    resp, _, send_err = send_request(method, final_url, final_body, headers)
    if send_err:
        result["evidence"] = send_err
        return result
    if resp is None:
        result["evidence"] = "request failed"
        return result

    body_text = resp.text or ""

    # --- 3. Reflection test ---
    if PROBE in body_text:
        for ctx_name, pattern in PATTERNS.items():
            if pattern.search(body_text):
                result["context"] = ctx_name
                result["confidence"] = 0.9
                result["evidence"] = f"probe matches {ctx_name} pattern"
                return result
        result["context"] = "html_body"
        result["confidence"] = 0.8
        result["evidence"] = "probe reflected in HTML body"
        return result

    # --- 4. Numeric SQL test ---
    if base_value.isdigit():
        final_url, final_body, headers = build_request(
            method, url, param, f"{base_value} AND 1=1", body, content_type
        )
        num_resp, _, send_err = send_request(method, final_url, final_body, headers)
        if send_err:
            result["evidence"] = send_err
            return result
        if num_resp is None:
            result["evidence"] = "request failed"
            return result
        if num_resp.status_code != resp.status_code:
            result["context"] = "sql_numeric"
            result["confidence"] = 0.7
            result["evidence"] = "status code changed with AND 1=1"
            return result

    # --- 5. Response-diff fallback: plain vs quoted ---
    final_url, final_body, headers = build_request(
        method, url, param, base_value, body, content_type
    )
    plain_resp, _, send_err = send_request(method, final_url, final_body, headers)
    if send_err:
        result["evidence"] = send_err
        return result
    if plain_resp is None:
        result["evidence"] = "request failed"
        return result

    if plain_resp is not None and quote_resp is not None:
        if plain_resp.status_code != quote_resp.status_code:
            result["context"] = "sql_string"
            result["confidence"] = 0.7
            result["evidence"] = (
                f"quote changes status: {plain_resp.status_code}"
                f" → {quote_resp.status_code}"
            )
            return result
        sim = SequenceMatcher(
            None, plain_resp.text or "", quote_resp.text or ""
        ).ratio()
        if sim < 0.95:
            result["context"] = "sql_string"
            result["confidence"] = 0.6
            result["evidence"] = f"quote changes response (similarity={sim:.2f})"
            return result

    result["evidence"] = "probe not reflected and no SQL error"
    return result


def detect_url(url: str, method: str = "GET", body=None,
               content_type: str = None) -> list:
    """Detect context for all params (GET or POST)."""
    from .request_helper import extract_params
    params = extract_params(url, method, body, content_type)
    if not params:
        return []
    results = []
    for p in params:
        results.append(detect_param_context(
            url, p, method=method, body=body, content_type=content_type
        ))
    return results


# ---------- CLI -----------------------------------------------------
if __name__ == "__main__":
    import sys
    import json as _json

    if len(sys.argv) < 2:
        print("usage: python -m core.context_detector <url> [param] "
              "[--method POST --body '...' --content-type ...]")
        print('example (GET):  python -m core.context_detector '
              '"http://localhost:3000/rest/products/search?q=test" q')
        print('example (POST): python -m core.context_detector '
              '"http://localhost:3000/rest/user/login" email '
              '--method POST --body \'{"email":"test@test.com","password":"test"}\' '
              '--content-type application/json')
        sys.exit(1)

    args = sys.argv[1:]
    target = args[0]

    param = None
    method = "GET"
    body = None
    content_type = None

    i = 1
    while i < len(args):
        a = args[i]
        if a == "--method":
            method = args[i + 1]; i += 2
        elif a == "--body":
            body = args[i + 1]; i += 2
        elif a == "--content-type":
            content_type = args[i + 1]; i += 2
        elif not a.startswith("--") and param is None:
            param = a; i += 1
        else:
            i += 1

    print(f"Analyzing: {target}")
    print(f"Method: {method}  |  body: {body!r}\n")

    if param:
        results = [detect_param_context(target, param,
                                        method=method, body=body,
                                        content_type=content_type)]
    else:
        results = detect_url(target, method, body, content_type)

    if not results:
        print("No parameters found.")
    for r in results:
        print(f"  {r['param']:20s}  {r['context']:18s}  "
              f"({r['confidence']:.0%})  {r['evidence']}")