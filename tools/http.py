import json
import re

NAME = "HTTP Request"
HELP = "Send an HTTP request to a URL."
USAGE = """
http GET example.com
http POST example.com {"key":"value"}
http example.com
"""
ARGUMENTS_HINT = "METHOD URL [body]"

from scope import check_url, ScopeError
from core.request_helper import send_request

CLI_ALIASES = ["http", "h"]

KNOWN_METHODS = {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"}

INTERESTING_HEADERS = {
    "content-type",
    "content-length",
    "server",
    "x-powered-by",
    "location",
    "set-cookie",
    "x-frame-options",
    "content-security-policy",
    "strict-transport-security",
}

BODY_PREVIEW_LIMIT = 800
HEADER_VALUE_LIMIT = 150


def normalize_url(url: str) -> str:
    if "://" not in url:
        return "https://" + url
    return url


def truncate(value: str, limit: int) -> str:
    if len(value) <= limit:
        return value
    return value[:limit] + f"... ({len(value)} chars)"


def clean_body(text: str) -> str:
    text = text.strip()
    text = re.sub(r"\n{3,}", "\n\n", text)
    return text


def parse_cli(rest: str) -> dict | None:
    parts = rest.split(None, 2)
    if not parts:
        return None

    first = parts[0].upper()

    if first in KNOWN_METHODS:
        if len(parts) < 2:
            return None
        args = {"method": first, "url": parts[1]}
        if len(parts) > 2:
            args["body"] = parts[2]
        return args

    args = {"method": "GET", "url": parts[0]}
    if len(parts) > 1:
        args["body"] = " ".join(parts[1:])
    return args


def execute(args: dict) -> str:
    try:
        check_url(args["url"])
    except ScopeError as e:
        return f"[blocked] {e}"

    try:
        method = args.get("method", "GET").upper()
        url = normalize_url(args["url"])

        resp, _elapsed, request_error = send_request(
            method=method, url=url, headers=args.get("headers") or {},
            body=args.get("body"), timeout=15,
        )
        if request_error:
            return f"[blocked/request error] {request_error}"
        if resp is None:
            return "http error: request returned no response"

        all_headers = dict(resp.headers)
        shown = {}
        for k, v in all_headers.items():
            if k.lower() in INTERESTING_HEADERS:
                shown[k] = truncate(v, HEADER_VALUE_LIMIT)
        hidden_count = len(all_headers) - len(shown)

        body = clean_body(resp.text)

        result = {
            "method": method,
            "url": url,
            "final_url": resp.url,
            "status_code": resp.status_code,
            "reason": resp.reason,
            "headers": shown,
            "hidden_headers": hidden_count,
            "body_preview": truncate(body, BODY_PREVIEW_LIMIT),
        }
        return json.dumps(result, ensure_ascii=False, indent=2)

    except Exception as e:
        return f"http error: {str(e)}"


def preview(args: dict) -> str:
    method = args.get("method", "GET").upper()
    url = normalize_url(args.get("url", ""))
    return f"[http] {method} {url}"


SCHEMA = {
    "type": "function",
    "function": {
        "name": "send_http_request",
        "description": "Send an HTTP request and return status, key headers, and body preview",
        "parameters": {
            "type": "object",
            "properties": {
                "url": {"type": "string"},
                "method": {"type": "string"},
                "headers": {"type": "object"},
                "body": {"type": "string"},
            },
            "required": ["url"],
        },
    },
}