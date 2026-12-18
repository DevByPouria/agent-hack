import base64
import hashlib
from urllib.parse import quote, unquote

NAME = "Hash & Encode"
HELP = "Hash strings or encode/decode base64 and URL."
USAGE = """
crypto md5 hello
crypto sha256 hello
crypto base64 hello
crypto unbase64 aGVsbG8=
crypto url hello world
crypto unurl hello%20world
"""
ARGUMENTS_HINT = "mode text   (mode: md5|sha1|sha256|sha512|base64|unbase64|url|unurl)"

CLI_ALIASES = ["crypto", "hash"]


def _hash(method: str, text: str) -> str:
    return hashlib.new(method, text.encode("utf-8")).hexdigest()


MODES = {
    "md5": lambda x: _hash("md5", x),
    "sha1": lambda x: _hash("sha1", x),
    "sha256": lambda x: _hash("sha256", x),
    "sha512": lambda x: _hash("sha512", x),
    "base64": lambda x: base64.b64encode(x.encode("utf-8")).decode("utf-8"),
    "unbase64": lambda x: base64.b64decode(x.encode("utf-8")).decode("utf-8", errors="replace"),
    "url": lambda x: quote(x, safe=""),
    "unurl": lambda x: unquote(x),
}


def parse_cli(rest: str) -> dict | None:
    parts = rest.split(None, 1)
    if len(parts) < 2:
        return None
    return {"mode": parts[0].lower(), "input": parts[1]}


def execute(args: dict) -> str:
    mode = args.get("mode", "").lower()
    text = args.get("input", "")

    fn = MODES.get(mode)
    if fn is None:
        return f"unknown mode: {mode}. Valid: {', '.join(MODES)}"

    try:
        return fn(text)
    except Exception as e:
        return f"error: {e}"


def preview(args: dict) -> str:
    mode = args.get("mode", "")
    return f"[crypto] {mode} ..."