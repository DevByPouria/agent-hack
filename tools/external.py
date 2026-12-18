import shlex  # بالای فایل اضافه کن
import shutil
import re
import subprocess
from scope import check_url, check_host, ScopeError

NAME = "External Tool"
HELP = "Run external CLI security tools (sqlmap, dalfox, commix, ...)"
DESCRIPTION = "Wrapper for installed CLI tools: sqlmap, dalfox, commix, nuclei, ffuf, ..."
USAGE = """
ext sqlmap -u http://localhost:3000/rest/products/search?q=test --batch
ext dalfox url http://localhost:3000
ext commix --url http://localhost:3000
ext nuclei -u http://localhost:3000
"""
ARGUMENTS_HINT = "tool_name [args...]"
CLI_ALIASES = ["ext", "run"]
CATEGORIES = ["Input Validation Testing", "Configuration & Deployment"]

ALLOWED_TOOLS = {
    "sqlmap", "ghauri",
    "dalfox", "xsstrike", "xsser",
    "commix",
    "tplmap", "sstimap",
    "ssrfmap", "xxeinjector",
    "nuclei", "nikto",
    "ffuf", "gobuster", "dirsearch", "dirb",
    "whatweb", "wpscan", "subfinder", "httpx",
    "arjun", "paramspider",
    # NEW:
    "nosqlmap",
    "lfisuite", "liffy",
    "crlfsuite",
    "ysoserial", "ysoserial.net", "phpggc", "pickle",
}

# Flags that can write/execute on target — block them
BLOCKED_FLAGS = {
    "--os-shell", "--os-pwn", "--os-cmd",
    "--file-write", "--file-read", "--file-dest",
    "--sql-shell",
}

OUTPUT_LIMIT = 4000
TIMEOUT = 600


def parse_cli(rest: str) -> dict | None:
    try:
        parts = shlex.split(rest)
    except ValueError:
        parts = rest.split()
    if not parts:
        return None
    return {"tool": parts[0].lower(), "args": parts[1:]}


_URL_RE = re.compile(r"^https?://", re.IGNORECASE)
_HOSTNAME_ONLY_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9.\-]*[a-zA-Z0-9]$")
_IPV4_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def _looks_like_hostname(s: str) -> bool:
    """True only if s is a pure hostname/IP (no JSON, no spaces, no special chars)."""
    if s.lower() == "localhost":
        return True
    if _IPV4_RE.match(s):
        return True
    if "." in s and _HOSTNAME_ONLY_RE.match(s):
        return True
    return False


def _check_args_scope(tool_args: list) -> str | None:
    """Block any URL or pure hostname/IP outside scope."""
    for a in tool_args:
        if not a or a.startswith("-"):
            continue

        # URL form (must start with http:// or https://)
        if _URL_RE.match(a):
            try:
                check_url(a)
            except ScopeError as e:
                return str(e)
            continue

        # Only pure hostnames/IPs get checked; JSON bodies, headers,
        # paths, etc. are skipped
        if _looks_like_hostname(a):
            try:
                check_host(a)
            except ScopeError as e:
                return str(e)

    return None


def execute(args: dict) -> str:
    tool = args.get("tool", "").lower()
    tool_args = args.get("args", [])

    if not tool:
        return "error: tool name required"

    if tool not in ALLOWED_TOOLS:
        allowed = ", ".join(sorted(ALLOWED_TOOLS))
        return f"[blocked] tool not in allowlist: {tool}\nAllowed: {allowed}"

    if shutil.which(tool) is None:
        return (
            f"error: '{tool}' is not installed.\n"
            f"  SQLi:     pip install sqlmap\n"
            f"  XSS:      pip install dalfox  (or download binary)\n"
            f"  Others:   see tool docs"
        )

    for a in tool_args:
        base = a.split("=", 1)[0]
        if base in BLOCKED_FLAGS:
            return f"[blocked] flag not allowed: {base}"

    scope_err = _check_args_scope(tool_args)
    if scope_err:
        return f"[blocked] {scope_err}"

    cmd = [tool] + tool_args

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=TIMEOUT,
            errors="replace",
        )
    except subprocess.TimeoutExpired:
        return f"error: {tool} timed out after {TIMEOUT}s"
    except Exception as e:
        return f"error: {e}"

    out = (result.stdout or "").strip()
    err = (result.stderr or "").strip()

    if len(out) > OUTPUT_LIMIT:
        out = out[:OUTPUT_LIMIT] + f"... ({len(result.stdout)} chars)"

    if err:
        out += f"\n\nstderr:\n{err[:800]}"

    return out or "(no output)"


def preview(args: dict) -> str:
    tool = args.get("tool", "")
    tool_args = " ".join(args.get("args", []))
    return f"[{tool}] {tool_args}"


SCHEMA = {
    "type": "function",
    "function": {
        "name": "run_external_tool",
        "description": "Run an external CLI security tool.",
        "parameters": {
            "type": "object",
            "properties": {
                "tool": {"type": "string"},
                "args": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["tool"],
        },
    },
}