import shlex

NAME = "CRLF Injection"
HELP = "CRLF / HTTP header injection (10 scenarios)"
DESCRIPTION = "CRLF injection testing (crlfsuite, 10 presets)"
CATEGORIES = ["Input Validation Testing"]
ARGUMENTS_HINT = "--url URL [flags]"
CLI_ALIASES = ["crlf"]

PRESETS = [
    {"name": "1. Basic CRLF in query", "desc": "Test %0d%0a in query param",
     "tool": "crlfsuite", "args": ["--url", "{target}"]},
    {"name": "2. CRLF in path", "desc": "Test CRLF in URL path",
     "tool": "crlfsuite", "args": ["--url", "{target}", "--path"]},
    {"name": "3. CRLF in cookie", "desc": "Test CRLF in cookie value",
     "tool": "crlfsuite", "args": ["--url", "{target}", "--cookie", "{cookie}"]},
    {"name": "4. CRLF in header", "desc": "Test CRLF in custom header",
     "tool": "crlfsuite", "args": ["--url", "{target}", "--header", "{header}"]},
    {"name": "5. Response splitting", "desc": "Try HTTP response splitting",
     "tool": "crlfsuite", "args": ["--url", "{target}", "--response-split"]},
    {"name": "6. Set-Cookie injection", "desc": "Try Set-Cookie injection",
     "tool": "crlfsuite", "args": ["--url", "{target}", "--set-cookie"]},
    {"name": "7. Location header", "desc": "Try Location header injection",
     "tool": "crlfsuite", "args": ["--url", "{target}", "--location"]},
    {"name": "8. URL encoded %0d%0a", "desc": "Test URL-encoded variant",
     "tool": "crlfsuite", "args": ["--url", "{target}", "--encoded"]},
    {"name": "9. Double encoded", "desc": "Test double-encoded variant",
     "tool": "crlfsuite", "args": ["--url", "{target}", "--double-encoded"]},
    {"name": "10. POST form", "desc": "Test POST form body",
     "tool": "crlfsuite", "args": ["--url", "{target}", "--data", "{data}"]},
]


def parse_cli(rest):
    try: args = shlex.split(rest)
    except ValueError: args = rest.split()
    return {"args": args} if args else None

def execute(args):
    from tools import external
    return external.execute({"tool": "crlfsuite", "args": args.get("args", [])})

def preview(args):
    return f"[crlfsuite] {' '.join(args.get('args', []))}"

def interactive_run():
    from ._runner import run_presets
    run_presets(PRESETS, NAME)