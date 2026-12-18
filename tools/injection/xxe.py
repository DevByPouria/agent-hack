import shlex

NAME = "XXE Scanner"
HELP = "XML External Entity testing (10 scenarios)"
DESCRIPTION = "XXE testing (xxeinjector, 10 presets)"
CATEGORIES = ["Input Validation Testing"]
ARGUMENTS_HINT = "--url URL [flags]"
CLI_ALIASES = ["xxe"]

PRESETS = [
    {"name": "1. Basic file read", "desc": "Read /etc/passwd",
     "tool": "xxeinjector", "args": ["--url", "{target}", "--file", "/etc/passwd"]},
    {"name": "2. Windows file read", "desc": "Read win.ini",
     "tool": "xxeinjector", "args": ["--url", "{target}", "--file", "C:/Windows/win.ini"]},
    {"name": "3. PHP filter", "desc": "Use php://filter wrapper",
     "tool": "xxeinjector", "args": ["--url", "{target}", "--phpfilter"]},
    {"name": "4. SSRF via XXE", "desc": "SSRF through XXE",
     "tool": "xxeinjector", "args": ["--url", "{target}", "--ssrf", "{callback}"]},
    {"name": "5. Blind XXE", "desc": "Blind XXE with OOB",
     "tool": "xxeinjector", "args": ["--url", "{target}", "--oob", "{callback}"]},
    {"name": "6. POST form", "desc": "XXE in POST body",
     "tool": "xxeinjector", "args": ["--url", "{target}", "--data", "{data}"]},
    {"name": "7. With cookie", "desc": "Include cookie",
     "tool": "xxeinjector", "args": ["--url", "{target}", "--cookie", "{cookie}"]},
    {"name": "8. XInclude attack", "desc": "XInclude variant",
     "tool": "xxeinjector", "args": ["--url", "{target}", "--xinclude"]},
    {"name": "9. SVG image XXE", "desc": "XXE in SVG file",
     "tool": "xxeinjector", "args": ["--url", "{target}", "--svg"]},
    {"name": "10. Gopher protocol", "desc": "Use gopher protocol",
     "tool": "xxeinjector", "args": ["--url", "{target}", "--gopher"]},
]


def parse_cli(rest):
    try: args = shlex.split(rest)
    except ValueError: args = rest.split()
    return {"args": args} if args else None

def execute(args):
    from tools import external
    return external.execute({"tool": "xxeinjector", "args": args.get("args", [])})

def preview(args):
    return f"[xxeinjector] {' '.join(args.get('args', []))}"

def interactive_run():
    from ._runner import run_presets
    run_presets(PRESETS, NAME)