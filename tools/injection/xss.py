import shlex

NAME = "XSS Scanner"
HELP = "XSS testing with dalfox (10 scenarios)"
DESCRIPTION = "Reflected/Stored/DOM XSS testing (dalfox, 10 presets)"
CATEGORIES = ["Input Validation Testing", "Client-side Testing"]
ARGUMENTS_HINT = "url [flags]"
CLI_ALIASES = ["xss"]

PRESETS = [
    {"name": "1. Basic URL scan",
     "desc": "Quick XSS scan on a URL with a parameter",
     "tool": "dalfox",
     "args": ["url", "{target}"]},

    {"name": "2. Deep scan",
     "desc": "Deeper scan with --deepscan",
     "tool": "dalfox",
     "args": ["url", "{target}", "--deepscan"]},

    {"name": "3. DOM XSS scan",
     "desc": "DOM-based XSS via --mining-dom",
     "tool": "dalfox",
     "args": ["url", "{target}", "--mining-dom"]},

    {"name": "4. With cookie",
     "desc": "Include session cookie",
     "tool": "dalfox",
     "args": ["url", "{target}", "--cookie", "{cookie}"]},

    {"name": "5. Custom header",
     "desc": "Add a custom header (e.g. X-Forwarded-For)",
     "tool": "dalfox",
     "args": ["url", "{target}", "--header", "{header}"]},

    {"name": "6. POST form",
     "desc": "Test form-encoded POST body",
     "tool": "dalfox",
     "args": ["url", "{target}", "--method", "POST", "--data", "{data}"]},

    {"name": "7. JSON POST",
     "desc": "Test JSON POST body",
     "tool": "dalfox",
     "args": ["url", "{target}", "--method", "POST", "--data", "{data}",
              "--header", "Content-Type: application/json"]},

    {"name": "8. Blind XSS callback",
     "desc": "Blind XSS with out-of-band callback URL",
     "tool": "dalfox",
     "args": ["url", "{target}", "--blind", "{callback}"]},

    {"name": "9. Skip BAV (faster)",
     "desc": "Skip Basic Attack Verification (faster)",
     "tool": "dalfox",
     "args": ["url", "{target}", "--skip-bav"]},

    {"name": "10. Only custom payload",
     "desc": "Only test custom payloads from file",
     "tool": "dalfox",
     "args": ["url", "{target}", "--custom-payload", "{payload_file}"]},
]


def parse_cli(rest):
    try:
        args = shlex.split(rest)
    except ValueError:
        args = rest.split()
    if not args:
        return None
    return {"args": args}


def execute(args):
    from tools import external
    return external.execute({"tool": "dalfox", "args": args.get("args", [])})


def preview(args):
    return f"[dalfox] {' '.join(args.get('args', []))}"


def interactive_run():
    from ._runner import run_presets
    run_presets(PRESETS, NAME)