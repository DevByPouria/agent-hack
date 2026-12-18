import shlex

NAME = "Command Injection"
HELP = "OS command injection testing with commix (10 scenarios)"
DESCRIPTION = "Command injection detection (commix, 10 presets)"
CATEGORIES = ["Input Validation Testing"]
ARGUMENTS_HINT = "--url URL [flags]"
CLI_ALIASES = ["cmdinj"]

PRESETS = [
    {"name": "1. Basic GET",
     "desc": "Test a URL for command injection",
     "tool": "commix",
     "args": ["--url", "{target}", "--batch"]},

    {"name": "2. POST form",
     "desc": "Test form-encoded POST body",
     "tool": "commix",
     "args": ["--url", "{target}", "--data", "{data}", "--batch"]},

    {"name": "3. With cookie",
     "desc": "Include session cookie",
     "tool": "commix",
     "args": ["--url", "{target}", "--cookie", "{cookie}", "--batch"]},

    {"name": "4. Custom header",
     "desc": "Add custom header",
     "tool": "commix",
     "args": ["--url", "{target}", "--headers", "{header}", "--batch"]},

    {"name": "5. Level 2 (deeper)",
     "desc": "Deeper scan (level 2)",
     "tool": "commix",
     "args": ["--url", "{target}", "--level", "2", "--batch"]},

    {"name": "6. Level 3 (deepest)",
     "desc": "Deepest scan (level 3)",
     "tool": "commix",
     "args": ["--url", "{target}", "--level", "3", "--batch"]},

    {"name": "7. Time-based only",
     "desc": "Time-based technique only",
     "tool": "commix",
     "args": ["--url", "{target}", "--technique=T", "--batch"]},

    {"name": "8. OS=Linux hint",
     "desc": "Tell commix the target is Linux",
     "tool": "commix",
     "args": ["--url", "{target}", "--os=L", "--batch"]},

    {"name": "9. OS=Windows hint",
     "desc": "Tell commix the target is Windows",
     "tool": "commix",
     "args": ["--url", "{target}", "--os=W", "--batch"]},

    {"name": "10. Full (all techniques)",
     "desc": "All techniques + all tests",
     "tool": "commix",
     "args": ["--url", "{target}", "--all", "--batch"]},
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
    return external.execute({"tool": "commix", "args": args.get("args", [])})


def preview(args):
    return f"[commix] {' '.join(args.get('args', []))}"


def interactive_run():
    from ._runner import run_presets
    run_presets(PRESETS, NAME)