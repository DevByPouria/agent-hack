import shlex

NAME = "SSTI Scanner"
HELP = "Server-Side Template Injection (10 scenarios)"
DESCRIPTION = "SSTI testing (tplmap/sstimap, 10 presets)"
CATEGORIES = ["Input Validation Testing"]
ARGUMENTS_HINT = "-u URL [flags]"
CLI_ALIASES = ["ssti"]

PRESETS = [
    {"name": "1. Basic tplmap", "desc": "Generic SSTI detection",
     "tool": "tplmap", "args": ["-u", "{target}"]},
    {"name": "2. Jinja2 (Python)", "desc": "Force Jinja2 engine",
     "tool": "tplmap", "args": ["-u", "{target}", "--engine", "Jinja2"]},
    {"name": "3. Twig (PHP)", "desc": "Force Twig engine",
     "tool": "tplmap", "args": ["-u", "{target}", "--engine", "Twig"]},
    {"name": "4. Freemarker (Java)", "desc": "Force Freemarker engine",
     "tool": "tplmap", "args": ["-u", "{target}", "--engine", "Freemarker"]},
    {"name": "5. Smarty (PHP)", "desc": "Force Smarty engine",
     "tool": "tplmap", "args": ["-u", "{target}", "--engine", "Smarty"]},
    {"name": "6. POST form", "desc": "Test POST body",
     "tool": "tplmap", "args": ["-u", "{target}", "-d", "{data}"]},
    {"name": "7. With cookie", "desc": "Include cookie",
     "tool": "tplmap", "args": ["-u", "{target}", "-c", "{cookie}"]},
    {"name": "8. sstimap basic", "desc": "Alternative tool sstimap",
     "tool": "sstimap", "args": ["-u", "{target}"]},
    {"name": "9. sstimap POST", "desc": "sstimap with POST data",
     "tool": "sstimap", "args": ["-u", "{target}", "-d", "{data}"]},
    {"name": "10. OS shell via SSTI", "desc": "Try to get OS shell (dangerous)",
     "tool": "tplmap", "args": ["-u", "{target}", "--os-shell"]},
]


def parse_cli(rest):
    try: args = shlex.split(rest)
    except ValueError: args = rest.split()
    return {"args": args} if args else None

def execute(args):
    from tools import external
    return external.execute({"tool": "tplmap", "args": args.get("args", [])})

def preview(args):
    return f"[tplmap] {' '.join(args.get('args', []))}"

def interactive_run():
    from ._runner import run_presets
    run_presets(PRESETS, NAME)