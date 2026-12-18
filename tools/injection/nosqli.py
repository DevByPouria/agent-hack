import shlex

NAME = "NoSQL Injection"
HELP = "NoSQL injection testing (10 scenarios)"
DESCRIPTION = "NoSQL injection testing (nosqlmap, 10 presets)"
CATEGORIES = ["Input Validation Testing"]
ARGUMENTS_HINT = "--url URL [flags]"
CLI_ALIASES = ["nosqli"]

PRESETS = [
    {"name": "1. Basic MongoDB $ne", "desc": "Test $ne operator injection",
     "tool": "nosqlmap", "args": ["--url", "{target}", "--operator", "ne"]},
    {"name": "2. MongoDB $gt", "desc": "Test $gt operator",
     "tool": "nosqlmap", "args": ["--url", "{target}", "--operator", "gt"]},
    {"name": "3. MongoDB $regex", "desc": "Test $regex operator",
     "tool": "nosqlmap", "args": ["--url", "{target}", "--operator", "regex"]},
    {"name": "4. MongoDB $where (JS)", "desc": "Test $where JS execution",
     "tool": "nosqlmap", "args": ["--url", "{target}", "--operator", "where"]},
    {"name": "5. JSON body", "desc": "Test JSON body params",
     "tool": "nosqlmap", "args": ["--url", "{target}", "--json", "{data}"]},
    {"name": "6. URL param injection", "desc": "Test URL params with array syntax",
     "tool": "nosqlmap", "args": ["--url", "{target}", "--array"]},
    {"name": "7. With cookie", "desc": "Test cookie values",
     "tool": "nosqlmap", "args": ["--url", "{target}", "--cookie", "{cookie}"]},
    {"name": "8. Auth bypass", "desc": "Try authentication bypass",
     "tool": "nosqlmap", "args": ["--url", "{target}", "--auth-bypass"]},
    {"name": "9. CouchDB", "desc": "CouchDB specific payloads",
     "tool": "nosqlmap", "args": ["--url", "{target}", "--dbms", "couchdb"]},
    {"name": "10. Redis", "desc": "Redis specific payloads",
     "tool": "nosqlmap", "args": ["--url", "{target}", "--dbms", "redis"]},
]


def parse_cli(rest):
    try: args = shlex.split(rest)
    except ValueError: args = rest.split()
    return {"args": args} if args else None

def execute(args):
    from tools import external
    return external.execute({"tool": "nosqlmap", "args": args.get("args", [])})

def preview(args):
    return f"[nosqlmap] {' '.join(args.get('args', []))}"

def interactive_run():
    from ._runner import run_presets
    run_presets(PRESETS, NAME)