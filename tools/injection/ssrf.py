import shlex

NAME = "SSRF Scanner"
HELP = "Server-Side Request Forgery (10 scenarios)"
DESCRIPTION = "SSRF testing (ssrfmap, 10 presets)"
CATEGORIES = ["Input Validation Testing"]
ARGUMENTS_HINT = "-r REQFILE [flags]"
CLI_ALIASES = ["ssrf"]

PRESETS = [
    {"name": "1. Basic SSRF", "desc": "Test URL param for SSRF",
     "tool": "ssrfmap", "args": ["-r", "{reqfile}", "-p", "url"]},
    {"name": "2. Multiple params", "desc": "Test multiple param names",
     "tool": "ssrfmap", "args": ["-r", "{reqfile}", "-p", "url,uri,path,next,dest"]},
    {"name": "3. via file param", "desc": "Test file parameter",
     "tool": "ssrfmap", "args": ["-r", "{reqfile}", "-p", "file"]},
    {"name": "4. via redirect", "desc": "SSRF through redirect",
     "tool": "ssrfmap", "args": ["-r", "{reqfile}", "--redirect"]},
    {"name": "5. Blind (DNS)", "desc": "Blind SSRF with DNS callback",
     "tool": "ssrfmap", "args": ["-r", "{reqfile}", "--blind", "{callback}"]},
    {"name": "6. Gopher protocol", "desc": "Test gopher:// protocol",
     "tool": "ssrfmap", "args": ["-r", "{reqfile}", "--gopher"]},
    {"name": "7. Bypass: localhost variants", "desc": "Try 127.0.0.1, 0.0.0.0, etc.",
     "tool": "ssrfmap", "args": ["-r", "{reqfile}", "--bypass"]},
    {"name": "8. Cloud metadata", "desc": "Hit 169.254.169.254",
     "tool": "ssrfmap", "args": ["-r", "{reqfile}", "--metadata"]},
    {"name": "9. Only internal ranges", "desc": "Test internal IPs only",
     "tool": "ssrfmap", "args": ["-r", "{reqfile}", "--internal"]},
    {"name": "10. All modules", "desc": "Run all SSRF modules",
     "tool": "ssrfmap", "args": ["-r", "{reqfile}", "--all"]},
]


def parse_cli(rest):
    try: args = shlex.split(rest)
    except ValueError: args = rest.split()
    return {"args": args} if args else None

def execute(args):
    from tools import external
    return external.execute({"tool": "ssrfmap", "args": args.get("args", [])})

def preview(args):
    return f"[ssrfmap] {' '.join(args.get('args', []))}"

def interactive_run():
    from ._runner import run_presets
    run_presets(PRESETS, NAME)