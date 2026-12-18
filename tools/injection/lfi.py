import shlex

NAME = "LFI/RFI Scanner"
HELP = "Local/Remote File Inclusion (10 scenarios)"
DESCRIPTION = "LFI/RFI testing (10 scenarios)"
CATEGORIES = ["Input Validation Testing"]
ARGUMENTS_HINT = "--url URL [flags]"
CLI_ALIASES = ["lfi"]

PRESETS = [
    {"name": "1. Basic etc/passwd", "desc": "Read /etc/passwd via traversal",
     "tool": "lfisuite", "args": ["--url", "{target}"]},
    {"name": "2. PHP filter base64", "desc": "php://filter/convert.base64-encode",
     "tool": "lfisuite", "args": ["--url", "{target}", "--phpfilter"]},
    {"name": "3. PHP input wrapper", "desc": "php://input",
     "tool": "lfisuite", "args": ["--url", "{target}", "--phpinput"]},
    {"name": "4. /proc/self/environ", "desc": "Log poisoning via environ",
     "tool": "lfisuite", "args": ["--url", "{target}", "--environ"]},
    {"name": "5. Log poisoning", "desc": "Poison access log via User-Agent",
     "tool": "lfisuite", "args": ["--url", "{target}", "--logpoison"]},
    {"name": "6. Windows win.ini", "desc": "Windows LFI target",
     "tool": "lfisuite", "args": ["--url", "{target}", "--win"]},
    {"name": "7. Null byte injection", "desc": "Try %00 null byte bypass",
     "tool": "lfisuite", "args": ["--url", "{target}", "--nullbyte"]},
    {"name": "8. Double URL encode", "desc": "Try %252e%252e%252f",
     "tool": "lfisuite", "args": ["--url", "{target}", "--double-encode"]},
    {"name": "9. Remote file include", "desc": "RFI with remote URL",
     "tool": "lfisuite", "args": ["--url", "{target}", "--rfi", "{callback}"]},
    {"name": "10. Deep scan", "desc": "More payloads (slower)",
     "tool": "lfisuite", "args": ["--url", "{target}", "--deep"]},
]


def parse_cli(rest):
    try: args = shlex.split(rest)
    except ValueError: args = rest.split()
    return {"args": args} if args else None

def execute(args):
    from tools import external
    return external.execute({"tool": "lfisuite", "args": args.get("args", [])})

def preview(args):
    return f"[lfisuite] {' '.join(args.get('args', []))}"

def interactive_run():
    from ._runner import run_presets
    run_presets(PRESETS, NAME)