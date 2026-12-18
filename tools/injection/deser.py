import shlex

NAME = "Deserialization"
HELP = "Insecure deserialization (10 scenarios)"
DESCRIPTION = "Deserialization testing (ysoserial/phpggc, 10 presets)"
CATEGORIES = ["Input Validation Testing"]
ARGUMENTS_HINT = "--url URL [flags]"
CLI_ALIASES = ["deser"]

PRESETS = [
    {"name": "1. Java (ysoserial)", "desc": "Generate Java payload",
     "tool": "ysoserial", "args": ["CommonsCollections1", "{command}"]},
    {"name": "2. Java CommonsCollections", "desc": "Java CC gadget",
     "tool": "ysoserial", "args": ["CommonsCollections5", "{command}"]},
    {"name": "3. Java Spring", "desc": "Java Spring gadget",
     "tool": "ysoserial", "args": ["Spring1", "{command}"]},
    {"name": "4. Java Groovy", "desc": "Java Groovy gadget",
     "tool": "ysoserial", "args": ["Groovy1", "{command}"]},
    {"name": "5. PHP (phpggc)", "desc": "Generate PHP payload",
     "tool": "phpggc", "args": ["Laravel/RCE1", "{command}"]},
    {"name": "6. PHP Monolog", "desc": "PHP Monolog gadget",
     "tool": "phpggc", "args": ["Monolog/RCE1", "{command}"]},
    {"name": "7. PHP Guzzle", "desc": "PHP Guzzle gadget",
     "tool": "phpggc", "args": ["Guzzle/FW1", "{command}"]},
    {"name": "8. PHP Symfony", "desc": "PHP Symfony gadget",
     "tool": "phpggc", "args": ["Symfony/RCE8", "{command}"]},
    {"name": "9. Python pickle", "desc": "Python pickle payload",
     "tool": "pickle", "args": ["--command", "{command}"]},
    {"name": "10. .NET (ysoserial.net)", "desc": ".NET gadget chain",
     "tool": "ysoserial.net", "args": ["-g", "TypeConfuseDelegate", "-c", "{command}"]},
]


def parse_cli(rest):
    try: args = shlex.split(rest)
    except ValueError: args = rest.split()
    return {"args": args} if args else None

def execute(args):
    from tools import external
    return external.execute({"tool": "ysoserial", "args": args.get("args", [])})

def preview(args):
    return f"[deser] {' '.join(args.get('args', []))}"

def interactive_run():
    from ._runner import run_presets
    run_presets(PRESETS, NAME)