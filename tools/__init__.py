# Injection tools (in main menu)
from .injection import (
    sqli, xss, cmdinj, ssti, xxe, ssrf,
    lfi, nosqli, crlf, deser,
    auto,               # ← این خط اضافه شود

)

# Internal helpers (not in menu — used by injection tools)
from . import http, external, shell, crypto

ALL_TOOLS = [
    auto,               # ← در بالای لیست — بیشترین کاربرد
    sqli, xss, cmdinj, ssti, xxe, ssrf,
    lfi, nosqli, crlf, deser,
]

HELPER_TOOLS = [http, external, shell, crypto]

# For Command Mode (aliases work for all)
DISPATCH_BY_ALIAS = {}
for tool in ALL_TOOLS + HELPER_TOOLS:
    for alias in getattr(tool, "CLI_ALIASES", []):
        DISPATCH_BY_ALIAS[alias] = tool

# For main menu
DISPATCH_BY_NAME = {t.NAME: t for t in ALL_TOOLS}


def try_direct_command(text: str):
    """If text starts with a CLI alias, parse it and return (tool, args)."""
    text = text.strip()
    if not text:
        return None

    idx = 0
    while idx < len(text) and not text[idx].isspace():
        idx += 1
    alias = text[:idx].lower()
    rest = text[idx:].strip()

    tool = DISPATCH_BY_ALIAS.get(alias)
    if tool is None:
        return None

    args = tool.parse_cli(rest)
    if args is None:
        return None
    return (tool, args)


def show_help(name: str = None) -> str:
    if not name:
        lines = ["Injection tools:", ""]
        for tool in ALL_TOOLS:
            aliases = ", ".join(getattr(tool, "CLI_ALIASES", []))
            lines.append(f"  {tool.NAME}  (aliases: {aliases})")
            lines.append(f"      {getattr(tool, 'DESCRIPTION', tool.HELP)}")
            lines.append("")
        lines.append("Helpers (Command Mode only):")
        for tool in HELPER_TOOLS:
            aliases = ", ".join(getattr(tool, "CLI_ALIASES", []))
            lines.append(f"  {tool.NAME}  (aliases: {aliases})")
        lines.append("")
        lines.append("Tip: 'help <alias>' shows detailed usage.")
        return "\n".join(lines)

    key = name.strip().lower()
    tool = DISPATCH_BY_ALIAS.get(key)
    if tool is None:
        for t in ALL_TOOLS + HELPER_TOOLS:
            if t.NAME.lower() == key:
                tool = t
                break
    if tool is None:
        return f"No tool found for '{name}'. Try 'help' to see all tools."

    aliases = ", ".join(getattr(tool, "CLI_ALIASES", []))
    lines = [
        tool.NAME,
        f"  aliases: {aliases}",
        f"  {getattr(tool, 'DESCRIPTION', tool.HELP)}",
        "",
        "  Usage:",
    ]
    for line in getattr(tool, "USAGE", "").strip().splitlines():
        lines.append(f"    {line.strip()}")
    return "\n".join(lines)