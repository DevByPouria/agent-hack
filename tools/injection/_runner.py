import re
import questionary
from scope import check_url, ScopeError

# Only lowercase identifiers as placeholders: {target}, {data}, {cookie}
# JSON braces like {"email":"..."} won't match (they start with a quote)
_PLACEHOLDER_RE = re.compile(r"\{([a-z_][a-z0-9_]*)\}")


def _check_all_hardcoded_urls(args_list):
    for a in args_list:
        if a.startswith("http://") or a.startswith("https://"):
            try:
                check_url(a)
            except ScopeError as e:
                return str(e)
    return None


def _format_arg(arg, values):
    """Safe replacement — avoids .format() choking on JSON braces."""
    for key, val in values.items():
        arg = arg.replace("{" + key + "}", str(val))
    return arg


def run_presets(presets, module_name):
    choices = [f"{p['name']}  —  {p['desc']}" for p in presets] + ["Back"]

    choice = questionary.select(
        f"Select {module_name} scenario:",
        choices=choices,
    ).ask()

    if choice is None or choice == "Back":
        return

    idx = choices.index(choice)
    preset = presets[idx]
    args_list = list(preset["args"])

    needs_target = any("{target}" in a for a in args_list)
    values = {}

    if needs_target:
        target = questionary.text("Target URL (full URL, incl. path/query):").ask()
        if not target:
            return
        target = target.strip()
        try:
            check_url(target)
        except ScopeError as e:
            print(f"[blocked] {e}")
            return
        values["target"] = target
    else:
        err = _check_all_hardcoded_urls(args_list)
        if err:
            print(f"[blocked] {err}")
            return

    # Only lowercase identifiers are treated as placeholders
    needed = set()
    for a in args_list:
        for m in _PLACEHOLDER_RE.finditer(a):
            field = m.group(1)
            if field != "target" and field not in values:
                needed.add(field)

    for field in sorted(needed):
        val = questionary.text(f"{field}:").ask()
        if val is None:
            return
        values[field] = val

    tool = preset["tool"]
    args = [_format_arg(a, values) for a in args_list]

    from tools import external
    parsed = {"tool": tool, "args": args}
    print(f"\n[{tool}] {' '.join(args)}")
    print(external.execute(parsed))