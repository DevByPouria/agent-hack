import questionary
from config import ALLOWED_HOSTS
from tools import (
    ALL_TOOLS,
    DISPATCH_BY_NAME,
    try_direct_command,
    show_help,
)

BANNER = r"""
[ SYSTEM BOOT SEQUENCE ]

██╗   ██╗███████╗███╗   ██╗ ██████╗ ███████╗██╗██╗  ██╗
██║   ██║██╔════╝████╗  ██║██╔═══██╗██╔════╝██║╚██╗██╔╝
██║   ██║█████╗  ██╔██╗ ██║██║   ██║███████╗██║ ╚███╔╝
╚██╗ ██╔╝██╔══╝  ██║╚██╗██║██║   ██║╚════██║██║ ██╔██╗
 ╚████╔╝ ███████╗██║ ╚████║╚██████╔╝███████║██║██╔╝ ██╗
POURIA TOOLS v1.0 — Injection Edition
       > VENOSIX CORE ACTIVATED
       > SECURITY MODULE LOADED
       > CONNECTION ESTABLISHED
       > READY FOR EXECUTION

[ END OF BOOT SEQUENCE ]
"""

def run_tool_interactive(tool) -> None:
    if hasattr(tool, "interactive_run"):
        tool.interactive_run()
        return

    hint = getattr(tool, "ARGUMENTS_HINT", "arguments")
    raw = questionary.text(f"{tool.NAME} - {hint}:").ask()
    if not raw:
        return

    args = tool.parse_cli(raw.strip())
    if args is None:
        print("invalid input")
        return

    print("\n" + tool.preview(args))
    print(tool.execute(args))


def run_command_mode() -> None:
    raw = questionary.text("Command:").ask()
    if not raw:
        return

    stripped = raw.strip()
    lower = stripped.lower()

    if lower == "help" or lower.startswith("help "):
        parts = stripped.split(None, 1)
        name = parts[1] if len(parts) > 1 else None
        print()
        print(show_help(name))
        return

    direct = try_direct_command(stripped)
    if direct is None:
        first = stripped.split()[0] if stripped.split() else ""
        print(f"unknown command: {first}")
        print("Type 'help' to see available tools.")
        return

    tool, args = direct
    print("\n" + tool.preview(args))
    print(tool.execute(args))


def run_help() -> None:
    name = questionary.text("Tool name or alias (leave empty for all):").ask()
    print()
    print(show_help(name or None))


def main() -> None:
    print(BANNER)
    print("Allowed hosts (enforced in code):")
    for h in ALLOWED_HOSTS:
        print(f"  - {h}")
    print()

    while True:
        choices = []
        for tool in ALL_TOOLS:
            desc = getattr(tool, "DESCRIPTION", getattr(tool, "HELP", ""))
            choices.append(f"{tool.NAME}  —  {desc}")
        choices += ["Command mode", "Help", "Exit"]

        try:
            choice = questionary.select(
                "Select injection type (arrows + enter):",
                choices=choices,
            ).ask()
        except KeyboardInterrupt:
            print("\nbye")
            break

        if choice is None or choice == "Exit":
            print("bye")
            break

        try:
            if choice == "Help":
                run_help()
            elif choice == "Command mode":
                run_command_mode()
            else:
                idx = choices.index(choice)
                if idx < len(ALL_TOOLS):
                    run_tool_interactive(ALL_TOOLS[idx])
        except KeyboardInterrupt:
            print("\n(cancelled)")
        except Exception as e:
            print(f"error: {e}")

        print()


if __name__ == "__main__":
    main()