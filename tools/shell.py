import subprocess

NAME = "Shell Command"
HELP = "Run a Windows shell command."
USAGE = """
shell ping google.com -n 2
shell dir
shell ipconfig
"""
ARGUMENTS_HINT = "command to run"

from scope import check_shell, ScopeError

CLI_ALIASES = ["shell", "sh"]


def parse_cli(rest: str) -> dict | None:
    if not rest.strip():
        return None
    return {"command": rest.strip()}


def execute(args: dict) -> str:
    command = args.get("command", "")

    try:
        check_shell(command)
    except ScopeError as e:
        return f"[blocked] {e}"

    try:
        result = subprocess.run(
            command, shell=True, capture_output=True, text=True, timeout=15
        )
        return f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
    except Exception as e:
        return f"error: {str(e)}"


def preview(args: dict) -> str:
    return f"[shell] {args.get('command')}"


SCHEMA = {
    "type": "function",
    "function": {
        "name": "run_shell_command",
        "description": "Run a Windows shell command",
        "parameters": {
            "type": "object",
            "properties": {
                "command": {"type": "string", "description": "command to run"}
            },
            "required": ["command"],
        },
    },
}