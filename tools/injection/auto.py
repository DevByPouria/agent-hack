import shlex
import questionary

NAME = "Auto Injection Scan"
HELP = "Full auto-scan (context + payload + tamper + oracle) on all params"
DESCRIPTION = "Auto-scan a URL: detect context, generate payloads, apply tampers, confirm with oracles"
CATEGORIES = ["Input Validation Testing"]
ARGUMENTS_HINT = "<url>"
CLI_ALIASES = ["auto", "scan"]


def parse_cli(rest: str) -> dict | None:
    try:
        args = shlex.split(rest)
    except ValueError:
        args = rest.split()
    if not args:
        return None
    return {"url": args[0]}


def execute(args: dict) -> str:
    from scope import check_url, ScopeError
    from core.auto_scan import scan_url, print_results

    url = args.get("url", "").strip()
    if not url:
        return "error: URL is required"

    method = args.get("method", "GET").upper()
    body = args.get("body")
    content_type = args.get("content_type")

    try:
        check_url(url)
    except ScopeError as e:
        return f"[blocked] {e}"

    results = scan_url(url, method=method, body=body,
                       content_type=content_type)
    print_results(results)

    confirmed = sum(1 for r in results if r.get("confirmed"))
    return f"\n{confirmed}/{len(results)} parameters confirmed vulnerable."


def preview(args: dict) -> str:
    method = args.get("method", "GET").upper()
    url = args.get("url", "")
    return f"[auto-scan] {method} {url}"


def interactive_run():
    # 1. Ask URL
    url = questionary.text(
        "Target URL:",
        default="http://localhost:3000/rest/products/search?q=test",
    ).ask()
    if not url:
        return

    # 2. Ask method
    method = questionary.select(
        "HTTP method:",
        choices=["GET", "POST"],
        default="GET",
    ).ask()
    if method is None:
        return

    body = None
    content_type = None

    # 3. If POST, ask body + content type
    if method == "POST":
        body = questionary.text(
            "POST body (JSON or form-encoded):",
            default='{"email":"test@test.com","password":"test"}',
        ).ask()
        if body is None:
            return

        content_type = questionary.select(
            "Content-Type:",
            choices=[
                "application/json",
                "application/x-www-form-urlencoded",
                "text/plain",
            ],
            default="application/json",
        ).ask()
        if content_type is None:
            return

    args = {
        "url": url.strip(),
        "method": method,
        "body": body,
        "content_type": content_type,
    }
    print("\n" + preview(args))
    print(execute(args))