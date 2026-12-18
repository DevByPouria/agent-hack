"""
Auto Scan — run the full injection pipeline on every param of a target.
Supports GET (query) and POST (JSON / form / raw body).
"""

from .payload_engine import analyze_and_confirm
from .request_helper import extract_params


def scan_url(url: str, method: str = "GET", body=None,
             content_type: str = None) -> list:
    """Run analyze_and_confirm on every param of the URL/body."""
    params = extract_params(url, method, body, content_type)

    if not params:
        return [{
            "param": "(none)",
            "context": "n/a",
            "context_confidence": 0.0,
            "confirmed": False,
            "evidence": "no parameters found",
            "tried": 0,
            "elapsed": 0.0,
        }]

    results = []
    for p in params:
        print(f"\n>>> analyzing param: {p}")
        r = analyze_and_confirm(url, p,
                                method=method, body=body,
                                content_type=content_type)
        results.append(r)
    return results


def print_results(results: list) -> None:
    print("\n" + "=" * 60)
    print("SCAN SUMMARY")
    print("=" * 60)

    confirmed = 0
    for r in results:
        status = "✅" if r.get("confirmed") else "❌"
        print(f"\n{status} param: {r.get('param')}")
        print(f"   context:  {r.get('context')} "
              f"({r.get('context_confidence', 0):.0%})")
        print(f"   tried:    {r.get('tried', 0)} payload variants")
        print(f"   elapsed:  {r.get('elapsed', 0.0)}s")
        if r.get("confirmed"):
            confirmed += 1
            print(f"   payload:  {r.get('payload')!r}")
            print(f"   oracle:   {r.get('oracle')}")
            print(f"   evidence: {r.get('evidence')}")

    print("\n" + "=" * 60)
    print(f"Total params: {len(results)}  |  Confirmed: {confirmed}")
    print("=" * 60)