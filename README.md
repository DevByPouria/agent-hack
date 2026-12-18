# POURIA TOOLS — Injection Edition

A Python-based security testing prototype for authorized lab environments.

## Setup (Windows)

```powershell
py -m venv .venv
.venv\Scripts\activate
python -m pip install -r requirements.txt
python agent.py
```

## Scope configuration

Edit `config.py` before running tests:
- `ALLOWED_HOSTS`: exact hosts and their subdomains.
- `ALLOWED_SCHEMES`: supported URL schemes (HTTP/HTTPS by default).
- `ALLOWED_PORTS`: optional explicit port allowlist; empty means any port on an allowed host.
- `ALLOWED_IPS`: optional strict DNS answer allowlist; when set, every resolved IP must be present.

The built-in HTTP transport checks the URL and DNS answers before each request/redirect hop, disables environment proxies, blocks HTTPS downgrade redirects, and strips sensitive headers when the origin changes. **DNS answers are not pinned to the socket connection**; this MVP is not fully resistant to DNS rebinding.

External command-line tools launched as subprocesses have their own network stacks and are not transparently governed by the Python HTTP transport. Use them only against explicitly authorized targets and configure their own scope controls. `check_shell` is a best-effort argument filter, not an OS-level sandbox.

## Tests

```powershell
python -m unittest discover -s tests -v
```

The tests use mocks and do not require Internet access or a running target.

## Current limitations

- JSON parameter replacement currently supports top-level object keys only.
- Duplicate query/form parameter replacement follows the existing helper behavior.
- DNS resolution is checked but not pinned to the connection.
- Detection heuristics are experimental; a status change or reflected payload alone is not proof of exploitable injection.
- Use only in systems you own or have explicit permission to assess.
