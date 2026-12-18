# HTTP call-site audit (source archive baseline)

The source archive was inspected before the scope/transport changes. Baseline direct request sites were:

| File | Baseline behavior | Updated behavior |
|---|---|---|
| `core/request_helper.py` | `requests.get/request`; automatic redirects; 2-tuple | central guarded transport; 3-tuple |
| `core/union_engine.py` | called `send_request`; expected 2-tuple | consumes 3-tuple; preserves response-only internal helper |
| `core/oracle_engine.py` | called `send_request`; expected 2-tuple | consumes 3-tuple and reports transport errors |
| `core/context_detector.py` | called `send_request`; expected 2-tuple | consumes 3-tuple |
| `core/union_extract.py` | direct `requests.request` in `_send_simple` | delegates to `send_request` |
| `core/stacked_engine.py` | direct `requests.get`; `_send` returned `(response, elapsed)` | delegates centrally; preserves 2-tuple |
| `core/second_order.py` | direct `requests.get/post`; `_send` returned `(response, elapsed)` | delegates centrally; preserves 2-tuple |
| `core/oob_client.py` | direct `requests.get`; `_send` returned response only | delegates centrally; preserves response-only contract |
| `tools/http.py` | direct `requests.request` with automatic redirects | delegates centrally |

`tools/external.py` launches third-party CLI tools as subprocesses. Their HTTP behavior is outside the Python transport and requires each tool's own scope configuration. `tools/shell.py` is also not an OS sandbox.

## Remaining limitations

- DNS lookup is performed before connection but is not pinned into the socket resolver; full DNS-rebinding resistance is not claimed.
- `build_request` still does not recursively replace nested JSON keys.
- Oracle heuristics remain experimental and require a separate false-positive reduction pass.
- UNION extraction capability is retained from the source prototype; use only in a controlled, authorized lab.
