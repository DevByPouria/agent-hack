"""
OOB Server — Out-of-Band callback listener.

Listens for HTTP callbacks on localhost:8888 (configurable).
Used to confirm Blind / OOB injections:
    - Blind SQLi (via LOAD_FILE / xp_dirtree / etc.)
    - Blind SSRF
    - Blind XXE
    - Blind XSS

Usage (as a background thread inside scan):
    from core.oob_server import OOBServer

    server = OOBServer(port=8888)
    server.start()
    # ... send payloads with callback URL http://127.0.0.1:8888/<id> ...
    server.stop()
    print(server.callbacks())
"""

import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs


class _CallbackHandler(BaseHTTPRequestHandler):
    """Records every incoming request to the shared callback list."""

    def _record(self, method: str):
        # access parent server's callback list via class attribute
        srv = self.server
        entry = {
            "time": time.time(),
            "method": method,
            "path": self.path,
            "headers": dict(self.headers),
            "client": self.client_address[0],
        }
        if hasattr(srv, "_callbacks"):
            srv._callbacks.append(entry)

        # respond with a tiny 200 so the callback registers successfully
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    def do_GET(self):
        self._record("GET")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        if length:
            self.rfile.read(length)
        self._record("POST")

    def do_HEAD(self):
        self._record("HEAD")

    def log_message(self, format, *args):
        # silence default HTTP logging
        pass


class OOBServer:
    """Background HTTP server that records OOB callbacks."""

    def __init__(self, host: str = "127.0.0.1", port: int = 8888):
        self.host = host
        self.port = port
        self._httpd = None
        self._thread = None
        self._running = False
        self.callbacks_list = []

    # -- lifecycle ---------------------------------------------------
    def start(self):
        if self._running:
            return

        self._httpd = HTTPServer((self.host, self.port), _CallbackHandler)
        self._httpd._callbacks = self.callbacks_list

        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()
        self._running = True

    def stop(self):
        if not self._running:
            return
        try:
            self._httpd.shutdown()
            self._httpd.server_close()
        except Exception:
            pass
        self._running = False

    # -- queries -----------------------------------------------------
    def callbacks(self) -> list:
        """Return all recorded callbacks (copy)."""
        return list(self.callbacks_list)

    def count(self) -> int:
        return len(self.callbacks_list)

    def clear(self):
        self.callbacks_list.clear()

    def callback_url(self, tag: str = "cb") -> str:
        """Return a URL to embed in payloads."""
        return f"http://{self.host}:{self.port}/{tag}"

    def wait_for_callback(self, timeout: float = 10.0, min_count: int = 1) -> bool:
        """Block until at least `min_count` callbacks arrive, or timeout."""
        t0 = time.monotonic()
        while time.monotonic() - t0 < timeout:
            if len(self.callbacks_list) >= min_count:
                return True
            time.sleep(0.1)
        return False


# ---------- CLI self-test ---------------------------------------------
if __name__ == "__main__":
    import sys
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8888

    print(f"OOB Server listening on http://127.0.0.1:{port}")
    print("Send a request to test: curl http://127.0.0.1:{port}/test")
    print("Press Ctrl+C to stop.\n")

    srv = OOBServer(port=port)
    srv.start()

    try:
        while True:
            time.sleep(1)
            if srv.count():
                for cb in srv.callbacks():
                    print(f"[+] {cb['method']} {cb['path']} from {cb['client']}")
    except KeyboardInterrupt:
        print("\nbye")
        srv.stop()