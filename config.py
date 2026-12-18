"""Central target-scope policy. Edit these allowlists before scanning."""

ALLOWED_HOSTS = [
    "localhost",
    "127.0.0.1",
    "portswigger.net",
    "demo.owasp-juice.shop",
]

# Only HTTP(S) are supported by the built-in HTTP transport.
ALLOWED_SCHEMES = ["http", "https"]
# Empty means any port on an allowlisted host; set explicit ports for stricter labs.
ALLOWED_PORTS = []
# Optional DNS/IP allowlist. If non-empty, every resolved address must be listed.
# Example: ALLOWED_IPS = ["127.0.0.1"]
ALLOWED_IPS = []
