"""Fail-closed URL and shell-target scope checks."""

import ipaddress
import re
import socket
from urllib.parse import urlparse

from config import ALLOWED_HOSTS, ALLOWED_SCHEMES, ALLOWED_PORTS, ALLOWED_IPS


class ScopeError(Exception):
    """Raised when a requested target is outside the configured scope."""


def _host_allowed(host: str) -> bool:
    host = (host or "").lower().rstrip(".")
    for allowed in ALLOWED_HOSTS:
        allowed = allowed.lower().rstrip(".")
        if host == allowed or host.endswith("." + allowed):
            return True
    return False


def resolve_host(host: str):
    """Return unique resolved IPs; return None on DNS failure."""
    try:
        return sorted({item[4][0].split("%", 1)[0] for item in socket.getaddrinfo(host, None)})
    except (OSError, socket.gaierror):
        return None


def check_url(url: str, resolve_dns: bool = False) -> None:
    """Validate scheme, host, port and optionally DNS answers. Raises ScopeError."""
    if not isinstance(url, str) or not url.strip():
        raise ScopeError("empty URL")
    candidate = url.strip()
    if "://" not in candidate:
        candidate = "https://" + candidate
    try:
        parsed = urlparse(candidate)
        scheme = (parsed.scheme or "").lower()
        host = (parsed.hostname or "").lower().rstrip(".")
        port = parsed.port
    except ValueError as exc:
        raise ScopeError(f"malformed URL: {exc}") from exc

    if scheme not in ALLOWED_SCHEMES:
        raise ScopeError(f"scheme not allowed: {scheme or '(missing)'}")
    if not host:
        raise ScopeError("URL has no hostname")
    if parsed.username is not None or parsed.password is not None:
        raise ScopeError("userinfo in URL is not allowed")
    if not _host_allowed(host):
        raise ScopeError(f"host not allowed: {host}")

    effective_port = port if port is not None else (443 if scheme == "https" else 80)
    if ALLOWED_PORTS and effective_port not in ALLOWED_PORTS:
        raise ScopeError(f"port not allowed: {effective_port}")

    if resolve_dns:
        try:
            ipaddress.ip_address(host)
            ips = [host]
        except ValueError:
            ips = resolve_host(host)
        if ips is None:
            raise ScopeError(f"DNS resolution failed for {host}")
        if not ips:
            raise ScopeError(f"DNS returned no addresses for {host}")
        if ALLOWED_IPS:
            allowed = {str(ipaddress.ip_address(ip)) for ip in ALLOWED_IPS}
            normalized = {str(ipaddress.ip_address(ip)) for ip in ips}
            unexpected = sorted(normalized - allowed)
            if unexpected:
                raise ScopeError(f"resolved IPs outside ALLOWED_IPS: {unexpected}")


_HOSTNAME_RE = re.compile(
    r"(?<![\w.-])([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?"
    r"(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+)(?![\w.-])"
)
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def check_host(host: str) -> None:
    host = (host or "").lower().strip(".")
    if not host or not _host_allowed(host):
        raise ScopeError(f"host not allowed: {host or '(empty)'}")


def check_shell(command: str) -> None:
    """Best-effort argument check for shell commands; not a network sandbox."""
    for match in _IP_RE.finditer(command):
        ip = match.group()
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            raise ScopeError(f"invalid IP address: {ip}")
        check_host(ip)
    for match in _HOSTNAME_RE.finditer(command):
        host = match.group(1)
        tld = host.rsplit(".", 1)[-1]
        if len(tld) >= 2 and tld.isalpha():
            check_host(host)
