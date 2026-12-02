"""Safety guard: the scanner may only talk to machines in the isolated lab.

Every target must resolve to a loopback or private address. There is
deliberately no option to turn this check off (see the ethics statement in
Section 3.9 of the report).
"""

import ipaddress
import socket
from urllib.parse import urlsplit


class UnsafeTargetError(Exception):
    """Raised when a target is not a loopback or private address."""


def _address_is_allowed(address: str) -> bool:
    ip = ipaddress.ip_address(address.split("%")[0])
    if ip.is_unspecified or ip.is_multicast:
        return False
    return ip.is_loopback or ip.is_private


def ensure_safe_target(url: str) -> None:
    """Refuse the target unless every address it resolves to is local or private."""
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https"):
        raise UnsafeTargetError(f"Only http and https targets are allowed: {url}")
    host = parts.hostname
    if not host:
        raise UnsafeTargetError(f"No host in target URL: {url}")
    try:
        infos = socket.getaddrinfo(host, parts.port or 80, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise UnsafeTargetError(f"Cannot resolve {host}: {exc}") from exc
    addresses = {info[4][0] for info in infos}
    bad = [a for a in addresses if not _address_is_allowed(a)]
    if not addresses or bad:
        raise UnsafeTargetError(
            f"Refusing to scan {host}: it resolves to a public address ({', '.join(sorted(bad))}). "
            "Only applications in the isolated lab may be scanned."
        )
