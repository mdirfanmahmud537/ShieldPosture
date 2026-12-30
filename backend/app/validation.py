"""Domain validation and SSRF guard.

Only public hostnames on ports 80/443 may be scanned. Every resolved IP is
checked; if *any* answer is non-global the target is rejected, so a hostname
cannot smuggle a private address in alongside a public one.
"""
from __future__ import annotations

import ipaddress
import re
import socket
from urllib.parse import urlparse

_LABEL = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")


class ScanError(ValueError):
    """User-facing scan rejection (bad input or blocked target)."""


def normalize_domain(raw: str) -> str:
    """Accept 'example.com' or a pasted URL, return a clean ASCII hostname."""
    if not raw or not isinstance(raw, str):
        raise ScanError("Enter a domain, e.g. example.com")
    value = raw.strip().lower()
    if len(value) > 253:
        raise ScanError("Domain is too long.")
    if "://" in value:
        parsed = urlparse(value)
        if parsed.scheme not in ("http", "https"):
            raise ScanError("Only http/https sites can be scanned.")
        if parsed.username or parsed.password:
            raise ScanError("URLs with embedded credentials are not allowed.")
        if parsed.port not in (None, 80, 443):
            raise ScanError("Only standard ports 80 and 443 can be scanned.")
        value = parsed.hostname or ""
    else:
        value = value.split("/")[0].split("?")[0].split("#")[0]
        if "@" in value:
            raise ScanError("URLs with embedded credentials are not allowed.")
        if ":" in value:
            host, _, port = value.rpartition(":")
            if port not in ("80", "443"):
                raise ScanError("Only standard ports 80 and 443 can be scanned.")
            value = host
    value = value.rstrip(".")
    # Reject bare IP addresses: ShieldPosture scans named public sites only.
    try:
        ipaddress.ip_address(value)
        raise ScanError("Enter a domain name, not an IP address.")
    except ValueError as exc:
        if isinstance(exc, ScanError):
            raise
    try:
        ascii_domain = value.encode("idna").decode("ascii")
    except (UnicodeError, ValueError):
        raise ScanError("That does not look like a valid domain.")
    labels = ascii_domain.split(".")
    if len(labels) < 2 or any(not _LABEL.match(l) for l in labels):
        raise ScanError("That does not look like a valid domain.")
    if labels[-1].isdigit():
        raise ScanError("That does not look like a valid domain.")
    return ascii_domain


def is_public_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    # is_global is False for private, loopback, link-local (incl. the cloud
    # metadata address 169.254.169.254), multicast, reserved and CGNAT space.
    return addr.is_global and not addr.is_multicast


def resolve_public_ips(hostname: str) -> list[str]:
    """Resolve hostname and return IPs only if *every* answer is public.

    If the system resolver returns non-public answers (fake-IP proxies in
    some sandboxes do this for every name), fall back to DNS-over-HTTPS and
    validate those answers the same way. We only ever connect to an IP that
    passed is_public_ip().
    """
    ips: list[str] = []
    try:
        infos = socket.getaddrinfo(hostname, 443, proto=socket.IPPROTO_TCP)
        ips = sorted({info[4][0] for info in infos})
    except socket.gaierror:
        ips = []
    if ips and all(is_public_ip(ip) for ip in ips):
        return ips
    # Fallback: DNS-over-HTTPS.
    try:
        from .doh import doh_query

        doh_ips = doh_query(hostname, "A") + doh_query(hostname, "AAAA")
    except Exception:
        doh_ips = []
    doh_ips = sorted(set(doh_ips))
    if doh_ips and all(is_public_ip(ip) for ip in doh_ips):
        return doh_ips
    if not ips and not doh_ips:
        raise ScanError(f"Could not resolve {hostname}. Check the spelling.")
    raise ScanError(
        "This hostname resolves to a non-public address and cannot be scanned."
    )
