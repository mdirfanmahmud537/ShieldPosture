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
    # A pasted URL may be long (path/query); cap total input, then enforce the
    # 253-char limit on the hostname itself below.
    if len(value) > 2048:
        raise ScanError("That input is too long.")
    if any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ScanError("That does not look like a valid domain.")
    if "://" in value:
        parsed = urlparse(value)
        if parsed.scheme not in ("http", "https"):
            raise ScanError("Only http/https sites can be scanned.")
        if parsed.username or parsed.password:
            raise ScanError("URLs with embedded credentials are not allowed.")
        if parsed.netloc.rsplit("@", 1)[-1].startswith("["):
            # Bracketed host = IP literal / IPvFuture, never a domain name.
            raise ScanError("Enter a domain name, not an IP address.")
        try:
            port = parsed.port  # raises ValueError for :abc or :99999
        except ValueError:
            raise ScanError("Only standard ports 80 and 443 can be scanned.")
        if port not in (None, 80, 443):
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
    if value.endswith("."):
        value = value[:-1]  # one FQDN root dot; "example.com.." stays invalid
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
    if len(ascii_domain) > 253:
        raise ScanError("Domain is too long.")
    labels = ascii_domain.split(".")
    if len(labels) < 2 or any(not _LABEL.match(l) for l in labels):
        raise ScanError("That does not look like a valid domain.")
    if labels[-1].isdigit():
        raise ScanError("That does not look like a valid domain.")
    return ascii_domain


def _embedded_ipv4(addr) -> ipaddress.IPv4Address | None:
    """IPv4 embedded in transition/NAT64 IPv6 forms, if any.

    ipaddress reports some of these as global even when the embedded IPv4 is
    loopback/metadata (e.g. NAT64 64:ff9b::a9fe:a9fe embeds 169.254.169.254,
    and ::127.0.0.1 embeds loopback), so they need an explicit check.
    """
    if not isinstance(addr, ipaddress.IPv6Address):
        return None
    if addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    if addr.sixtofour is not None:
        return addr.sixtofour
    if addr.teredo is not None:
        return addr.teredo[1]
    return None


def _is_nat64_or_compatible(addr) -> bool:
    """NAT64 (64:ff9b::/96, 64:ff9b:1::/48) and IPv4-compatible ::/96 forms.

    Rejected outright: a NAT64 translator would connect us to the embedded
    IPv4, which may be private/metadata even though the IPv6 looks global.
    Real public sites do not publish these as their only AAAA answer.
    """
    if not isinstance(addr, ipaddress.IPv6Address):
        return False
    packed = addr.packed
    return (packed[:12] == bytes.fromhex("0064ff9b0000000000000000")
            or packed[:6] == bytes.fromhex("0064ff9b0001")
            or packed[:12] == b"\x00" * 12)


# Special-purpose ranges ipaddress (depending on Python version) still
# reports as global, but which must never be scan targets: deprecated
# site-local, ORCHIDv2/DET identifiers, SRv6 SIDs, documentation space and
# the deprecated 6to4 relay anycast prefix. No real public site hosts on
# these; a hostname answering with one is treated as non-public.
_DENY_NETWORKS = tuple(ipaddress.ip_network(net) for net in (
    "fec0::/10",        # deprecated IPv6 site-local
    "2001:20::/28",     # ORCHIDv2 identifiers
    "2001:30::/28",     # Drone Remote ID / DET identifiers
    "5f00::/16",        # SRv6 segment IDs
    "3fff::/20",        # documentation
    "192.88.99.0/24",   # deprecated 6to4 relay anycast
))


def is_public_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    # is_global is False for private, loopback, link-local (incl. the cloud
    # metadata address 169.254.169.254), multicast, reserved and CGNAT space.
    if not (addr.is_global and not addr.is_multicast):
        return False
    if any(addr.version == net.version and addr in net
           for net in _DENY_NETWORKS):
        return False
    if _is_nat64_or_compatible(addr):
        return False
    if isinstance(addr, ipaddress.IPv6Address) \
            and addr.packed[8:12] == b"\x00\x00\x5e\xfe":
        # ISATAP interface identifier embeds an IPv4 (possibly loopback or
        # metadata) that is_global does not see. Reject the form outright,
        # like NAT64: real public sites do not publish ISATAP AAAA records.
        return False
    embedded = _embedded_ipv4(addr)
    if embedded is not None:
        return embedded.is_global and not embedded.is_multicast
    return True


MAX_IPS = 4  # cap connection attempts per hop (see resolve_public_ips)


def _cap_ips(ips: list[str]) -> list[str]:
    """Bound how many validated IPs one hop may try, interleaving IPv4/IPv6
    so a long answer list cannot make a scan try dozens of dead addresses
    (each costing a connect timeout) or crowd out one address family."""
    v4 = [ip for ip in ips if ":" not in ip]
    v6 = [ip for ip in ips if ":" in ip]
    out: list[str] = []
    while (v4 or v6) and len(out) < MAX_IPS:
        if v4:
            out.append(v4.pop(0))
        if v6 and len(out) < MAX_IPS:
            out.append(v6.pop(0))
    return out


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
        return _cap_ips(ips)
    # Fallback: DNS-over-HTTPS.
    try:
        from .doh import doh_query

        doh_ips = doh_query(hostname, "A") + doh_query(hostname, "AAAA")
    except Exception:
        doh_ips = []
    doh_ips = sorted(set(doh_ips))
    if doh_ips and all(is_public_ip(ip) for ip in doh_ips):
        return _cap_ips(doh_ips)
    if not ips and not doh_ips:
        raise ScanError(f"Could not resolve {hostname}. Check the spelling.")
    raise ScanError(
        "This hostname resolves to a non-public address and cannot be scanned."
    )
