"""Network layer: SSRF-safe fetching.

We connect to the *validated IP* (not the hostname) with correct SNI/Host,
so DNS cannot be rebound between validation and connect (TOCTOU). Every
redirect hop is re-validated the same way. Only ports 80/443, response
bodies capped, strict timeouts, cookie values discarded by the checks layer.
"""
from __future__ import annotations

import base64
import os
import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import unquote, urljoin, urlparse

from . import checks
from .validation import ScanError, normalize_domain, resolve_public_ips

TIMEOUT = 6.0
MAX_BODY = 256 * 1024
MAX_REDIRECTS = 5
USER_AGENT = "ShieldPosture/0.1 (+defensive configuration audit; public checks only)"


def _read_response(sock: socket.socket) -> tuple[int, dict, list[str], bytes]:
    data = b""
    while b"\r\n\r\n" not in data and len(data) < 64 * 1024:
        chunk = sock.recv(8192)
        if not chunk:
            break
        data += chunk
    head, _, body = data.partition(b"\r\n\r\n")
    lines = head.decode("iso-8859-1", "replace").split("\r\n")
    status = 0
    if lines and lines[0].startswith("HTTP/"):
        try:
            status = int(lines[0].split()[1])
        except (IndexError, ValueError):
            status = 0
    headers: dict[str, str] = {}
    set_cookies: list[str] = []
    for line in lines[1:]:
        if ":" not in line:
            continue
        name, value = line.split(":", 1)
        name, value = name.strip().lower(), value.strip()
        if name == "set-cookie":
            set_cookies.append(value)
        else:
            headers[name] = value
    # Read a capped slice of body (only needed for security.txt presence).
    while len(body) < MAX_BODY:
        try:
            chunk = sock.recv(8192)
        except (socket.timeout, ssl.SSLError, OSError):
            break
        if not chunk:
            break
        body += chunk
    return status, headers, set_cookies, body[:MAX_BODY]


def _connect(ip: str, port: int) -> socket.socket:
    """TCP connect to a validated public IP, via HTTPS_PROXY CONNECT tunnel
    when the environment requires one (corporate/sandbox egress). The proxy
    is asked to connect to the validated IP, never to an unvalidated name."""
    proxy = os.getenv("HTTPS_PROXY") or os.getenv("https_proxy")
    if proxy:
        parsed = urlparse(proxy)
        sock = socket.create_connection((parsed.hostname, parsed.port or 3128),
                                        timeout=TIMEOUT)
        target = f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"
        lines = [f"CONNECT {target} HTTP/1.1", f"Host: {target}"]
        if parsed.username:
            creds = f"{unquote(parsed.username)}:{unquote(parsed.password or '')}"
            lines.append("Proxy-Authorization: Basic "
                         + base64.b64encode(creds.encode()).decode())
        sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode())
        response = b""
        while b"\r\n\r\n" not in response and len(response) < 16384:
            chunk = sock.recv(4096)
            if not chunk:
                break
            response += chunk
        if b" 200" not in response.split(b"\r\n", 1)[0]:
            sock.close()
            raise OSError("Proxy CONNECT failed.")
        sock.settimeout(TIMEOUT)
        return sock
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(TIMEOUT)
    sock.connect((ip, port))
    return sock


def _fetch_once(scheme: str, host: str, ip: str, path: str) -> tuple[int, dict, list[str], bytes]:
    port = 443 if scheme == "https" else 80
    raw = _connect(ip, port)
    try:
        if scheme == "https":
            ctx = ssl.create_default_context()
            sock = ctx.wrap_socket(raw, server_hostname=host)
        else:
            sock = raw
        request = (
            f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {USER_AGENT}\r\n"
            "Accept: text/html,*/*;q=0.5\r\nConnection: close\r\n\r\n"
        )
        sock.sendall(request.encode())
        return _read_response(sock)
    finally:
        try:
            raw.close()
        except OSError:
            pass


def fetch(scheme: str, host: str, path: str = "/") -> dict:
    """Fetch following redirects, re-validating every hop. Returns final
    status/headers/cookies plus the redirect chain (hostnames only)."""
    chain: list[str] = []
    cur_scheme, cur_host, cur_path = scheme, host, path
    for _ in range(MAX_REDIRECTS + 1):
        ips = resolve_public_ips(cur_host)  # SSRF guard, every hop
        last_exc: Exception | None = None
        for ip in ips:  # retry on the next validated IP if one times out
            try:
                status, headers, cookies, body = _fetch_once(cur_scheme, cur_host, ip, cur_path)
                break
            except (socket.timeout, ssl.SSLError, OSError) as exc:
                last_exc = exc
        else:
            raise last_exc or ScanError("Could not connect.")
        chain.append(f"{cur_scheme}://{cur_host}{cur_path} -> {status}")
        location = headers.get("location")
        if status in (301, 302, 303, 307, 308) and location:
            nxt = urljoin(f"{cur_scheme}://{cur_host}{cur_path}", location)
            parsed = urlparse(nxt)
            if parsed.scheme not in ("http", "https"):
                raise ScanError("Site redirects to a non-http(s) URL; scan stopped.")
            if parsed.port not in (None, 80, 443):
                raise ScanError("Site redirects to a non-standard port; scan stopped.")
            cur_scheme = parsed.scheme
            cur_host = normalize_domain(parsed.hostname or "")
            cur_path = parsed.path or "/"
            if parsed.query:
                cur_path += "?" + parsed.query
            continue
        return {"status": status, "headers": headers, "cookies": cookies,
                "body": body, "chain": chain, "final_host": cur_host,
                "final_scheme": cur_scheme}
    raise ScanError("Too many redirects.")


def tls_info(host: str, ip: str) -> dict:
    info = {"https_ok": False, "cert_valid": False, "days_until_expiry": None,
            "tls_version": None, "hostname_ok": False, "issuer": ""}
    # Verified handshake first.
    try:
        ctx = ssl.create_default_context()
        with _connect(ip, 443) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as sock:
                info["https_ok"] = True
                info["cert_valid"] = True
                info["hostname_ok"] = True
                info["tls_version"] = sock.version()
                cert = sock.getpeercert()
        _fill_cert(info, cert)
        return info
    except (ssl.SSLError, socket.timeout, OSError):
        pass
    # Unverified handshake to still report expiry/issuer honestly.
    try:
        ctx = ssl._create_unverified_context()
        with _connect(ip, 443) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as sock:
                info["https_ok"] = True
                info["tls_version"] = sock.version()
                der = sock.getpeercert(binary_form=True)
        if der:
            cert = _parse_der(der)
            _fill_cert(info, cert)
            san = [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"]
            info["hostname_ok"] = checks.hostname_matches(host, san)
    except (ssl.SSLError, socket.timeout, OSError):
        pass
    return info


def _parse_der(der: bytes) -> dict:
    # ssl cannot parse DER without a file; use a temp file in memory-safe way.
    import os
    import tempfile

    fd, path = tempfile.mkstemp(suffix=".pem")
    try:
        with os.fdopen(fd, "w") as fh:
            fh.write(ssl.DER_cert_to_PEM_cert(der))
        return ssl._ssl._test_decode_cert(path)  # stdlib helper
    finally:
        os.unlink(path)


def _fill_cert(info: dict, cert: dict) -> None:
    try:
        expiry = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")
        expiry = expiry.replace(tzinfo=timezone.utc)
        info["days_until_expiry"] = (expiry - datetime.now(timezone.utc)).days
    except (KeyError, ValueError):
        pass
    issuer = dict(x[0] for x in cert.get("issuer", ()) if x)
    info["issuer"] = issuer.get("organizationName") or issuer.get("commonName") or ""


def dns_records(host: str) -> tuple[list[str], list[str], list[str], str]:
    """SPF/DMARC/CAA via dnspython, falling back to DNS-over-HTTPS where
    plain DNS is blocked. Returns (txt, dmarc, caa, note)."""
    from .doh import doh_query

    def query(name: str, rtype: str) -> list[str]:
        try:
            result = doh_query(name, rtype)
            if result:
                return result
        except Exception:
            pass
        try:
            import dns.resolver

            resolver = dns.resolver.Resolver()
            resolver.lifetime = 2.0
            answers = resolver.resolve(name, rtype)
            out = []
            for rdata in answers:
                if rtype == "TXT":
                    out.append(b"".join(rdata.strings).decode("utf-8", "replace"))
                elif rtype == "CAA":
                    out.append(f'{rdata.flags} {rdata.tag.decode()} "{rdata.value.decode()}"')
                else:
                    out.append(rdata.to_text())
            return out
        except Exception:
            return []

    return query(host, "TXT"), query(f"_dmarc.{host}", "TXT"), query(host, "CAA"), ""


def scan(raw_domain: str) -> dict:
    domain = normalize_domain(raw_domain)
    ips = resolve_public_ips(domain)

    # HTTP -> HTTPS redirect probe (single hop, no body needed).
    http_redirects = False
    try:
        status, headers, _, _ = _fetch_once("http", domain, ips[0], "/")
        location = headers.get("location", "")
        http_redirects = status in (301, 302, 303, 307, 308) and location.lower().startswith("https://")
    except (socket.timeout, ssl.SSLError, OSError):
        http_redirects = False

    from concurrent.futures import ThreadPoolExecutor

    def _tls():
        result = tls_info(domain, ips[0])
        for ip in ips[1:]:
            if result["https_ok"]:
                break
            result = tls_info(domain, ip)
        return result

    def _home():
        try:
            return fetch("https", domain, "/"), ""
        except (ScanError, socket.timeout, ssl.SSLError, OSError) as exc:
            return None, str(exc)

    def _sectxt():
        try:
            res = fetch("https", domain, "/.well-known/security.txt")
            return res["status"] == 200 and b"contact:" in res["body"].lower()
        except (ScanError, socket.timeout, ssl.SSLError, OSError):
            return False

    with ThreadPoolExecutor(max_workers=4) as pool:
        f_tls, f_home, f_sec, f_dns = (pool.submit(_tls), pool.submit(_home),
                                       pool.submit(_sectxt),
                                       pool.submit(dns_records, domain))
        tls = f_tls.result()
        homepage, fetch_error = f_home.result()
        security_txt = f_sec.result()
        txt, dmarc, caa, dns_note = f_dns.result()

    headers = homepage["headers"] if homepage else {}
    cookies = checks.parse_cookie_flags(homepage["cookies"]) if homepage else []


    findings: list[checks.Finding] = []
    findings += checks.check_tls(
        https_ok=tls["https_ok"], http_redirects_to_https=http_redirects,
        cert_valid=tls["cert_valid"], days_until_expiry=tls["days_until_expiry"],
        tls_version=tls["tls_version"], hostname_ok=tls["hostname_ok"],
        issuer=tls["issuer"])
    findings += checks.check_headers(headers)
    findings += checks.check_cookies(cookies)
    findings += checks.check_dns(txt, dmarc, caa)
    findings += checks.check_exposure(security_txt=security_txt,
                                      server_banner=headers.get("server", ""))
    result = checks.score_findings(findings)
    return {
        "domain": domain,
        "score": result["score"],
        "grade": result["grade"],
        "categories": result["categories"],
        "findings": [f.as_dict() for f in findings],
        "meta": {
            "resolved_ips": ips,
            "final_url": (f"{homepage['final_scheme']}://{homepage['final_host']}/"
                          if homepage else None),
            "redirect_chain": homepage["chain"] if homepage else [],
            "fetch_error": fetch_error,
            "dns_note": dns_note,
            "tls_version": tls["tls_version"],
            "cert_days_until_expiry": tls["days_until_expiry"],
            "issuer": tls["issuer"],
            "scanned_at": datetime.now(timezone.utc).isoformat(),
            "note": "Configuration score from public, read-only checks. "
                    "Not a penetration test and not a guarantee of security.",
        },
    }
