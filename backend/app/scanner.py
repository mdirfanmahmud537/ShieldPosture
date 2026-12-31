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
import time
from datetime import datetime, timezone
from urllib.parse import quote, unquote, urljoin, urlparse

from . import checks
from .validation import ScanError, normalize_domain, resolve_public_ips

TIMEOUT = 6.0
READ_DEADLINE = 20.0  # total seconds for one response, however slowly it trickles
MAX_BODY = 256 * 1024
MAX_HEADERS = 64 * 1024
MAX_INTERIM = 10  # 1xx responses tolerated before the real one
MAX_REDIRECTS = 5
USER_AGENT = "ShieldPosture/0.1.3 (+defensive configuration audit; public checks only)"


def _read_response(sock: socket.socket,
                   headers_only: bool = False) -> tuple[int, dict, list[str], bytes]:
    """Parse one HTTP response, skipping 1xx interim responses.

    Honours Content-Length and chunked transfer-encoding so a keep-alive
    server cannot stall the scan until timeout; duplicate headers are
    combined (browsers enforce every CSP/HSTS header, not just the last).
    """
    buf = b""
    deadline = time.monotonic() + READ_DEADLINE

    def fill() -> bool:
        # A per-recv timeout alone lets a server trickle one byte at a time
        # and hold the scan thread forever; enforce a total deadline too.
        nonlocal buf
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise socket.timeout("Response read deadline exceeded.")
        try:
            sock.settimeout(min(TIMEOUT, remaining))
        except (AttributeError, OSError):
            pass  # test doubles may not implement settimeout
        chunk = sock.recv(8192)
        if not chunk:
            return False
        buf += chunk
        return True

    interim = 0
    while True:  # skip interim 1xx (100 Continue, 103 Early Hints, ...)
        while b"\r\n\r\n" not in buf:
            if len(buf) > MAX_HEADERS:
                raise OSError("Response headers too large.")
            if not fill():
                break
        head, sep, buf = buf.partition(b"\r\n\r\n")
        lines = head.decode("iso-8859-1", "replace").split("\r\n")
        status = 0
        if lines and lines[0].startswith("HTTP/"):
            try:
                status = int(lines[0].split()[1])
            except (IndexError, ValueError):
                status = 0
        if sep and 100 <= status < 200 and status != 101:
            interim += 1
            if interim > MAX_INTERIM:
                raise OSError("Too many interim (1xx) responses.")
            continue
        break

    headers: dict[str, str] = {}
    set_cookies: list[str] = []
    for line in lines[1:]:
        if ":" not in line:
            continue
        name, value = line.split(":", 1)
        name, value = name.strip().lower(), value.strip()
        if name == "set-cookie":
            set_cookies.append(value)
        elif name in headers:
            headers[name] = headers[name] + ", " + value
        else:
            headers[name] = value

    if headers_only or status in (101, 204, 304):  # 101 has no HTTP body
        return status, headers, set_cookies, b""

    def recv_body(n: int) -> bytes:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise socket.timeout("Response read deadline exceeded.")
        try:
            sock.settimeout(min(TIMEOUT, remaining))
        except (AttributeError, OSError):
            pass
        return sock.recv(n)

    body = b""
    try:
        if "chunked" in headers.get("transfer-encoding", "").lower():
            while len(body) < MAX_BODY:
                while b"\r\n" not in buf:
                    if len(buf) > MAX_HEADERS:
                        raise OSError("Chunk size line too large.")
                    if not fill():
                        return status, headers, set_cookies, body[:MAX_BODY]
                size_line, _, buf = buf.partition(b"\r\n")
                try:
                    size = int(size_line.split(b";")[0].strip() or b"0", 16)
                except ValueError:
                    break
                if size == 0:
                    break
                # Never buffer a whole claimed chunk: a hostile size (e.g.
                # 0x7fffffff) must not grow memory past the body cap. We
                # only need MAX_BODY bytes; the connection closes anyway.
                want = min(size, MAX_BODY - len(body))
                while len(buf) < want:
                    if not fill():
                        break
                body += buf[:want]
                if want < size:
                    break  # body cap reached mid-chunk
                buf = buf[size:]
                # Consume the chunk's trailing CRLF.
                while len(buf) < 2:
                    if not fill():
                        break
                buf = buf[2:]
        elif headers.get("content-length", "").isdigit():
            remaining = min(int(headers["content-length"]), MAX_BODY)
            body = buf[:remaining]
            while len(body) < remaining:
                chunk = recv_body(min(8192, remaining - len(body)))
                if not chunk:
                    break
                body += chunk
        else:  # no length: read to close (capped), deadline ends it
            body = buf[:MAX_BODY]
            while len(body) < MAX_BODY:
                chunk = recv_body(8192)
                if not chunk:
                    break
                body += chunk
    except (socket.timeout, ssl.SSLError, OSError):
        pass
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
        proxy_deadline = time.monotonic() + TIMEOUT
        while b"\r\n\r\n" not in response and len(response) < 16384:
            remaining = proxy_deadline - time.monotonic()
            if remaining <= 0:
                sock.close()
                raise OSError("Proxy CONNECT timed out.")
            sock.settimeout(remaining)
            chunk = sock.recv(4096)
            if not chunk:
                break
            response += chunk
        status_line = response.split(b"\r\n", 1)[0].split()
        if len(status_line) < 2 or not status_line[1].isdigit() \
                or not 200 <= int(status_line[1]) < 300:
            sock.close()
            raise OSError("Proxy CONNECT failed.")
        sock.settimeout(TIMEOUT)
        return sock
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(TIMEOUT)
    sock.connect((ip, port))
    return sock


def _fetch_once(scheme: str, host: str, ip: str, path: str,
                headers_only: bool = False) -> tuple[int, dict, list[str], bytes]:
    port = 443 if scheme == "https" else 80
    raw = _connect(ip, port)
    try:
        if scheme == "https":
            ctx = ssl.create_default_context()
            sock = ctx.wrap_socket(raw, server_hostname=host)
        else:
            sock = raw
        # Percent-encode anything unsafe (spaces, CRLF, non-ASCII) coming
        # from a redirect Location so it cannot split the request line.
        safe_path = quote(path or "/", safe="/?&=%-._~!$'()*+,;:@[]")
        request = (
            f"GET {safe_path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {USER_AGENT}\r\n"
            "Accept: text/html,*/*;q=0.5\r\nConnection: close\r\n\r\n"
        )
        sock.sendall(request.encode("ascii"))
        return _read_response(sock, headers_only=headers_only)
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
        # Path only, never the query: redirect targets can carry signed
        # tokens, and this report is cached and shared between scanners.
        chain.append(f"{cur_scheme}://{cur_host}{cur_path.split('?', 1)[0]} -> {status}")
        location = headers.get("location")
        if status in (301, 302, 303, 307, 308) and location:
            nxt = urljoin(f"{cur_scheme}://{cur_host}{cur_path}", location)
            parsed = urlparse(nxt)
            if parsed.scheme not in ("http", "https"):
                raise ScanError("Site redirects to a non-http(s) URL; scan stopped.")
            if parsed.username or parsed.password:
                raise ScanError("Site redirects to a URL with credentials; scan stopped.")
            try:
                redirect_port = parsed.port
            except ValueError:
                raise ScanError("Site redirects to an invalid port; scan stopped.")
            if redirect_port not in (None, 80, 443):
                raise ScanError("Site redirects to a non-standard port; scan stopped.")
            if cur_scheme == "https" and parsed.scheme == "http":
                # Downgrade: grade the HTTPS response we already have instead
                # of following onto plaintext and scoring that as the site.
                chain.append(f"downgrade to http://{parsed.hostname or ''} not followed")
                return {"status": status, "headers": headers, "cookies": cookies,
                        "body": body, "chain": chain, "final_host": cur_host,
                        "final_scheme": cur_scheme, "final_path": cur_path.split("?", 1)[0]}
            cur_scheme = parsed.scheme
            cur_host = normalize_domain(parsed.hostname or "")
            cur_path = parsed.path or "/"
            if parsed.query:
                cur_path += "?" + parsed.query
            continue
        return {"status": status, "headers": headers, "cookies": cookies,
                "body": body, "chain": chain, "final_host": cur_host,
                "final_scheme": cur_scheme, "final_path": cur_path.split("?", 1)[0]}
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
        try:
            return ssl._ssl._test_decode_cert(path)  # stdlib helper
        except Exception:
            return {}  # expiry/issuer stay unknown, honestly reported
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


def dns_records(host: str) -> tuple[list[str], list[str], list[str], str, set]:
    """SPF/DMARC/CAA via DNS-over-HTTPS, falling back to plain DNS only
    when DoH itself fails (an empty DoH answer is a real "no record",
    not a reason to ask again). Returns (txt, dmarc, caa, note, unknown)
    where unknown names record types whose lookup failed on both paths,
    so they are scored as unknown rather than missing. CAA is looked up
    the way CAs do (RFC 8659 tree climb): a subdomain inherits its
    parent domain's CAA record."""
    from .doh import doh_query

    def query(name: str, rtype: str) -> tuple[list[str], bool]:
        """(records, lookup_ok). lookup_ok=False only on real failure."""
        try:
            return doh_query(name, rtype), True
        except Exception:
            pass
        try:
            import dns.exception
            import dns.resolver

            resolver = dns.resolver.Resolver()
            resolver.lifetime = 2.0
            try:
                answers = resolver.resolve(name, rtype)
            except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
                return [], True  # genuinely absent
            out = []
            for rdata in answers:
                if rtype == "TXT":
                    out.append(b"".join(rdata.strings).decode("utf-8", "replace"))
                elif rtype == "CAA":
                    out.append(f'{rdata.flags} {rdata.tag.decode()} "{rdata.value.decode()}"')
                else:
                    out.append(rdata.to_text())
            return out, True
        except Exception:
            return [], False

    def caa_lookup() -> tuple[list[str], bool]:
        labels = host.split(".")
        # Climb towards the registrable domain (stop at two labels so we
        # never query a bare public suffix such as "dev" or "co.uk").
        for i in range(len(labels) - 1):
            name = ".".join(labels[i:])
            if len(name.split(".")) < 2:
                break
            records, ok = query(name, "CAA")
            if records or not ok:
                return records, ok
        return [], True

    # The three lookups are independent; run them together so a slow DNS
    # path costs one timeout, not three in sequence.
    from concurrent.futures import ThreadPoolExecutor

    with ThreadPoolExecutor(max_workers=3) as pool:
        f_txt = pool.submit(query, host, "TXT")
        f_dmarc = pool.submit(query, f"_dmarc.{host}", "TXT")
        f_caa = pool.submit(caa_lookup)
        (txt, txt_ok), (dmarc, dmarc_ok), (caa, caa_ok) = (
            f_txt.result(), f_dmarc.result(), f_caa.result())
    unknown = {name for name, ok in
               (("spf", txt_ok), ("dmarc", dmarc_ok), ("caa", caa_ok))
               if not ok}
    note = ("Some DNS lookups failed; those checks are reported as unknown."
            if unknown else "")
    return txt, dmarc, caa, note, unknown


def security_txt_ok(body: bytes, content_type: str = "") -> bool:
    """A real security.txt (RFC 9116): not an HTML soft-404, a Contact
    that is an actual URI (mailto:/https:/tel:), and not past its
    Expires date when one is given."""
    if "text/html" in (content_type or "").lower():
        return False
    text = body.decode("utf-8", "replace")
    if text.lstrip().lower().startswith(("<!doctype", "<html")):
        return False  # soft-404 page served as text/plain
    contact = False
    for line in text.splitlines():
        if line.lstrip().startswith("#"):
            continue
        name, sep, value = line.partition(":")
        if not sep:
            continue
        name, value = name.strip().lower(), value.strip()
        if name == "contact" and value.lower().startswith(
                ("mailto:", "https://", "tel:")):
            contact = True
        elif name == "expires" and value:
            try:
                expiry = datetime.fromisoformat(value.replace("Z", "+00:00"))
            except ValueError:
                return False
            if expiry.tzinfo is None:
                expiry = expiry.replace(tzinfo=timezone.utc)
            if expiry <= datetime.now(timezone.utc):
                return False  # expired: researchers are told it is stale
    return contact


def _redirects_to_https(location: str, domain: str) -> bool:
    """True only if an HTTP response redirects to HTTPS on the same site
    (the domain itself, a subdomain, or its parent — the usual www/apex
    pair). Redirecting to https://someone-else.example is not this
    site serving HTTPS."""
    if not location:
        return False
    parsed = urlparse(urljoin(f"http://{domain}/", location.strip()))
    if parsed.scheme != "https" or not parsed.hostname:
        return False
    host = parsed.hostname.lower().rstrip(".")
    return (host == domain or host.endswith("." + domain)
            or domain.endswith("." + host))


def scan(raw_domain: str) -> dict:
    domain = normalize_domain(raw_domain)
    ips = resolve_public_ips(domain)

    # HTTP -> HTTPS redirect probe (single hop, no body needed).
    http_redirects = False
    for ip in ips:
        try:
            status, headers, _, _ = _fetch_once("http", domain, ip, "/",
                                                headers_only=True)
            http_redirects = (status in (301, 302, 303, 307, 308)
                              and _redirects_to_https(
                                  headers.get("location", ""), domain))
            break
        except (socket.timeout, ssl.SSLError, OSError):
            continue

    from concurrent.futures import ThreadPoolExecutor

    def _tls():
        # Keep trying other IPs until a *verified* handshake succeeds: an
        # unverified success on one IP may just be a transient verified-
        # handshake failure, not a genuinely bad certificate.
        best = None
        for ip in ips:
            result = tls_info(domain, ip)
            if result["cert_valid"]:
                return result
            if best is None or (result["https_ok"] and not best["https_ok"]):
                best = result
        return best

    def _home():
        try:
            return fetch("https", domain, "/"), ""
        except (ScanError, socket.timeout, ssl.SSLError, OSError) as exc:
            return None, str(exc)

    def _sectxt():
        # Well-known location first, legacy /security.txt as fallback
        # (RFC 9116). None = fetch failed (unknown), False = absent.
        saw_answer = False
        for path in ("/.well-known/security.txt", "/security.txt"):
            try:
                res = fetch("https", domain, path)
            except (ScanError, socket.timeout, ssl.SSLError, OSError):
                continue
            saw_answer = True
            if res["status"] == 200 and security_txt_ok(
                    res["body"], res["headers"].get("content-type", "")):
                return True
        return False if saw_answer else None

    with ThreadPoolExecutor(max_workers=4) as pool:
        f_tls, f_home, f_sec, f_dns = (pool.submit(_tls), pool.submit(_home),
                                       pool.submit(_sectxt),
                                       pool.submit(dns_records, domain))
        tls = f_tls.result()
        homepage, fetch_error = f_home.result()
        security_txt = f_sec.result()
        txt, dmarc, caa, dns_note, dns_unknown = f_dns.result()

    headers = homepage["headers"] if homepage else {}
    cookies = checks.parse_cookie_flags(homepage["cookies"]) if homepage else []
    observed = homepage is not None


    findings: list[checks.Finding] = []
    findings += checks.check_tls(
        https_ok=tls["https_ok"], http_redirects_to_https=http_redirects,
        cert_valid=tls["cert_valid"], days_until_expiry=tls["days_until_expiry"],
        tls_version=tls["tls_version"], hostname_ok=tls["hostname_ok"],
        issuer=tls["issuer"])
    findings += checks.check_headers(headers, observed=observed)
    findings += checks.check_cookies(cookies, observed=observed)
    findings += checks.check_dns(txt, dmarc, caa, unknown=dns_unknown)
    findings += checks.check_exposure(
        security_txt=security_txt,
        server_banner=headers.get("server", ""),
        powered_by=headers.get("x-powered-by", ""),
        observed=observed)
    result = checks.score_findings(findings)
    return {
        "domain": domain,
        "score": result["score"],
        "grade": result["grade"],
        "categories": result["categories"],
        "findings": [f.as_dict() for f in findings],
        "meta": {
            "resolved_ips": ips,
            "final_url": (f"{homepage['final_scheme']}://{homepage['final_host']}"
                          f"{homepage.get('final_path', '/')}" if homepage else None),
            "homepage_status": homepage["status"] if homepage else None,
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
