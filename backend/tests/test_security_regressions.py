"""Regression tests from the 2026-12-31 security bug audit.

Each test reproduces a bug that was confirmed against v0.1.1 before fixing:
SSRF special-range bypasses, scoring false passes, scanner DoS bounds,
API hardening (docs/body/concurrency/rate-limit identity) and frontend
XSS defence in depth.
"""
import socket
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import checks, scanner, validation  # noqa: E402
from app.validation import ScanError, is_public_ip, normalize_domain  # noqa: E402


def _by_id(findings):
    return {f.id: f for f in findings}


# ---------------------------------------------------------- SSRF guard
@pytest.mark.parametrize("ip", [
    "fec0::1",                    # deprecated site-local, was "global"
    "2001:20::1",                 # ORCHIDv2 identifier space
    "2001:30::1",                 # DET identifier space
    "5f00::1",                    # SRv6 SID space
    "3fff::1",                    # documentation space
    "192.88.99.1",                # deprecated 6to4 relay anycast
    "::5efe:7f00:1",              # ISATAP embedding 127.0.0.1
    "2606:4700::5efe:a9fe:a9fe",  # ISATAP embedding 169.254.169.254
])
def test_special_range_ssrf_blocked(ip):
    assert is_public_ip(ip) is False


def test_public_ips_still_allowed():
    assert is_public_ip("93.184.216.34") is True
    assert is_public_ip("2606:2800:220:1:248:1893:25c8:1946") is True


def test_bracketed_host_rejected():
    with pytest.raises(ScanError):
        normalize_domain("https://[v1.fe80]/")


def test_resolve_caps_connection_attempts():
    fake = [(socket.AF_INET, socket.SOCK_STREAM, 6, "",
             (f"93.184.216.{i}", 443)) for i in range(1, 60)]
    with patch.object(validation.socket, "getaddrinfo", return_value=fake):
        ips = validation.resolve_public_ips("many.example.com")
    assert 0 < len(ips) <= validation.MAX_IPS


def test_resolve_still_rejects_any_private_answer():
    fake = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))]
    with patch.object(validation.socket, "getaddrinfo", return_value=fake), \
            patch("app.doh.doh_query", side_effect=OSError("no doh")):
        with pytest.raises(ScanError):
            validation.resolve_public_ips("mixed.example.com")


# ---------------------------------------------------------- scoring false passes
def test_hsts_negative_max_age_earns_nothing():
    f = _by_id(checks.check_headers(
        {"Strict-Transport-Security": "max-age=-1"}))
    assert f["hsts"].status == "fail" and f["hsts"].points == 0


@pytest.mark.parametrize("csp", [
    "script-src https:", "script-src data:", "default-src blob:",
    "script-src http:",
])
def test_csp_bare_scheme_script_source_is_weak(csp):
    f = _by_id(checks.check_headers({"Content-Security-Policy": csp}))
    assert f["csp"].status == "warn" and f["csp"].points == 5


def test_csp_specific_https_host_still_passes():
    f = _by_id(checks.check_headers({"Content-Security-Policy":
        "script-src 'self' https://cdn.example.com"}))
    assert f["csp"].status == "pass"


def test_permissions_policy_wildcard_feature_is_weak():
    f = _by_id(checks.check_headers(
        {"Permissions-Policy": "camera=*, microphone=()"}))
    assert f["permissions"].points == 0
    f = _by_id(checks.check_headers(
        {"Permissions-Policy": "camera=(*), microphone=()"}))
    assert f["permissions"].points == 0


@pytest.mark.parametrize("spf", [
    "v=spf1 ip4:0.0.0.0/0 -all",
    "v=spf1 ip6:::/0 -all",
    "v=spf1 +ip4:0.0.0.0/0 -all",
    "v=spf1 a/0 -all",
])
def test_spf_authorises_everyone_is_fail(spf):
    f = _by_id(checks.check_dns([spf], [], []))
    assert f["spf"].status == "fail" and f["spf"].points == 1


def test_spf_normal_record_still_passes():
    f = _by_id(checks.check_dns(
        ["v=spf1 ip4:203.0.113.0/24 include:_spf.example.com -all"], [], []))
    assert f["spf"].status == "pass" and f["spf"].points == 7


def test_dmarc_pct_zero_is_not_enforced():
    f = _by_id(checks.check_dns([], ["v=DMARC1; p=reject; pct=0"], []))
    assert f["dmarc"].status == "warn" and f["dmarc"].points == 4


def test_dmarc_partial_pct_and_sp_none_are_partial():
    f = _by_id(checks.check_dns([], ["v=DMARC1; p=reject; pct=10"], []))
    assert f["dmarc"].status == "warn" and f["dmarc"].points == 6
    f = _by_id(checks.check_dns([], ["v=DMARC1; p=reject; sp=none"], []))
    assert f["dmarc"].status == "warn" and f["dmarc"].points == 6
    f = _by_id(checks.check_dns([], ["v=DMARC1; p=reject; pct=abc"], []))
    assert f["dmarc"].points == 2
    f = _by_id(checks.check_dns([], ["v=DMARC1; p=reject; pct=100"], []))
    assert f["dmarc"].status == "pass" and f["dmarc"].points == 8


def test_caa_issuewild_only_is_partial():
    f = _by_id(checks.check_dns([], [], ['0 issuewild "letsencrypt.org"']))
    assert f["caa"].status == "warn" and f["caa"].points == 3
    f = _by_id(checks.check_dns(
        [], [], ['0 issuewild "letsencrypt.org"', '0 issue "letsencrypt.org"']))
    assert f["caa"].status == "pass" and f["caa"].points == 5


def test_security_txt_needs_real_contact_and_unexpired():
    assert scanner.security_txt_ok(
        b"Contact: mailto:security@example.com\n"
        b"Expires: 2999-01-01T00:00:00Z\n", "text/plain")
    assert not scanner.security_txt_ok(b"Contact:\n", "text/plain")
    assert not scanner.security_txt_ok(
        b"Contact: mailto:security@example.com\n"
        b"Expires: 2020-01-01T00:00:00Z\n", "text/plain")
    assert not scanner.security_txt_ok(
        b"<html>Contact: x</html>", "text/html")


# ---------------------------------------------------------- scanner DoS bounds
class FakeSocket:
    def __init__(self, data: bytes):
        self.data = data

    def recv(self, n):
        chunk, self.data = self.data[:n], self.data[n:]
        return chunk


def test_endless_interim_responses_are_capped():
    class Trickle:
        def recv(self, n):
            return b"HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n"

    with pytest.raises(OSError):
        scanner._read_response(Trickle())


def test_oversized_headers_rejected_not_parsed_as_body():
    raw = (b"HTTP/1.1 200 OK\r\nX-Pad: " + b"A" * 200000
           + b"\r\nContent-Length: 2\r\n\r\nok")
    with pytest.raises(OSError):
        scanner._read_response(FakeSocket(raw))


def test_huge_chunk_claim_cannot_grow_buffer_past_cap():
    # Server claims a 16 MB chunk and keeps sending: the reader must stop
    # at MAX_BODY instead of buffering the whole claimed chunk.
    class Endless:
        def __init__(self):
            self.first = (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked"
                          b"\r\n\r\nffffff\r\n")
            self.sent = 0

        def recv(self, n):
            if self.first:
                chunk, self.first = self.first[:n], self.first[n:]
                return chunk
            self.sent += n
            if self.sent > 4 * scanner.MAX_BODY:
                raise AssertionError("reader kept buffering past the cap")
            return b"A" * n

    status, _, _, body = scanner._read_response(Endless())
    assert status == 200 and len(body) == scanner.MAX_BODY


def test_chunked_decoding_still_works():
    raw = (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
           b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n")
    status, _, _, body = scanner._read_response(FakeSocket(raw))
    assert status == 200 and body == b"hello world"


# ---------------------------------------------------------- API hardening
@pytest.fixture()
def client(monkeypatch):
    from fastapi.testclient import TestClient

    from app import main
    monkeypatch.setattr(main, "scan",
                        lambda d: {"domain": d, "score": 1})
    main._cache.clear()
    main._hits.clear()
    yield TestClient(main.app, raise_server_exceptions=False), main
    main._cache.clear()
    main._hits.clear()


def test_docs_and_openapi_disabled(client):
    c, _ = client
    for path in ("/docs", "/redoc", "/openapi.json"):
        assert c.get(path).status_code == 404


def test_own_security_headers(client):
    c, _ = client
    headers = c.get("/").headers
    assert headers["cross-origin-opener-policy"] == "same-origin"
    assert headers["cross-origin-resource-policy"] == "same-origin"
    assert "frame-ancestors 'none'" in headers["content-security-policy"]
    assert c.get("/health").json()["version"] == "0.1.3"


def test_oversized_body_rejected_413(client):
    c, _ = client
    res = c.post("/api/scan",
                 content=b'{"domain":"example.com","pad":"' + b"A" * 9000 + b'"}',
                 headers={"Content-Type": "application/json"})
    assert res.status_code == 413
    assert "content-security-policy" in res.headers


def test_oversized_chunked_body_rejected_413(client):
    c, _ = client

    def gen():
        yield b'{"domain":"example.com","pad":"'
        yield b"A" * 9000
        yield b'"}'

    res = c.post("/api/scan", content=gen(),
                 headers={"Content-Type": "application/json"})
    assert res.status_code == 413


def test_concurrency_cap_returns_503(client):
    c, main = client
    acquired = [main._scan_slots.acquire(blocking=False)
                for _ in range(main.MAX_CONCURRENT_SCANS)]
    try:
        assert all(acquired)
        res = c.post("/api/scan", json={"domain": "busy.example.com"})
        assert res.status_code == 503
        assert res.headers.get("retry-after") == "10"
    finally:
        for ok in acquired:
            if ok:
                main._scan_slots.release()
    res = c.post("/api/scan", json={"domain": "busy.example.com"})
    assert res.status_code == 200
    assert res.headers.get("cache-control") == "no-store"


def test_rate_limit_identity_ignores_forged_headers_by_default(client):
    c, main = client
    for i in range(3):
        res = c.post("/api/scan", json={"domain": f"site{i}.example.com"},
                     headers={"X-Forwarded-For": f"1.2.3.{i}",
                              "CF-Connecting-IP": f"5.6.7.{i}"})
        assert res.status_code == 200
    # Neither forgeable header created its own bucket.
    assert list(main._hits) == ["testclient"]


def test_rate_limit_identity_uses_cf_header_only_when_trusted(client, monkeypatch):
    c, main = client
    monkeypatch.setattr(main, "TRUST_CLOUDFLARE_IP", True)
    res = c.post("/api/scan", json={"domain": "one.example.com"},
                 headers={"CF-Connecting-IP": "203.0.113.9",
                          "X-Forwarded-For": "1.1.1.1"})
    assert res.status_code == 200
    assert list(main._hits) == ["203.0.113.9"]
    # A malformed CF header falls back to the socket peer, never crashes.
    res = c.post("/api/scan", json={"domain": "two.example.com"},
                 headers={"CF-Connecting-IP": "not-an-ip"})
    assert res.status_code == 200
    assert "testclient" in main._hits


# ---------------------------------------------------------- frontend XSS
def test_frontend_never_interpolates_api_fields_raw():
    js = (Path(__file__).resolve().parents[2] / "frontend" / "app.js").read_text()
    for raw in ("${c.score}", "${c.max}", "${f.points}", "${f.max_points}",
                'class="finding ${esc(f.status)}"',
                'class="badge ${esc(f.status)}"'):
        assert raw not in js
    assert 'class="finding ${statusClass(f.status)}"' in js
    # Redirect note compares hostnames, not a lookalike-prone substring.
    assert 'includes("://"' not in js
    assert "new URL(data.meta.final_url).hostname" in js


# ------------------------------------------- 2026-12-31 round-3 audit
def test_spf_first_all_mechanism_decides():
    # +all first: the later -all is unreachable, this authorises everyone.
    f = _by_id(checks.check_dns(["v=spf1 +all -all"], [], []))["spf"]
    assert f.status == "fail" and f.points == 1
    # -all first: later mechanisms are unreachable, not a false fail.
    f = _by_id(checks.check_dns(["v=spf1 -all ip4:0.0.0.0/0"], [], []))["spf"]
    assert f.status == "pass" and f.points == 7
    f = _by_id(checks.check_dns(["v=spf1 ?all"], [], []))["spf"]
    assert f.status == "warn"


def test_csp_script_src_elem_unsafe_inline_is_weak():
    f = _by_id(checks.check_headers(
        {"Content-Security-Policy":
         "default-src 'self'; script-src-elem 'unsafe-inline'"}))["csp"]
    assert f.status == "warn" and f.points == 5


def test_csp_report_only_is_not_enforced():
    f = _by_id(checks.check_headers(
        {"Content-Security-Policy-Report-Only": "default-src 'self'"}))["csp"]
    assert "report-only" in f.title and f.points == 3


def test_permissions_policy_needs_powerful_feature_restricted():
    f = _by_id(checks.check_headers(
        {"Permissions-Policy": "interest-cohort=()"}))["permissions"]
    assert f.points == 1  # present, but camera/mic/geo unrestricted
    f = _by_id(checks.check_headers(
        {"Permissions-Policy": 'camera=(self "https://example.com")'}))["permissions"]
    assert f.status == "pass"


def test_unobserved_headers_and_dns_are_unknown_not_missing():
    f = checks.check_headers({}, observed=False)
    assert len(f) == 1 and f[0].id == "headers-unknown" and f[0].max_points == 35
    f = _by_id(checks.check_dns([], [], [], unknown={"spf", "dmarc", "caa"}))
    assert all("could not be checked" in f[k].title for k in ("spf", "dmarc", "caa"))


def test_security_txt_needs_real_contact_uri_and_no_html():
    assert not scanner.security_txt_ok(b"Contact: x\n", "text/plain")
    assert not scanner.security_txt_ok(
        b"<!doctype html>\nContact: mailto:a@example.com\n", "text/plain")
    assert scanner.security_txt_ok(
        b"Contact: https://example.com/security\nExpires: 2027-12-31T00:00:00Z\n",
        "text/plain")


def test_http_redirect_must_stay_on_same_site():
    assert scanner._redirects_to_https("https://www.example.com/", "example.com")
    assert scanner._redirects_to_https("https://example.com/", "www.example.com")
    assert not scanner._redirects_to_https("https://evil.example/", "example.com")
    assert not scanner._redirects_to_https("https://example.com.evil.example/", "example.com")
    assert not scanner._redirects_to_https("/login", "example.com")


def test_x_powered_by_version_leak_flagged():
    f = _by_id(checks.check_exposure(
        security_txt=True, server_banner="cloudflare",
        powered_by="PHP/8.1.2"))["server-banner"]
    assert f.status == "warn" and "X-Powered-By" in f.what


def test_dns_records_caa_climbs_to_parent_and_reports_unknown(monkeypatch):
    from app import doh
    def fake_doh(name, rtype):
        if rtype == "CAA" and name == "example.com":
            return ['0 issue "letsencrypt.org"']
        if rtype == "TXT" and name.startswith("_dmarc"):
            raise OSError("SERVFAIL")
        return []
    monkeypatch.setattr(doh, "doh_query", fake_doh)
    # Plain-DNS fallback must also fail for the DMARC lookup to be unknown.
    import dns.resolver
    monkeypatch.setattr(dns.resolver.Resolver, "resolve",
                        lambda self, *a, **k: (_ for _ in ()).throw(
                            dns.exception.Timeout()))
    txt, dmarc, caa, note, unknown = scanner.dns_records("www.example.com")
    assert caa == ['0 issue "letsencrypt.org"']  # inherited from parent
    assert unknown == {"dmarc"} and note


def test_refresh_bypasses_cache_but_not_rate_limit(client):
    c, main = client
    calls = []
    with patch.object(main, "scan", side_effect=lambda d: calls.append(d) or
                      {"domain": d, "score": 1}):
        assert c.post("/api/scan", json={"domain": "example.com"}).status_code == 200
        assert c.post("/api/scan", json={"domain": "example.com"}).status_code == 200
        assert len(calls) == 1  # second was a cache hit
        assert c.post("/api/scan", json={"domain": "example.com",
                                         "refresh": True}).status_code == 200
        assert len(calls) == 2  # refresh re-scanned


def test_robots_txt_served(client):
    c, _main = client
    res = c.get("/robots.txt")
    assert res.status_code == 200 and "Disallow: /api/" in res.text
