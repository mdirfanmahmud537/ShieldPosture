"""Regression tests from the 2026-12-30 deep bug audit."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import checks, scanner  # noqa: E402
from app.validation import ScanError, is_public_ip, normalize_domain  # noqa: E402


# ---------------------------------------------------------- validation/SSRF
@pytest.mark.parametrize("raw", [
    "https://example.com:99999", "https://example.com:abc",
    "example.com..", "https://example.com.:443..",
])
def test_invalid_port_and_double_dot_rejected_not_crash(raw):
    with pytest.raises(ScanError):
        normalize_domain(raw)


def test_long_pasted_url_with_short_domain_accepted():
    assert normalize_domain(
        "https://example.com/" + "a" * 500 + "?x=1") == "example.com"


@pytest.mark.parametrize("ip", [
    "64:ff9b::a9fe:a9fe",   # NAT64 embedding 169.254.169.254 metadata
    "64:ff9b::7f00:1",      # NAT64 embedding 127.0.0.1
    "64:ff9b:1::a9fe:a9fe",  # local-use NAT64
    "::127.0.0.1",          # IPv4-compatible loopback
    "::ffff:127.0.0.1",     # IPv4-mapped loopback
    "2002:7f00:1::1",       # 6to4 embedding loopback
])
def test_embedded_ipv4_ssrf_blocked(ip):
    assert is_public_ip(ip) is False


# ---------------------------------------------------------- headers
def _by_id(findings):
    return {f.id: f for f in findings}


def test_hsts_max_age_zero_is_disabled_not_partial():
    f = _by_id(checks.check_headers(
        {"Strict-Transport-Security": "max-age=0; includeSubDomains"}))
    assert f["hsts"].status == "fail" and f["hsts"].points == 0


def test_hsts_lookalike_directive_ignored():
    f = _by_id(checks.check_headers(
        {"Strict-Transport-Security": "xmax-age=31536000"}))
    assert f["hsts"].points == 0


def test_csp_unsafe_inline_in_style_src_only_is_not_flagged():
    f = _by_id(checks.check_headers({"Content-Security-Policy":
        "default-src 'self'; style-src 'self' 'unsafe-inline'"}))
    assert f["csp"].status == "pass" and f["csp"].points == 10


def test_csp_without_script_policy_is_partial():
    f = _by_id(checks.check_headers(
        {"Content-Security-Policy": "frame-ancestors 'none'"}))
    assert f["csp"].status == "warn" and f["csp"].points == 3
    assert f["frame"].status == "pass"


def test_frame_ancestors_wildcard_is_not_protection():
    f = _by_id(checks.check_headers(
        {"Content-Security-Policy": "default-src 'self'; frame-ancestors *"}))
    assert f["frame"].status == "fail" and f["frame"].points == 0


def test_referrer_policy_fallback_list_last_wins():
    good = _by_id(checks.check_headers({"Referrer-Policy":
        "no-referrer, strict-origin-when-cross-origin"}))
    assert good["referrer"].status == "pass"
    bad = _by_id(checks.check_headers(
        {"Referrer-Policy": "strict-origin, unsafe-url"}))
    assert bad["referrer"].status == "warn" and bad["referrer"].points == 0


def test_permissions_policy_wildcard_is_weak():
    f = _by_id(checks.check_headers({"Permissions-Policy": "camera=*"}))
    assert f["permissions"].points == 0


# ---------------------------------------------------------- cookies/DNS
def test_unobserved_cookies_score_zero_not_full():
    findings = checks.check_cookies([], observed=False)
    assert sum(f.points for f in findings) == 0
    assert findings[0].status == "warn"


def test_cookie_samesite_with_spaces_and_empty_name():
    cookies = checks.parse_cookie_flags(
        ["a=1; Secure; SameSite = Lax", "=orphan; Secure"])
    assert cookies == [{"name": "a", "secure": True,
                        "httponly": False, "samesite": "lax"}]


def test_spf_substring_lookalikes_do_not_pass():
    f = _by_id(checks.check_dns(["v=spf1 include:-all.example.com"], [], []))
    assert f["spf"].points == 4  # present, but no real -all mechanism
    f = _by_id(checks.check_dns(["v=spf1evil -all"], [], []))
    assert f["spf"].points == 0


def test_multiple_spf_and_dmarc_records_invalid():
    f = _by_id(checks.check_dns(
        ["v=spf1 -all", "v=spf1 ~all"],
        ["v=DMARC1; p=reject", "v=DMARC1; p=none"], []))
    assert f["spf"].status == "fail" and f["dmarc"].status == "fail"


def test_dmarc_without_p_policy_and_caa_iodf_only():
    f = _by_id(checks.check_dns(
        [], ["v=DMARC1; sp=reject"], ['0 iodef "mailto:a@example.com"']))
    assert f["dmarc"].points == 2 and f["caa"].points == 2


def test_unobserved_banner_scores_zero():
    findings = checks.check_exposure(security_txt=True, observed=False)
    banner = _by_id(findings)["server-banner"]
    assert banner.points == 0 and banner.status == "warn"


def test_wildcard_hostname_matching_strict():
    assert not checks.hostname_matches("example.com", ["*.com"])
    assert not checks.hostname_matches("a.b.example.com", ["*.*.example.com"])
    assert checks.hostname_matches("www.example.com", ["*.example.com"])


# ---------------------------------------------------------- HTTP parsing
class FakeSocket:
    def __init__(self, data: bytes):
        self.data = data

    def recv(self, n):
        chunk, self.data = self.data[:n], self.data[n:]
        return chunk


def test_read_response_skips_103_and_combines_duplicate_headers():
    raw = (b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\n"
           b"HTTP/1.1 200 OK\r\nContent-Security-Policy: default-src 'self'\r\n"
           b"Content-Security-Policy: frame-ancestors 'none'\r\n"
           b"Content-Length: 2\r\n\r\nokEXTRA")
    status, headers, _, body = scanner._read_response(FakeSocket(raw))
    assert status == 200 and body == b"ok"
    assert "default-src" in headers["content-security-policy"]
    assert "frame-ancestors" in headers["content-security-policy"]


def test_read_response_chunked_decoding():
    raw = (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
           b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n")
    status, _, _, body = scanner._read_response(FakeSocket(raw))
    assert status == 200 and body == b"hello world"


def test_read_response_headers_only_ignores_body():
    raw = b"HTTP/1.1 301 Moved\r\nLocation: https://example.com/\r\n\r\nbody"
    status, headers, _, body = scanner._read_response(
        FakeSocket(raw), headers_only=True)
    assert status == 301 and body == b""
    assert headers["location"].startswith("https://")


# ---------------------------------------------------------- API layer
def test_api_invalid_port_is_400_not_500_and_health():
    from fastapi.testclient import TestClient

    from app.main import app
    client = TestClient(app, raise_server_exceptions=False)
    assert client.get("/health").json()["version"] == "0.1.1"
    res = client.post("/api/scan", json={"domain": "https://example.com:99999"})
    assert res.status_code == 400
    res = client.post("/api/scan", json={"domain": "127.0.0.1"})
    assert res.status_code == 400
    headers = client.get("/").headers
    assert "strict-transport-security" in headers
    assert "'unsafe-inline'" not in headers["content-security-policy"].split(
        "style-src-attr")[0]
