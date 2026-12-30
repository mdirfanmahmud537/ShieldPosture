import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import checks  # noqa: E402
from app.validation import ScanError, is_public_ip, normalize_domain  # noqa: E402

GOOD_HEADERS = {
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
}


# ------------------------------------------------------------- validation
@pytest.mark.parametrize("raw,expected", [
    ("example.com", "example.com"),
    ("HTTPS://Example.COM/path?q=1", "example.com"),
    ("sub.example.co.uk", "sub.example.co.uk"),
    ("example.com:443", "example.com"),
])
def test_normalize_domain_ok(raw, expected):
    assert normalize_domain(raw) == expected


@pytest.mark.parametrize("raw", [
    "", "localhost", "127.0.0.1", "169.254.169.254", "10.0.0.5",
    "https://user:pass@example.com", "example.com:8080", "ftp://example.com",
    "-bad.com", "bad..com", "example.123",
])
def test_normalize_domain_rejects(raw):
    with pytest.raises(ScanError):
        normalize_domain(raw)


@pytest.mark.parametrize("ip,public", [
    ("93.184.216.34", True), ("8.8.8.8", True), ("2606:2800:220:1:248:1893:25c8:1946", True),
    ("127.0.0.1", False), ("10.1.2.3", False), ("172.16.0.1", False),
    ("192.168.1.1", False), ("169.254.169.254", False), ("::1", False),
    ("fe80::1", False), ("100.64.0.1", False), ("0.0.0.0", False),
    ("224.0.0.1", False), ("not-an-ip", False),
])
def test_ssrf_ip_guard(ip, public):
    assert is_public_ip(ip) is public


# ------------------------------------------------------------- headers
def test_good_headers_full_marks():
    findings = checks.check_headers(GOOD_HEADERS)
    assert sum(f.points for f in findings) == 35
    assert all(f.status == "pass" for f in findings)


def test_missing_headers_zero():
    findings = checks.check_headers({})
    assert sum(f.points for f in findings) == 0


def test_weak_csp_and_short_hsts_partial():
    findings = {f.id: f for f in checks.check_headers({
        "Strict-Transport-Security": "max-age=3600",
        "Content-Security-Policy": "default-src 'self' 'unsafe-inline'",
    })}
    assert findings["hsts"].status == "warn" and findings["hsts"].points == 4
    assert findings["csp"].status == "warn" and findings["csp"].points == 5
    # frame-ancestors absent and no X-Frame-Options -> fail
    assert findings["frame"].status == "fail"


def test_frame_ancestors_counts_as_clickjacking_protection():
    findings = {f.id: f for f in checks.check_headers(
        {"Content-Security-Policy": "frame-ancestors 'self'"})}
    assert findings["frame"].status == "pass"


# ------------------------------------------------------------- cookies
def test_cookie_parsing_discards_values():
    cookies = checks.parse_cookie_flags(
        ["session=SECRETVALUE; Secure; HttpOnly; SameSite=Lax; Path=/"])
    assert cookies == [{"name": "session", "secure": True,
                        "httponly": True, "samesite": "lax"}]
    assert "SECRETVALUE" not in str(cookies)


def test_cookie_scoring():
    none = checks.check_cookies([])
    assert sum(f.points for f in none) == 10
    bad = checks.check_cookies([{"name": "a", "secure": False,
                                 "httponly": False, "samesite": None}])
    assert sum(f.points for f in bad) == 0
    half = checks.check_cookies([
        {"name": "a", "secure": True, "httponly": True, "samesite": "strict"},
        {"name": "b", "secure": False, "httponly": False, "samesite": None},
    ])
    assert sum(f.points for f in half) == 5.0


# ------------------------------------------------------------- DNS
def test_dns_good():
    findings = checks.check_dns(
        ["v=spf1 include:_spf.example.com -all"],
        ["v=DMARC1; p=reject; rua=mailto:d@example.com"],
        ['0 issue "letsencrypt.org"'])
    assert sum(f.points for f in findings) == 20


def test_dns_bad_spf_plus_all_and_dmarc_none():
    findings = {f.id: f for f in checks.check_dns(
        ["v=spf1 +all"], ["v=DMARC1; p=none"], [])}
    assert findings["spf"].status == "fail"
    assert findings["dmarc"].status == "warn"
    assert findings["caa"].points == 0


def test_dns_missing():
    assert sum(f.points for f in checks.check_dns([], [], [])) == 0


# ------------------------------------------------------------- TLS / exposure
def test_tls_good_and_expired():
    good = checks.check_tls(https_ok=True, http_redirects_to_https=True,
                            cert_valid=True, days_until_expiry=80,
                            tls_version="TLSv1.3", hostname_ok=True, issuer="LE")
    assert sum(f.points for f in good) == 30
    expired = {f.id: f for f in checks.check_tls(
        https_ok=True, http_redirects_to_https=False, cert_valid=False,
        days_until_expiry=-3, tls_version="TLSv1.0", hostname_ok=False)}
    assert expired["cert"].status == "fail"
    assert expired["cert-expiry"].status == "fail"
    assert expired["tls-version"].status == "warn"


def test_hostname_matching():
    assert checks.hostname_matches("example.com", ["example.com"])
    assert checks.hostname_matches("www.example.com", ["*.example.com"])
    assert not checks.hostname_matches("a.b.example.com", ["*.example.com"])
    assert not checks.hostname_matches("evil-example.com", ["example.com"])


def test_exposure():
    good = checks.check_exposure(security_txt=True, server_banner="cloudflare")
    assert sum(f.points for f in good) == 5
    bad = checks.check_exposure(security_txt=False, server_banner="Apache/2.4.49")
    assert sum(f.points for f in bad) == 0


# ------------------------------------------------------------- scoring
def test_weights_sum_to_100():
    assert sum(checks.CATEGORY_WEIGHTS.values()) == 100


@pytest.mark.parametrize("score,grade", [
    (100, "A"), (90, "A"), (89.9, "B"), (80, "B"), (65, "C"),
    (50, "D"), (35, "E"), (34.9, "F"), (0, "F"),
])
def test_grade_bands(score, grade):
    assert checks.grade_for(score) == grade


def test_perfect_site_scores_100():
    findings = []
    findings += checks.check_tls(https_ok=True, http_redirects_to_https=True,
                                 cert_valid=True, days_until_expiry=90,
                                 tls_version="TLSv1.3", hostname_ok=True)
    findings += checks.check_headers(GOOD_HEADERS)
    findings += checks.check_cookies([])
    findings += checks.check_dns(["v=spf1 -all"], ["v=DMARC1; p=reject"],
                                 ['0 issue "letsencrypt.org"'])
    findings += checks.check_exposure(security_txt=True, server_banner="")
    result = checks.score_findings(findings)
    assert result["score"] == 100 and result["grade"] == "A"
