"""Pure check + scoring logic. No network access in this module, so every
rule is unit-testable against fixtures.

Scoring is transparent and weighted to 100:
  TLS/HTTPS 30 · Security headers 35 · Cookies 10 · DNS/email 20 · Exposure 5
Grades: A >= 90, B >= 80, C >= 65, D >= 50, E >= 35, F < 35.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field

CATEGORY_WEIGHTS = {"tls": 30, "headers": 35, "cookies": 10, "dns": 20, "exposure": 5}


@dataclass
class Finding:
    id: str
    category: str
    title: str
    status: str  # pass | warn | fail | info
    points: float
    max_points: float
    what: str
    why: str
    fix: str = ""
    snippet: str = ""

    def as_dict(self) -> dict:
        return self.__dict__.copy()


def grade_for(score: float) -> str:
    for cutoff, grade in [(90, "A"), (80, "B"), (65, "C"), (50, "D"), (35, "E")]:
        if score >= cutoff:
            return grade
    return "F"


def score_findings(findings: list[Finding]) -> dict:
    categories = {}
    for cat, weight in CATEGORY_WEIGHTS.items():
        earned = round(min(weight, max(0.0, sum(
            f.points for f in findings if f.category == cat))), 1)
        categories[cat] = {
            "score": earned,
            "max": weight,
            "percent": round(100 * earned / weight) if weight else 0,
        }
    total = round(min(100.0, max(0.0, sum(c["score"] for c in categories.values()))), 1)
    return {"score": total, "grade": grade_for(total), "categories": categories}


def _csp_directives(csp: str) -> dict[str, list[str]]:
    directives: dict[str, list[str]] = {}
    for part in csp.split(";"):
        tokens = part.strip().lower().split()
        if tokens:
            directives.setdefault(tokens[0], tokens[1:])
    return directives


# ---------------------------------------------------------------- headers
def _h(headers: dict, name: str) -> str:
    return (headers.get(name.lower()) or "").strip()


def check_headers(headers: dict, observed: bool = True) -> list[Finding]:
    if not observed:
        # Homepage could not be fetched: header posture is unknown, not
        # "missing" (same honesty rule as cookies/banner).
        return [Finding("headers-unknown", "headers",
                        "Security headers could not be checked", "warn", 0, 35,
                        "The homepage fetch failed, so response headers are unknown.",
                        "Unknown must not score as configured — or be reported as missing.",
                        "Make sure the homepage answers on HTTPS, then rescan.")]
    h = {k.lower(): v for k, v in headers.items()}
    out: list[Finding] = []

    hsts = _h(h, "strict-transport-security")
    max_age = None
    for part in hsts.split(";"):
        name, sep, value = part.strip().partition("=")
        if sep and name.strip().lower() == "max-age":
            try:
                max_age = int(value.strip().strip('"'))
            except ValueError:
                max_age = None
            break  # browsers honour the first max-age directive
    if hsts and max_age is not None and max_age >= 15552000:  # >= 180 days
        out.append(Finding("hsts", "headers", "HSTS enabled", "pass", 8, 8,
                           f"Strict-Transport-Security is set (max-age={max_age}).",
                           "Browsers will refuse plain HTTP for this site, blocking downgrade attacks."))
    elif hsts and max_age is not None and max_age > 0:
        out.append(Finding("hsts", "headers", "HSTS max-age too short", "warn", 4, 8,
                           f"HSTS is set but max-age={max_age} is under 180 days.",
                           "Short HSTS windows leave gaps where a downgrade attack can work.",
                           "Raise max-age to at least one year.",
                           "Strict-Transport-Security: max-age=31536000; includeSubDomains"))
    else:
        out.append(Finding("hsts", "headers", "HSTS missing or disabled", "fail", 0, 8,
                           "No Strict-Transport-Security header, or max-age=0 disables it.",
                           "Visitors can be downgraded to plain HTTP by a network attacker.",
                           "Add the HSTS header on HTTPS responses.",
                           "Strict-Transport-Security: max-age=31536000; includeSubDomains"))

    csp = _h(h, "content-security-policy")
    directives = _csp_directives(csp)
    # Effective script policy: script-src, else default-src. unsafe-inline in
    # style-src alone does not weaken script execution and must not be flagged.
    script_src = directives.get("script-src", directives.get("default-src"))
    # script-src-elem/-attr override script-src for script elements and
    # inline event handlers, so an unsafe allowance there re-opens XSS
    # even when script-src itself looks strict.
    elem_src = directives.get("script-src-elem", script_src)
    attr_src = directives.get("script-src-attr", script_src)
    # A bare scheme source (https:, data:, blob:) is a wildcard in effect:
    # scripts may load from any origin with that scheme.
    unsafe_script = {"'unsafe-inline'", "'unsafe-eval'", "*",
                     "https:", "http:", "data:", "blob:"}
    script_weak = any(
        src is not None and (unsafe_script & set(src))
        for src in (script_src, elem_src, attr_src))
    if csp and script_src is not None and not script_weak:
        out.append(Finding("csp", "headers", "Content-Security-Policy present", "pass", 10, 10,
                           "A CSP header restricts scripts without unsafe-inline/unsafe-eval.",
                           "CSP limits where scripts can load from, blunting XSS impact."))
    elif csp and (script_src is not None or elem_src is not None):
        out.append(Finding("csp", "headers", "CSP allows unsafe script execution", "warn", 5, 10,
                           "The script policy includes 'unsafe-inline', 'unsafe-eval', * or a bare scheme source (https:/data:/blob:).",
                           "Those allowances let injected or arbitrary-origin scripts run, weakening XSS defence.",
                           "Move inline scripts to files and drop the unsafe allowances.",
                           "Content-Security-Policy: default-src 'self'; script-src 'self'"))
    elif csp:
        out.append(Finding("csp", "headers", "CSP does not restrict scripts", "warn", 3, 10,
                           "A CSP header is set but has no script-src or default-src.",
                           "Without a script policy, CSP does not blunt XSS script execution.",
                           "Add a restrictive default-src/script-src.",
                           "Content-Security-Policy: default-src 'self'; script-src 'self'"))
    elif _h(h, "content-security-policy-report-only"):
        out.append(Finding("csp", "headers", "CSP is report-only (not enforced)", "warn", 3, 10,
                           "Only Content-Security-Policy-Report-Only is set; browsers report violations but block nothing.",
                           "Report-only is a good trial step, but it does not blunt XSS until enforced.",
                           "Once reports are clean, rename the header to Content-Security-Policy.",
                           "Content-Security-Policy: default-src 'self'"))
    else:
        out.append(Finding("csp", "headers", "Content-Security-Policy missing", "fail", 0, 10,
                           "No Content-Security-Policy header.",
                           "Without CSP, any XSS flaw can run arbitrary script in visitors' browsers.",
                           "Start with a restrictive policy and loosen only what breaks.",
                           "Content-Security-Policy: default-src 'self'"))

    xcto = _h(h, "x-content-type-options").lower()
    out.append(Finding("xcto", "headers",
                       "X-Content-Type-Options: nosniff" if xcto == "nosniff" else "X-Content-Type-Options missing",
                       "pass" if xcto == "nosniff" else "fail",
                       5 if xcto == "nosniff" else 0, 5,
                       "Browsers are told not to MIME-sniff responses." if xcto == "nosniff"
                       else "No X-Content-Type-Options: nosniff header.",
                       "MIME sniffing can turn an uploaded file into executable script.",
                       "" if xcto == "nosniff" else "Add the nosniff header.",
                       "" if xcto == "nosniff" else "X-Content-Type-Options: nosniff"))

    frame = _h(h, "x-frame-options").upper()
    ancestors = directives.get("frame-ancestors")
    # frame-ancestors * (or a bare scheme) allows framing by anyone: no protection.
    ancestors_ok = bool(ancestors) and not (
        {"*", "http:", "https:"} & set(ancestors))
    frame_ok = frame in ("DENY", "SAMEORIGIN") or ancestors_ok
    out.append(Finding("frame", "headers",
                       "Clickjacking protection present" if frame_ok else "Clickjacking protection missing",
                       "pass" if frame_ok else "fail", 5 if frame_ok else 0, 5,
                       "The page cannot be framed by other sites." if frame_ok
                       else "No X-Frame-Options or CSP frame-ancestors.",
                       "Without it, attackers can embed your page in a fake UI (clickjacking).",
                       "" if frame_ok else "Deny framing unless you need embeds.",
                       "" if frame_ok else "X-Frame-Options: DENY"))

    ref = _h(h, "referrer-policy").lower()
    known_ref = ("no-referrer", "same-origin", "strict-origin",
                 "strict-origin-when-cross-origin", "no-referrer-when-downgrade",
                 "origin", "origin-when-cross-origin", "unsafe-url")
    ref_tokens = [t.strip() for t in ref.split(",") if t.strip() in known_ref]
    ref_effective = ref_tokens[-1] if ref_tokens else ""
    ref_ok = ref_effective in known_ref[:5]
    out.append(Finding("referrer", "headers",
                       "Referrer-Policy set" if ref_ok else "Referrer-Policy missing/weak",
                       "pass" if ref_ok else "warn", 4 if ref_ok else 0, 4,
                       f"Referrer-Policy: {ref}" if ref else "No Referrer-Policy header.",
                       "A strict policy stops full URLs leaking to third-party sites.",
                       "" if ref_ok else "Set a strict referrer policy.",
                       "" if ref_ok else "Referrer-Policy: strict-origin-when-cross-origin"))

    perm = _h(h, "permissions-policy")
    # Parse feature=allowlist pairs. A pass requires a powerful feature
    # (camera/microphone/geolocation) actually restricted; an unrelated
    # directive such as interest-cohort=() must not claim that credit,
    # and any feature granted to * (all origins) makes it weak.
    perm_features = {}
    for name, value in re.findall(r"([a-zA-Z-]+)\s*=\s*(\([^)]*\)|\*|self|'self'|\"[^\"]*\")", perm):
        perm_features[name.lower()] = value.replace(" ", "")
    perm_wildcard = any(v in ("*", "(*)") or v.startswith("(*")
                        for v in perm_features.values())
    powerful = ("camera", "microphone", "geolocation")
    restricted = [f for f in powerful
                  if perm_features.get(f, "").startswith(("()", "(self"))]
    perm_ok = bool(restricted) and not perm_wildcard
    if perm_ok:
        perm_title, perm_status, perm_points = "Permissions-Policy set", "pass", 3
        perm_what = ("Browser features restricted: "
                     + ", ".join(restricted) + ".")
    elif perm_wildcard:
        perm_title, perm_status, perm_points = "Permissions-Policy missing/weak", "warn", 0
        perm_what = "Permissions-Policy grants a feature to all origins (*)."
    elif perm:
        perm_title, perm_status, perm_points = "Permissions-Policy does not restrict powerful features", "warn", 1
        perm_what = "Permissions-Policy is set but does not restrict camera, microphone or geolocation."
    else:
        perm_title, perm_status, perm_points = "Permissions-Policy missing/weak", "warn", 0
        perm_what = "No Permissions-Policy header."
    out.append(Finding("permissions", "headers", perm_title, perm_status,
                       perm_points, 3, perm_what,
                       "Restricting powerful browser features limits damage from injected content.",
                       "" if perm_ok else "Disable features you do not use.",
                       "" if perm_ok else "Permissions-Policy: camera=(), microphone=(), geolocation=()"))
    return out


# ---------------------------------------------------------------- cookies
def parse_cookie_flags(set_cookie_values: list[str]) -> list[dict]:
    """Return name + flags only. Cookie *values* are discarded immediately."""
    cookies = []
    for raw in set_cookie_values:
        parts = [p.strip() for p in raw.split(";")]
        if not parts or "=" not in parts[0]:
            continue
        name = parts[0].split("=", 1)[0].strip()
        if not name:
            continue
        attrs = {p.split("=", 1)[0].strip().lower() for p in parts[1:]}
        samesite = next((p.split("=", 1)[1].strip().lower()
                         for p in parts[1:]
                         if p.split("=", 1)[0].strip().lower() == "samesite"
                         and "=" in p), None)
        cookies.append({
            "name": name,
            "secure": "secure" in attrs,
            "httponly": "httponly" in attrs,
            "samesite": samesite,
        })
    return cookies


def check_cookies(cookies: list[dict], observed: bool = True) -> list[Finding]:
    if not observed:
        # Homepage could not be fetched: cookie posture is unknown, not perfect.
        return [Finding("cookies-unknown", "cookies", "Cookies could not be checked",
                        "warn", 0, 10,
                        "The homepage fetch failed, so cookie flags are unknown.",
                        "Unknown must not score as configured.",
                        "Make sure the homepage answers on HTTPS, then rescan.")]
    if not cookies:
        return [Finding("cookies-none", "cookies", "No cookies set on homepage", "pass", 10, 10,
                        "The homepage sets no cookies, so there is nothing to misconfigure.",
                        "Fewer cookies means a smaller tracking/session attack surface.")]
    total = len(cookies)
    secure = sum(c["secure"] for c in cookies)
    httponly = sum(c["httponly"] for c in cookies)
    samesite = sum(1 for c in cookies if c["samesite"] in ("lax", "strict"))
    none_without_secure = sum(1 for c in cookies
                              if c["samesite"] == "none" and not c["secure"])
    out = []
    for fid, label, count, pts, why, snippet in [
        ("cookie-secure", "Secure flag", secure, 4,
         "Cookies without Secure can leak over plain HTTP.", "Set-Cookie: session=…; Secure; HttpOnly; SameSite=Lax"),
        ("cookie-httponly", "HttpOnly flag", httponly, 3,
         "Cookies without HttpOnly are readable by JavaScript (XSS can steal sessions).", "Set-Cookie: session=…; Secure; HttpOnly; SameSite=Lax"),
        ("cookie-samesite", "SameSite attribute", samesite, 3,
         "SameSite limits cross-site cookie sending, reducing CSRF risk.", "Set-Cookie: session=…; Secure; HttpOnly; SameSite=Lax"),
    ]:
        earned = round(pts * count / total, 1)
        status = "pass" if count == total else ("warn" if count else "fail")
        out.append(Finding(fid, "cookies", f"{label} on {count}/{total} cookies", status,
                           earned, pts,
                           f"{count} of {total} homepage cookies use {label}."
                           + (f" {none_without_secure} cookie(s) use SameSite=None without Secure, which browsers reject."
                              if fid == "cookie-samesite" and none_without_secure else ""), why,
                           "" if count == total else f"Add {label} to every cookie that does not strictly need otherwise.",
                           "" if count == total else snippet))
    return out


# ---------------------------------------------------------------- DNS
def check_dns(txt_records: list[str], dmarc_records: list[str],
              caa_records: list[str],
              unknown: frozenset | set = frozenset()) -> list[Finding]:
    """unknown names record types ("spf"/"dmarc"/"caa") whose lookup
    failed (SERVFAIL/timeout): those score 0 as *unknown*, never as
    "missing", which would blame the domain for a resolver failure."""
    out: list[Finding] = []
    if "spf" in unknown:
        out.append(Finding("spf", "dns", "SPF could not be checked", "warn", 0, 7,
                           "The TXT lookup failed, so SPF is unknown.",
                           "Unknown must not be reported as missing.",
                           "Rescan in a few minutes."))
        txt_records = []
    if "dmarc" in unknown:
        dmarc_records = []
    if "caa" in unknown:
        caa_records = []
    spf = [] if "spf" in unknown else [r for r in txt_records
           if r.strip().lower() == "v=spf1" or r.strip().lower().startswith("v=spf1 ")]
    if len(spf) > 1:
        out.append(Finding("spf", "dns", "Multiple SPF records (invalid)", "fail", 1, 7,
                           f"{len(spf)} v=spf1 TXT records found; receivers treat this as an error.",
                           "RFC 7208 allows exactly one SPF record per domain.",
                           "Merge them into a single v=spf1 record.",
                           "v=spf1 include:_spf.your-provider.com -all"))
    elif spf:
        tokens = spf[0].lower().split()

        def _authorizes_everyone(token: str) -> bool:
            # ip4:0.0.0.0/0, ip6::/0 and a/0-style mechanisms authorise
            # every sender exactly like +all, whatever -all follows them.
            mech = token.lstrip("+-~?")
            if mech.startswith(("ip4:", "ip6:")):
                try:
                    return ipaddress.ip_network(
                        mech[4:], strict=False).prefixlen == 0
                except ValueError:
                    return False
            return mech.split("/")[0] in ("a", "mx", "ptr") \
                and (mech.endswith("/0") or "//0" in mech)

        # Mechanisms are evaluated left to right and the first matching
        # "all" ends evaluation: "+all -all" authorises everyone (the
        # -all is unreachable), while "-all ip4:0.0.0.0/0" does not.
        first_all = next((t for t in tokens
                          if t.lstrip("+-~?") == "all"), None)
        before_all = tokens[:tokens.index(first_all)] if first_all else tokens
        if any(_authorizes_everyone(t) for t in before_all):
            out.append(Finding("spf", "dns", "SPF authorises every sender", "fail", 1, 7,
                               f"SPF: {spf[0][:120]}",
                               "A /0 mechanism (e.g. ip4:0.0.0.0/0) authorises every server on the internet to send as you, like +all.",
                               "List only your real senders and end with -all.",
                               "v=spf1 include:_spf.your-provider.com -all"))
        elif first_all in ("-all", "~all"):
            out.append(Finding("spf", "dns", "SPF record present", "pass", 7, 7,
                               f"SPF: {spf[0][:120]}",
                               "SPF lists which servers may send mail for your domain, reducing spoofing."))
        elif first_all in ("+all", "all"):
            out.append(Finding("spf", "dns", "SPF allows anyone (+all)", "fail", 1, 7,
                               f"SPF: {spf[0][:120]}",
                               "+all authorises every server on the internet to send as you.",
                               "End the record with -all (hard fail) or ~all (soft fail).",
                               "v=spf1 include:_spf.your-provider.com -all"))
        elif first_all is not None:  # ?all (neutral)
            out.append(Finding("spf", "dns", "SPF present but neutral (?all)", "warn", 4, 7,
                               f"SPF: {spf[0][:120]}",
                               "?all tells receivers to draw no conclusion about unauthorised senders.",
                               "End the record with -all.",
                               "v=spf1 include:_spf.your-provider.com -all"))
        elif any(t.startswith("redirect=") for t in tokens):
            out.append(Finding("spf", "dns", "SPF redirects to another domain", "warn", 4, 7,
                               f"SPF: {spf[0][:120]}",
                               "The effective policy lives in the redirect target, which this check does not follow.",
                               "Confirm the redirect target ends with -all."))
        else:
            out.append(Finding("spf", "dns", "SPF present but no -all/~all", "warn", 4, 7,
                               f"SPF: {spf[0][:120]}",
                               "Without an all-mechanism, receivers cannot judge unauthorised senders.",
                               "End the record with -all.",
                               "v=spf1 include:_spf.your-provider.com -all"))
    elif "spf" in unknown:
        pass  # unknown finding already added above
    else:
        out.append(Finding("spf", "dns", "SPF record missing", "fail", 0, 7,
                           "No v=spf1 TXT record found.",
                           "Anyone can spoof mail from your domain more easily.",
                           "Publish an SPF record naming your real mail provider.",
                           "v=spf1 include:_spf.your-provider.com -all"))

    dmarc = [r for r in dmarc_records
             if r.strip().lower() == "v=dmarc1" or r.strip().lower().startswith("v=dmarc1;")
             or r.strip().lower().startswith("v=dmarc1 ")]
    tags: dict[str, str] = {}
    if len(dmarc) == 1:
        for part in dmarc[0].split(";"):
            name, sep, value = part.strip().partition("=")
            if sep:
                tags.setdefault(name.strip().lower(), value.strip().lower())
    policy = tags.get("p", "")
    if len(dmarc) > 1:
        out.append(Finding("dmarc", "dns", "Multiple DMARC records (invalid)", "fail", 1, 8,
                           f"{len(dmarc)} _dmarc TXT records found; receivers ignore invalid sets.",
                           "RFC 7489 allows exactly one DMARC record.",
                           "Keep a single v=DMARC1 record.",
                           "v=DMARC1; p=quarantine; rua=mailto:dmarc@yourdomain.com"))
    elif policy in ("quarantine", "reject"):
        # pct=0 applies the policy to no mail at all; pct<100 and sp=none
        # leave part of the domain unenforced. None of those is a full pass.
        pct_raw = tags.get("pct")
        try:
            pct = int(pct_raw) if pct_raw is not None else 100
            if not 0 <= pct <= 100:
                raise ValueError
        except ValueError:
            pct = None
        if pct is None:
            out.append(Finding("dmarc", "dns", "DMARC pct= value is invalid", "warn", 2, 8,
                               f"DMARC: {dmarc[0][:120]}",
                               "An invalid pct= tag can make receivers ignore the record.",
                               "Set pct to a number from 0 to 100 (100 for full enforcement).",
                               "v=DMARC1; p=quarantine; rua=mailto:dmarc@yourdomain.com"))
        elif pct == 0:
            out.append(Finding("dmarc", "dns", f"DMARC p={policy} but pct=0 (not applied)", "warn", 4, 8,
                               f"DMARC: {dmarc[0][:120]}",
                               "pct=0 tells receivers to apply the policy to 0% of mail, so spoofed mail is still delivered.",
                               "Raise pct to 100 once reports look clean.",
                               "v=DMARC1; p=quarantine; pct=100; rua=mailto:dmarc@yourdomain.com"))
        elif pct < 100:
            out.append(Finding("dmarc", "dns", f"DMARC partially applied (p={policy}, pct={pct})", "warn", 6, 8,
                               f"DMARC: {dmarc[0][:120]}",
                               f"Only {pct}% of failing mail gets the p={policy} treatment.",
                               "Raise pct to 100 once reports look clean.",
                               "v=DMARC1; p=quarantine; pct=100; rua=mailto:dmarc@yourdomain.com"))
        elif tags.get("sp") == "none":
            out.append(Finding("dmarc", "dns", f"DMARC enforced (p={policy}) but subdomains unprotected (sp=none)", "warn", 6, 8,
                               f"DMARC: {dmarc[0][:120]}",
                               "sp=none leaves subdomain spoofing unenforced even though the main domain is protected.",
                               "Set sp=quarantine or sp=reject, or remove sp to inherit p=.",
                               "v=DMARC1; p=quarantine; sp=quarantine; rua=mailto:dmarc@yourdomain.com"))
        else:
            out.append(Finding("dmarc", "dns", f"DMARC enforced (p={policy})", "pass", 8, 8,
                               f"DMARC: {dmarc[0][:120]}",
                               "Receivers quarantine/reject mail that fails SPF/DKIM alignment."))
    elif policy == "none":
        out.append(Finding("dmarc", "dns", "DMARC monitor-only (p=none)", "warn", 4, 8,
                           f"DMARC: {dmarc[0][:120]}",
                           "p=none only reports; spoofed mail is still delivered.",
                           "After checking reports, move to p=quarantine, then p=reject.",
                           "v=DMARC1; p=quarantine; rua=mailto:dmarc@yourdomain.com"))
    elif dmarc:
        out.append(Finding("dmarc", "dns", "DMARC record has no valid p= policy", "warn", 2, 8,
                           f"DMARC: {dmarc[0][:120]}",
                           "Without a valid p= tag, receivers apply no DMARC policy.",
                           "Set p=none, p=quarantine or p=reject.",
                           "v=DMARC1; p=quarantine; rua=mailto:dmarc@yourdomain.com"))
    elif "dmarc" in unknown:
        out.append(Finding("dmarc", "dns", "DMARC could not be checked", "warn", 0, 8,
                           "The _dmarc TXT lookup failed, so DMARC is unknown.",
                           "Unknown must not be reported as missing.",
                           "Rescan in a few minutes."))
    else:
        out.append(Finding("dmarc", "dns", "DMARC record missing", "fail", 0, 8,
                           "No _dmarc TXT record found.",
                           "Without DMARC, receivers have no instruction for spoofed mail.",
                           "Publish a DMARC record, starting at p=none to collect reports.",
                           "v=DMARC1; p=none; rua=mailto:dmarc@yourdomain.com"))

    caa_tags = set()
    for record in caa_records:
        parts = record.replace('"', " ").split()
        if len(parts) >= 2:
            caa_tags.add(parts[1].lower())
    if "issue" in caa_tags:
        out.append(Finding("caa", "dns", "CAA record present", "pass", 5, 5,
                           f"CAA: {caa_records[0][:120]}",
                           "CAA limits which certificate authorities may issue certs for you."))
    elif "issuewild" in caa_tags:
        out.append(Finding("caa", "dns", "CAA restricts wildcards only (issuewild)", "warn", 3, 5,
                           f"CAA: {caa_records[0][:120]}",
                           "issuewild limits wildcard certificates, but any CA may still issue for the domain itself.",
                           "Add an issue record naming your certificate authority.",
                           '0 issue "letsencrypt.org"'))
    elif caa_records:
        out.append(Finding("caa", "dns", "CAA present but does not restrict issuance", "warn", 2, 5,
                           f"CAA: {caa_records[0][:120]}",
                           "An iodef-only CAA record reports issuance but does not limit which CAs may issue.",
                           "Add an issue record naming your certificate authority.",
                           '0 issue "letsencrypt.org"'))
    elif "caa" in unknown:
        out.append(Finding("caa", "dns", "CAA could not be checked", "warn", 0, 5,
                           "The CAA lookup failed, so CAA is unknown.",
                           "Unknown must not be reported as missing.",
                           "Rescan in a few minutes."))
    else:
        out.append(Finding("caa", "dns", "CAA record missing", "warn", 0, 5,
                           "No CAA record found; any CA may issue certificates for this domain.",
                           "A CAA record reduces mis-issuance risk.",
                           "Add a CAA record naming your certificate authority.",
                           '0 issue "letsencrypt.org"'))
    return out


# ---------------------------------------------------------------- TLS
def hostname_matches(hostname: str, san_dns: list[str]) -> bool:
    host = hostname.lower().rstrip(".")
    for pattern in san_dns:
        p = pattern.lower().rstrip(".")
        if p == host:
            return True
        # Wildcard covers exactly one left-most label, and the remainder must
        # be a real domain (*.example.com, never *.com or *.*.example.com).
        if p.startswith("*.") and "*" not in p[2:] and p[2:].count(".") >= 1:
            suffix = p[1:]  # ".example.com"
            if host.endswith(suffix) and "." not in host[: -len(suffix)] \
                    and host[: -len(suffix)]:
                return True
    return False


def check_tls(*, https_ok: bool, http_redirects_to_https: bool,
              cert_valid: bool, days_until_expiry: int | None,
              tls_version: str | None, hostname_ok: bool,
              issuer: str = "") -> list[Finding]:
    out: list[Finding] = []
    out.append(Finding("https", "tls",
                       "HTTPS works" if https_ok else "HTTPS does not work",
                       "pass" if https_ok else "fail", 10 if https_ok else 0, 10,
                       "The site answers on https:// with a completed TLS handshake." if https_ok
                       else "Could not complete a TLS handshake on port 443.",
                       "HTTPS encrypts traffic and proves the server's identity.",
                       "" if https_ok else "Install a valid certificate (e.g. Let's Encrypt) and serve HTTPS."))
    out.append(Finding("http-redirect", "tls",
                       "HTTP redirects to HTTPS" if http_redirects_to_https else "HTTP does not redirect to HTTPS",
                       "pass" if http_redirects_to_https else "warn",
                       5 if http_redirects_to_https else 0, 5,
                       "Plain-HTTP requests are redirected to HTTPS." if http_redirects_to_https
                       else "http:// did not redirect to https:// (or did not answer).",
                       "Redirecting HTTP prevents visitors landing on an unencrypted page.",
                       "" if http_redirects_to_https else "Redirect all HTTP traffic to HTTPS at the server/CDN."))
    if cert_valid and hostname_ok:
        out.append(Finding("cert", "tls", "Certificate valid for this hostname", "pass", 8, 8,
                           f"Issuer: {issuer or 'unknown'}. Hostname matches the certificate.",
                           "A valid, matching certificate prevents browser warnings and MITM."))
    else:
        out.append(Finding("cert", "tls", "Certificate problem", "fail", 0, 8,
                           "Certificate is expired, self-signed, untrusted, or for another hostname.",
                           "Browsers warn visitors away; attackers can impersonate the site.",
                           "Renew/replace the certificate so it is trusted and matches the hostname."))
    if days_until_expiry is None:
        out.append(Finding("cert-expiry", "tls", "Certificate expiry unknown", "warn", 0, 4,
                           "Could not read the certificate expiry date.",
                           "Expired certificates take sites offline for visitors."))
    elif days_until_expiry > 30:
        out.append(Finding("cert-expiry", "tls", f"Certificate valid for {days_until_expiry} more days",
                           "pass", 4, 4, f"Expires in {days_until_expiry} days.",
                           "Plenty of margin before expiry."))
    elif days_until_expiry >= 0:
        out.append(Finding("cert-expiry", "tls", f"Certificate expires in {days_until_expiry} days",
                           "warn", 2, 4, f"Only {days_until_expiry} days left.",
                           "Renew now and automate renewal to avoid an outage.",
                           "Enable auto-renewal (certbot / your host's managed certificates)."))
    else:
        out.append(Finding("cert-expiry", "tls", "Certificate expired", "fail", 0, 4,
                           f"Expired {-days_until_expiry} days ago.",
                           "Visitors see a full-page browser warning.",
                           "Renew the certificate immediately."))
    modern = tls_version in ("TLSv1.3", "TLSv1.2")
    out.append(Finding("tls-version", "tls",
                       f"Modern TLS ({tls_version})" if modern else f"Old/unknown TLS ({tls_version or 'unknown'})",
                       "pass" if modern else "warn", 3 if modern else 0, 3,
                       f"Negotiated {tls_version}." if tls_version else "TLS version unknown.",
                       "TLS 1.2+ avoids known weaknesses in older protocol versions.",
                       "" if modern else "Disable TLS below 1.2 on the server."))
    return out


def check_exposure(*, security_txt: bool | None, server_banner: str = "",
                   powered_by: str = "",
                   observed: bool = True) -> list[Finding]:
    # security_txt=None means the fetch itself failed (unknown), which
    # must not be reported as "missing".
    if security_txt is None:
        sec_finding = Finding(
            "security-txt", "exposure", "security.txt could not be checked",
            "warn", 0, 3,
            "Fetching /.well-known/security.txt failed, so its presence is unknown.",
            "Unknown must not be reported as missing.",
            "Rescan in a few minutes.")
    else:
        sec_finding = Finding(
            "security-txt", "exposure",
            "security.txt present" if security_txt else "security.txt missing",
            "pass" if security_txt else "warn", 3 if security_txt else 0, 3,
            "/.well-known/security.txt tells researchers how to report issues." if security_txt
            else "No /.well-known/security.txt (or legacy /security.txt) found.",
            "A contact path turns found vulnerabilities into private reports.",
            "" if security_txt else "Publish a security.txt with a contact address and an Expires date about a year ahead; renew it yearly.",
            "" if security_txt else "Contact: mailto:security@yourdomain.com\nExpires: 2027-12-31T00:00:00Z")
    out = [sec_finding]
    banner = (server_banner or "").strip()
    powered = (powered_by or "").strip()
    if not observed:
        out.append(Finding("server-banner", "exposure", "Server banner could not be checked",
                           "warn", 0, 2,
                           "The homepage fetch failed, so the Server banner is unknown.",
                           "Unknown must not score as hidden.",
                           "Make sure the homepage answers on HTTPS, then rescan."))
        return out
    leaks = [f"{name}: {value[:80]}" for name, value in
             (("Server", banner), ("X-Powered-By", powered))
             if value and any(ch.isdigit() for ch in value)]
    shown = "; ".join(part for part in (
        f"Server: {banner[:80]}" if banner else "",
        f"X-Powered-By: {powered[:80]}" if powered else "") if part)
    out.append(Finding("server-banner", "exposure",
                       "Server banner hides version" if not leaks else "Server banner reveals version",
                       "pass" if not leaks else "warn",
                       2 if not leaks else 0, 2,
                       shown or "No Server/X-Powered-By banner sent.",
                       "Version banners help attackers pick known exploits.",
                       "" if not leaks else "Suppress version details in the Server and X-Powered-By headers."))
    return out
