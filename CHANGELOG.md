# Changelog

## 0.1.1 — 2026-12-30 (deep bug audit)

- **SSRF:** NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`) and IPv4-compatible
  (`::127.0.0.1`) addresses are now rejected — they could embed a
  private/metadata IPv4 while looking globally routable. Embedded IPv4 in
  mapped/6to4/Teredo forms is validated too.
- **Input:** invalid ports (`example.com:99999`) return HTTP 400 instead of
  500; long pasted URLs with a short hostname are accepted; `example.com..`
  is rejected.
- **Scoring accuracy:** HSTS `max-age=0` (disabled) no longer earns partial
  points; CSP is judged on its script policy (`unsafe-inline` in `style-src`
  alone is not flagged, a CSP with no script policy earns only partial
  points); `frame-ancestors *` is not clickjacking protection;
  Referrer-Policy fallback lists and Permissions-Policy wildcards are parsed
  properly; SPF/DMARC/CAA parsing is token-accurate and multiple SPF/DMARC
  records are flagged invalid.
- **Honesty:** when the homepage cannot be fetched, cookie and Server-banner
  checks report "unknown" with 0 points instead of full marks.
- **HTTP parsing:** 1xx interim responses (103 Early Hints) are skipped,
  duplicate headers are combined, Content-Length/chunked bodies stop
  promptly instead of waiting for a timeout, redirect Locations are
  percent-encoded before use, https→http downgrade redirects are not
  followed, and `security.txt` must be a real text file with a `Contact:`
  line (soft-404 pages no longer pass).
- **TLS:** a transient verified-handshake failure retries other resolved
  IPs before reporting a certificate problem.
- **API/frontend:** bounded cache/rate-limit memory, cache hits do not
  consume the rate limit, `Retry-After` on 429, generic 502 instead of
  leaked 500s, the app now sends HSTS and a tighter CSP on itself; the UI
  has a 45 s scan timeout, disables controls while scanning, ignores stale
  responses, handles non-JSON errors, and reports clipboard failures.
- Tests: 52 → 81, including audit regression tests. Sample scans refreshed
  (Snake Mania 77/C, SentinelOps 77/C, Portfolio 72/C).
