# Changelog

## 0.1.3 — 2026-12-31 (round-3 audit: 10/10 pass)

- **Scoring false passes fixed:** SPF is now order-aware (`+all -all`
  authorises everyone; `-all` first makes later mechanisms unreachable,
  `?all` is neutral); CSP `script-src-elem`/`script-src-attr`
  `unsafe-inline` no longer hides behind a strict `script-src`, and a
  report-only CSP is labelled not-enforced instead of missing;
  Permissions-Policy only passes when camera/microphone/geolocation is
  actually restricted (`interest-cohort=()` earns no such credit);
  `security.txt` needs a real `Contact:` URI (mailto/https/tel) and an
  HTML soft-404 served as text/plain no longer passes; the legacy
  `/security.txt` location is checked as a fallback; `X-Powered-By`
  version leaks are flagged alongside the Server banner; SameSite=None
  without Secure is called out.
- **Honesty:** a failed homepage fetch now reports headers as unknown
  (not "missing"), a failed DNS lookup reports SPF/DMARC/CAA as unknown
  (not "missing"), and a failed security.txt fetch is unknown too.
  CAA lookups climb to the parent domain (RFC 8659), so subdomains
  inherit CAA credit; an empty DoH answer is trusted instead of
  re-asking plain DNS. The HTTP→HTTPS probe only counts redirects that
  stay on the same site (apex/www), not to someone else's HTTPS.
- **Privacy/robustness:** redirect chains and final URLs in reports no
  longer include query strings (signed tokens; reports are cached and
  shared). DoH never follows redirects away from its fixed endpoint.
  Proxy CONNECT requires a real 2xx status. 101 responses have no body
  to wait for. Shared rate-limit/cache tables are lock-guarded against
  concurrent scans; cache TTL runs from scan completion.
- **API/UI:** `refresh: true` re-scans past the 1-hour cache (still
  rate-limited) with a "Re-scan fresh" button; scan timeout raised to
  90 s with a "free server may be waking up" hint after 8 s;
  `/robots.txt` served; Open Graph/canonical meta; focus-visible styles.
  Dependencies get upper bounds. (A GitHub Actions workflow is prepared
  locally but the GitHub App cannot push workflow files — it needs to
  be added once via the GitHub web UI.)
  Tests: 121 → 132. Sample scans re-run with this build (scores
  unchanged: 77/C, 77/C, 72/C).

## 0.1.2 — 2026-12-31 (security bug audit)

- **SSRF:** special-purpose ranges that `ipaddress` reports as global are
  now rejected as scan targets — deprecated site-local (`fec0::/10`),
  ORCHIDv2/DET identifier space (`2001:20::/28`, `2001:30::/28`), SRv6
  SIDs (`5f00::/16`), documentation space (`3fff::/20`), the deprecated
  6to4 relay prefix, and ISATAP addresses (which embed an IPv4, possibly
  loopback/metadata, in the interface identifier). Bracketed hosts in
  pasted URLs are rejected. Each hop tries at most 4 validated IPs, so a
  hostname with dozens of dead answers cannot stall a scan.
- **Scanner DoS bounds:** one response has a 20 s total read deadline
  (trickling servers cannot hold a scan thread), at most 10 interim 1xx
  responses, a 64 KB header cap, and chunked bodies are never buffered
  past the 256 KB cap whatever chunk size is claimed. DNS lookups run in
  parallel.
- **API hardening:** interactive docs/OpenAPI are disabled (`/docs`,
  `/redoc`, `/openapi.json` return 404); request bodies over 8 KB are
  rejected with 413 while streaming (chunked included); at most 8 scans
  run concurrently (extra requests get 503 + `Retry-After`); scan
  responses are `Cache-Control: no-store`; the app also sends
  Cross-Origin-Opener/Resource-Policy on itself.
- **Rate limiting on Render:** the socket peer there is Render's proxy, so
  every visitor shared one rate-limit bucket. With
  `TRUST_CLOUDFLARE_IP=1` (set in `render.yaml`; Render's edge is
  Cloudflare) the limiter keys on `CF-Connecting-IP`, which Cloudflare
  sets itself. `X-Forwarded-For` is never read — its left side is
  client-forgeable. The rate-limit table is also hard-capped.
- **Scoring false passes fixed:** HSTS `max-age=-1` earns nothing; a CSP
  script policy of `https:`/`data:`/`blob:` (bare scheme = any origin) is
  weak, not a pass; `Permissions-Policy: camera=*, microphone=()` is weak;
  SPF `/0` mechanisms (`ip4:0.0.0.0/0`, `ip6:::/0`, `a/0`) fail like
  `+all`; DMARC `pct=0`/`pct<100`/`sp=none` are partial, not enforced;
  CAA `issuewild`-only is partial; `security.txt` needs a non-empty
  `Contact:` and must not be past its `Expires:` date.
- **Frontend:** no API field is interpolated into `innerHTML` raw —
  numbers are coerced and finding statuses whitelisted (defence in depth;
  report strings come from the scanned site). The "homepage redirected"
  note compares hostnames exactly, so `example.com.evil.com` can no
  longer masquerade as `example.com`. Favicon added (no more 404).
- **Docs:** README now links the live demo (deployed 2026-12-30) instead
  of claiming none exists. Tests: 81 → 121. Dependencies audited with
  pip-audit: no known vulnerabilities in runtime or dev requirements as
  resolved on 2026-12-31.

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
