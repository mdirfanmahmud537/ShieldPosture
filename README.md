# ShieldPosture 🛡

**Know your site's security grade.**

**Live demo:** https://shieldposture.onrender.com (free Render tier — the
first visit after a quiet period can take roughly 50 seconds to wake up).

ShieldPosture is a defensive (blue-team) website security posture scanner.
Enter a domain you own or are authorised to test and it runs read-only,
public checks — the same information any browser already receives — then
grades the configuration **A–F** with a plain-English explanation and a
copy-paste fix for every finding.

> **Defensive use only.** Only scan sites you own or are authorised to test.
> ShieldPosture does no exploitation, no port scanning, no crawling and no
> credential checks. A grade is a configuration score, **not** a penetration
> test and not a guarantee of security.

## What it checks

| Category | Points | Checks |
| --- | ---: | --- |
| HTTPS / TLS | 30 | HTTPS works · HTTP→HTTPS redirect · certificate trusted + hostname match · days until expiry · TLS version |
| Security headers | 35 | HSTS (incl. max-age) · Content-Security-Policy (incl. `unsafe-inline`/`unsafe-eval`) · `X-Content-Type-Options: nosniff` · clickjacking protection (`X-Frame-Options` / CSP `frame-ancestors`) · Referrer-Policy · Permissions-Policy |
| Cookies | 10 | `Secure`, `HttpOnly`, `SameSite` flags on cookies the homepage sets (values are discarded immediately, never stored or logged) |
| DNS / email | 20 | SPF (incl. dangerous `+all`) · DMARC policy strength (`none`/`quarantine`/`reject`) · CAA |
| Exposure | 5 | `/.well-known/security.txt` presence (real `Contact:` URI, not expired) · Server/`X-Powered-By` banner version disclosure |

**Scoring:** transparent weighted rules totalling 100.
A ≥ 90 · B ≥ 80 · C ≥ 65 · D ≥ 50 · E ≥ 35 · F < 35.
Every finding shows *what was observed → why it matters → how to fix it*,
with a snippet you can paste into your server/CDN config. Reports export as JSON.

## Sample scans (real, re-scanned 2026-12-31 with v0.1.3)

The author's own sites, scanned with this build — full JSON in
[`docs/sample-scans/`](docs/sample-scans/):

| Site | Score | Grade | Notes |
| --- | ---: | :---: | --- |
| snake-menia.pages.dev | 77 | C | Full header marks; DNS points unavailable on a `pages.dev` subdomain (no SPF/DMARC/CAA control), no security.txt |
| sentinelops-e4b.pages.dev | 77 | C | Full header marks; same subdomain DNS limit, no security.txt |
| portfolio.mdirfanmahmud537.workers.dev | 72 | C | HTTP does not redirect to HTTPS; same subdomain DNS limit, no security.txt |

Grades on platform subdomains are capped by the DNS category, which only the
parent-domain owner can configure — the scanner reports that honestly instead
of hiding it.

## Architecture

```
Browser ──► Static frontend (HTML/CSS/JS, served by FastAPI)
               │  POST /api/scan {domain}
               ▼
            FastAPI ──► Scanner engine (pure, unit-tested)
                          ├─ validation.py  domain syntax + SSRF guard
                          ├─ scanner.py     TLS handshake, SSRF-safe fetch,
                          │                 DNS (DoH, dnspython fallback)
                          └─ checks.py      header/cookie/DNS/TLS rules,
                                            weighted scoring A–F
```

The checks/scoring layer has no network dependencies, so every rule is
unit-tested against fixtures. The MVP frontend is a dependency-free static
page served by the API (a React/TypeScript frontend is a planned phase-2
upgrade, matching the author's SentinelOps stack).

## Security safeguards (the tool itself)

A security tool that is itself insecure destroys credibility, so these are
built in, not bolted on:

- **SSRF protection:** hostnames are resolved first and *every* answer must
  be a public IP (`ipaddress.is_global`) — private, loopback, link-local
  (including the cloud metadata address `169.254.169.254`), CGNAT, multicast
  and reserved ranges are rejected. Connections go to the **validated IP**
  with correct SNI/Host, so DNS rebinding (TOCTOU) cannot swap the target
  between check and connect. Every redirect hop is re-validated the same way.
  Only ports 80/443, only http/https, bare IP addresses and URLs with
  embedded credentials are rejected.
- **Fake-IP / proxy environments:** if the system resolver returns
  non-public answers for everything (some sandboxes do), resolution falls
  back to DNS-over-HTTPS and those answers are validated identically.
  Outbound connections honour `HTTPS_PROXY` CONNECT tunnels — still to the
  validated IP, never to an unvalidated name.
- **Abuse limits:** per-IP rate limiting (default 10 scans/minute, cache
  hits excluded; on Render it keys on Cloudflare's `CF-Connecting-IP`,
  never the forgeable `X-Forwarded-For`), at most 8 concurrent scans,
  8 KB request-body cap, strict connect/read timeouts plus a 20 s total
  read deadline per response, 256 KB response cap, max 5 redirects and
  at most 4 validated IPs tried per hop. One scan is a handful of
  requests: an HTTP redirect probe, TLS handshakes, the homepage,
  `security.txt` (well-known, then legacy `/security.txt`), and
  SPF/DMARC/CAA lookups (CAA climbs to the parent domain, as CAs do).
  No crawling. Redirect chains in reports never include query strings,
  which can carry signed tokens.
- **No credential handling:** the tool never asks for or stores passwords or
  tokens; cookie *names and flags only* are read, values discarded.
- **Own hardening:** the app serves HSTS, CSP, `nosniff`,
  `X-Frame-Options: DENY`, Referrer-Policy, Permissions-Policy and
  Cross-Origin-Opener/Resource-Policy on itself, and its interactive API
  docs (`/docs`, `/openapi.json`) are disabled. No secrets in the repo;
  configuration is via environment variables (see `.env.example`).

## Run locally

```bash
cd backend
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```

Open http://127.0.0.1:8000 — `GET /health` returns service status,
`POST /api/scan` with `{"domain": "example.com"}` returns the JSON report.

### Tests

```bash
pip install -r requirements-dev.txt
python -m pytest tests -q
```

132 tests cover the scoring engine and grade bands, header/cookie parsing
(including that cookie values are discarded), SPF/DMARC/CAA rules, TLS and
hostname matching, domain validation, the SSRF IP guard, scanner DoS
bounds, and API hardening (body/concurrency caps, rate-limit identity).

## Tech stack

Python 3.12 · FastAPI · Pydantic · dnspython · stdlib `ssl`/`socket` ·
vanilla HTML/CSS/JS frontend · pytest

## Deployment (Render free tier)

A [`render.yaml`](render.yaml) Blueprint is included: one free Python web
service (Singapore region, root directory `backend`) where FastAPI serves
both the API and the static frontend — no separate frontend host needed.
Pushes to `main` auto-deploy, and `/health` is the health check.

To deploy: in Render, **New → Blueprint**, connect this repository, and
apply. No environment secrets are required. The Blueprint sets
`TRUST_CLOUDFLARE_IP=1` so rate limiting sees the real client IP behind
Render's Cloudflare edge.

> **Honest free-tier note:** Render free web services sleep after about
> 15 minutes without traffic, so the first visit after a quiet period can
> take roughly 50 seconds while the service wakes up, and scans pause
> while it is asleep. This is a demo-grade deployment, not 24/7 hosting.
> Live demo: https://shieldposture.onrender.com

## Roadmap

- [x] Public deployment live demo (https://shieldposture.onrender.com,
      free Render tier), with an honest "server may be waking up" state
      in the UI and a Re-scan button that bypasses the 1-hour cache
- [ ] React + TypeScript + Tailwind frontend
- [ ] Accounts, saved domains, grade history/trend, certificate-expiry alerts
- [ ] Shareable report URLs, PDF export, README grade badge
- [ ] Phishing-URL link-check tab (heuristic, honestly labelled)
- [ ] Screenshot in this README (pending visual check)

## What this tool does not do

No vulnerability exploitation, no port scanning, no subdomain brute-forcing,
no credential or breach checks, no storing scanned-site content beyond
headers and cookie names/flags, and no claim of "penetration testing".

## Licence

MIT — see [LICENSE](LICENSE).

Built by [Md Irfan Mahmud](https://github.com/mdirfanmahmud537) as a defensive
security portfolio project, alongside
[SentinelOps](https://sentinelops-e4b.pages.dev) (monitoring/incidents) and
[Snake Mania](https://snake-menia.pages.dev). ShieldPosture answers
*"how well is my site configured?"*; SentinelOps answers
*"is it up, and what broke?"*
