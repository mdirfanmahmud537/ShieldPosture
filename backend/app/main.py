"""ShieldPosture API + static frontend.

Defensive, read-only website security posture scanner. Only scan sites you
own or are authorised to test.
"""
from __future__ import annotations

import ipaddress
import os
import threading
import time
from collections import defaultdict, deque
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .scanner import scan
from .validation import ScanError, normalize_domain

# Interactive API docs are disabled: this is a public security tool, and
# /docs + /openapi.json only add attack surface (and a CDN-loaded Swagger
# UI that our own CSP would block anyway).
app = FastAPI(title="ShieldPosture", version="0.1.3",
              description="Defensive website security posture scanner (read-only public checks).",
              docs_url=None, redoc_url=None, openapi_url=None)

FRONTEND = Path(__file__).resolve().parents[2] / "frontend"

# Simple in-memory per-IP rate limit + 1h result cache (MVP; move to Redis
# if this ever runs multi-instance).
def _env_int(name: str, default: int, lo: int, hi: int) -> int:
    try:
        return min(hi, max(lo, int(os.getenv(name, str(default)))))
    except ValueError:
        return default


RATE_LIMIT = _env_int("SCAN_RATE_LIMIT_PER_MINUTE", 10, 1, 1000)
MAX_CONCURRENT_SCANS = _env_int("SCAN_MAX_CONCURRENT", 8, 1, 64)
# Only enable behind Cloudflare (e.g. Render, whose edge is Cloudflare):
# CF-Connecting-IP is set by Cloudflare itself and a client-supplied copy
# is rejected at the edge, unlike X-Forwarded-For, whose left side is
# client-forgeable and which we therefore never read. Without this, the
# socket peer on Render is Render's proxy, so every visitor would share
# one rate-limit bucket. Never enable it on a directly exposed server.
TRUST_CLOUDFLARE_IP = os.getenv("TRUST_CLOUDFLARE_IP", "") == "1"
MAX_BODY_BYTES = 8192  # a domain is at most 2048 chars; JSON overhead is small
_hits: dict[str, deque] = defaultdict(deque)
_cache: dict[str, tuple[float, dict]] = {}
CACHE_TTL = 3600
CACHE_MAX = 500  # bound memory: evict expired/oldest beyond this
HITS_MAX = 10000  # bound rate-limit table memory
_scan_slots = threading.BoundedSemaphore(MAX_CONCURRENT_SCANS)
# Scans run in a threadpool; guard the shared rate-limit/cache tables so
# concurrent scans cannot mutate them mid-iteration.
_state_lock = threading.Lock()

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self'; "
        "style-src-attr 'unsafe-inline'; img-src 'self' data:; "
        "connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; "
        "form-action 'self'; object-src 'none'"),
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
}


class ScanRequest(BaseModel):
    domain: str = Field(..., max_length=2048, examples=["example.com"])
    # refresh=True bypasses the 1h result cache (e.g. right after fixing
    # a header). It still consumes the rate limit and a scan slot, so it
    # cannot be used to amplify load on a target.
    refresh: bool = False


class BodyLimitMiddleware:
    """Reject oversized /api/scan bodies while streaming, before FastAPI
    buffers and parses them. A huge JSON pad must not be able to exhaust
    memory on a small instance; chunked bodies are counted too."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http" or scope.get("method") != "POST" \
                or scope.get("path") != "/api/scan":
            await self.app(scope, receive, send)
            return
        body = b""
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            body += message.get("body", b"")
            if len(body) > MAX_BODY_BYTES:
                payload = b'{"error":"Request body too large."}'
                headers = [(b"content-type", b"application/json"),
                           (b"content-length", str(len(payload)).encode()),
                           (b"cache-control", b"no-store")]
                headers += [(k.lower().encode(), v.encode())
                            for k, v in SECURITY_HEADERS.items()]
                await send({"type": "http.response.start", "status": 413,
                            "headers": headers})
                await send({"type": "http.response.body", "body": payload})
                return
            if not message.get("more_body"):
                break
        replayed = False

        async def replay():
            nonlocal replayed
            if not replayed:
                replayed = True
                return {"type": "http.request", "body": body,
                        "more_body": False}
            return await receive()

        await self.app(scope, replay, send)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    for name, value in SECURITY_HEADERS.items():
        response.headers[name] = value
    return response


app.add_middleware(BodyLimitMiddleware)


def _client_ip(request: Request) -> str:
    if TRUST_CLOUDFLARE_IP:
        candidate = request.headers.get("cf-connecting-ip", "").strip()
        try:
            return str(ipaddress.ip_address(candidate))
        except ValueError:
            pass  # fall through to the socket peer
    return request.client.host if request.client else "unknown"


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "service": "shieldposture", "version": "0.1.3"}


@app.post("/api/scan")
def api_scan(payload: ScanRequest, request: Request):
    now = time.monotonic()
    try:
        key = normalize_domain(payload.domain)
    except ScanError as exc:
        return JSONResponse(status_code=400, content={"error": str(exc)},
                            headers={"Cache-Control": "no-store"})
    with _state_lock:
        cached = _cache.get(key)
    if not payload.refresh and cached and now - cached[0] < CACHE_TTL:
        # Cache hits consume neither the rate limit nor a scan slot.
        return JSONResponse(content=cached[1],
                            headers={"Cache-Control": "no-store"})

    if not _scan_slots.acquire(blocking=False):
        return JSONResponse(
            status_code=503, headers={"Retry-After": "10",
                                      "Cache-Control": "no-store"},
            content={"error": "The scanner is busy. Wait a few seconds and try again."})
    try:
        with _state_lock:
            client_ip = _client_ip(request)
            if len(_hits) >= HITS_MAX:  # bound memory from many distinct IPs
                for ip in [ip for ip, w in _hits.items()
                           if not w or now - w[-1] > 60]:
                    del _hits[ip]
                if client_ip not in _hits and len(_hits) >= HITS_MAX:
                    return JSONResponse(
                        status_code=429, headers={"Retry-After": "60",
                                                  "Cache-Control": "no-store"},
                        content={"error": "Rate limit reached. Wait a minute and try again."})
            window = _hits[client_ip]
            while window and now - window[0] > 60:
                window.popleft()
            if len(window) >= RATE_LIMIT:
                return JSONResponse(
                    status_code=429, headers={"Retry-After": "60",
                                              "Cache-Control": "no-store"},
                    content={"error": "Rate limit reached. Wait a minute and try again."})
            window.append(now)

        try:
            result = scan(payload.domain)
        except ScanError as exc:
            return JSONResponse(status_code=400, content={"error": str(exc)},
                                headers={"Cache-Control": "no-store"})
        except Exception:
            # Never leak internals/stack traces to the client.
            return JSONResponse(
                status_code=502, headers={"Cache-Control": "no-store"},
                content={"error": "The scan could not be completed. "
                                  "Check the domain and try again."})
        with _state_lock:
            # Timestamp at completion, not request start, so the TTL is
            # a full hour from when the result was actually produced.
            done = time.monotonic()
            if len(_cache) >= CACHE_MAX:
                for old_key in [k for k, (t, _) in _cache.items()
                                if done - t >= CACHE_TTL]:
                    del _cache[old_key]
                while len(_cache) >= CACHE_MAX:
                    _cache.pop(next(iter(_cache)))
            _cache[key] = (done, result)
        return JSONResponse(content=result,
                            headers={"Cache-Control": "no-store"})
    finally:
        _scan_slots.release()


@app.get("/robots.txt")
def robots() -> PlainTextResponse:
    return PlainTextResponse("User-agent: *\nAllow: /\nDisallow: /api/\n")


@app.get("/")
def index():
    return FileResponse(FRONTEND / "index.html")


if FRONTEND.exists():
    app.mount("/static", StaticFiles(directory=FRONTEND), name="static")
