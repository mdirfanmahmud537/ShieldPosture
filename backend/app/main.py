"""ShieldPosture API + static frontend.

Defensive, read-only website security posture scanner. Only scan sites you
own or are authorised to test.
"""
from __future__ import annotations

import os
import time
from collections import defaultdict, deque
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .scanner import scan
from .validation import ScanError, normalize_domain

app = FastAPI(title="ShieldPosture", version="0.1.0",
              description="Defensive website security posture scanner (read-only public checks).")

FRONTEND = Path(__file__).resolve().parents[2] / "frontend"

# Simple in-memory per-IP rate limit + 1h result cache (MVP; move to Redis
# if this ever runs multi-instance).
RATE_LIMIT = int(os.getenv("SCAN_RATE_LIMIT_PER_MINUTE", "10"))
_hits: dict[str, deque] = defaultdict(deque)
_cache: dict[str, tuple[float, dict]] = {}
CACHE_TTL = 3600


class ScanRequest(BaseModel):
    domain: str = Field(..., max_length=253, examples=["example.com"])


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'"
    )
    return response


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "service": "shieldposture", "version": "0.1.0"}


@app.post("/api/scan")
def api_scan(payload: ScanRequest, request: Request):
    client_ip = request.client.host if request.client else "unknown"
    now = time.monotonic()
    window = _hits[client_ip]
    while window and now - window[0] > 60:
        window.popleft()
    if len(window) >= RATE_LIMIT:
        return JSONResponse(status_code=429,
                            content={"error": "Rate limit reached. Wait a minute and try again."})
    window.append(now)

    try:
        key = normalize_domain(payload.domain)
    except ScanError as exc:
        return JSONResponse(status_code=400, content={"error": str(exc)})
    cached = _cache.get(key)
    if cached and now - cached[0] < CACHE_TTL:
        return cached[1]
    try:
        result = scan(payload.domain)
    except ScanError as exc:
        return JSONResponse(status_code=400, content={"error": str(exc)})
    _cache[key] = (now, result)
    return result


@app.get("/")
def index():
    return FileResponse(FRONTEND / "index.html")


if FRONTEND.exists():
    app.mount("/static", StaticFiles(directory=FRONTEND), name="static")
