"""DNS-over-HTTPS lookups (Cloudflare JSON API).

Used when the system resolver returns non-public answers (some sandboxes /
fake-IP proxies do this) and for TXT/CAA records where plain DNS is blocked.
Every IP obtained here is still validated as public before any connection.
"""
from __future__ import annotations

import json
import re
import urllib.parse
import urllib.request

DOH_URL = "https://cloudflare-dns.com/dns-query"
TIMEOUT = 6.0


def doh_query(name: str, rtype: str) -> list[str]:
    url = f"{DOH_URL}?{urllib.parse.urlencode({'name': name, 'type': rtype})}"
    req = urllib.request.Request(
        url, headers={"Accept": "application/dns-json",
                      "User-Agent": "ShieldPosture/0.1.3"})
    # Never follow a redirect away from the fixed DoH endpoint: a
    # compromised/misconfigured endpoint must not bounce us at an
    # internal or attacker-chosen URL.
    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            return None

    opener = urllib.request.build_opener(_NoRedirect)
    with opener.open(req, timeout=TIMEOUT) as resp:
        data = json.loads(resp.read(256 * 1024).decode("utf-8", "replace"))
    # Status 0 = NOERROR, 3 = NXDOMAIN (legitimately empty). Anything else
    # (SERVFAIL etc.) is a lookup failure, not proof the record is absent.
    if data.get("Status") not in (0, 3):
        raise OSError(f"DNS-over-HTTPS status {data.get('Status')}")
    type_codes = {"A": 1, "AAAA": 28, "TXT": 16, "CAA": 257}
    out = []
    for answer in (data.get("Answer") or [])[:100]:  # bound answer count
        if answer.get("type") != type_codes.get(rtype):
            continue
        value = answer.get("data", "")
        if rtype == "TXT":
            # DoH returns quoted, possibly chunked strings: "part1" "part2"
            chunks = re.findall(r'"([^"]*)"', value)
            value = "".join(chunks) if chunks else value
        out.append(value.strip())
    return out
