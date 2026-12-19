"""The only way the backend makes outbound HTTP calls.

SSRF stance: ORIGINX never fetches URLs found in emails. Outbound requests go only to a fixed allowlist of
provider APIs over HTTPS, without redirects, with a timeout and a response size cap.
"""
import ssl
from urllib.parse import urlsplit

import httpx
import truststore

ALLOWED_HOSTS = {
    "www.virustotal.com", "api.abuseipdb.com",
    "oauth2.googleapis.com", "gmail.googleapis.com", "accounts.google.com",
    "login.microsoftonline.com", "graph.microsoft.com",
}
MAX_BYTES = 5 * 1024 * 1024
TIMEOUT = httpx.Timeout(10.0, connect=5.0)
# Verify certificates against the OS trust store (not certifi's bundle), so machines whose antivirus or corporate
# proxy re-signs TLS still validate. Verification stays on.
TLS = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)


class BlockedRequest(Exception):
    pass


async def request(method: str, url: str, **kwargs) -> httpx.Response:
    parts = urlsplit(url)
    if parts.scheme != "https" or parts.hostname not in ALLOWED_HOSTS:
        raise BlockedRequest(f"Outbound request to {parts.hostname!r} is not allowed")
    async with httpx.AsyncClient(timeout=TIMEOUT, follow_redirects=False, verify=TLS) as client:
        async with client.stream(method, url, **kwargs) as resp:
            body = bytearray()
            async for chunk in resp.aiter_bytes():
                body.extend(chunk)
                if len(body) > MAX_BYTES:
                    raise BlockedRequest("Response too large")
            # body is already decompressed, so only carry content-type over (not content-encoding)
            return httpx.Response(resp.status_code, content=bytes(body), request=resp.request,
                                  headers={"content-type": resp.headers.get("content-type", "")})
