from urllib.parse import parse_qs, urlsplit

import httpx
from cryptography.fernet import Fernet
from pymongo import MongoClient

from app.core.config import settings
from app.services import netguard
from tests.conftest import TEST_URI, make_user


def test_oauth_state_pkce_and_encrypted_tokens(client, monkeypatch):
    monkeypatch.setattr(settings, "google_client_id", "cid")
    monkeypatch.setattr(settings, "google_client_secret", "csecret")
    monkeypatch.setattr(settings, "token_encryption_key", Fernet.generate_key().decode())
    make_user(client, "oauth@example.com")

    url = client.get("/api/integrations/gmail/connect").json()["auth_url"]
    q = parse_qs(urlsplit(url).query)
    assert q["scope"] == ["https://www.googleapis.com/auth/gmail.readonly"]
    assert q["code_challenge_method"] == ["S256"] and q["state"][0]

    bad = client.get("/api/integrations/gmail/callback?state=forged&code=x", follow_redirects=False)
    assert bad.status_code == 303 and "mailbox_error" in bad.headers["location"]

    async def fake_request(method, url, **kw):
        if "token" in url:
            return httpx.Response(200, json={"access_token": "SECRET-ACCESS", "refresh_token": "SECRET-REFRESH",
                                             "expires_in": 3600})
        return httpx.Response(200, json={"emailAddress": "me@example.com"})
    monkeypatch.setattr(netguard, "request", fake_request)
    ok = client.get(f"/api/integrations/gmail/callback?state={q['state'][0]}&code=abc", follow_redirects=False)
    assert ok.status_code == 303 and "connected=gmail" in ok.headers["location"]
    # the state is single-use
    again = client.get(f"/api/integrations/gmail/callback?state={q['state'][0]}&code=abc", follow_redirects=False)
    assert "mailbox_error" in again.headers["location"]

    row = MongoClient(TEST_URI)["originx_test"].email_connections.find_one({"provider": "gmail"})
    assert "SECRET" not in str(row) and row["account"] == "me@example.com"
    conns = client.get("/api/integrations").json()
    assert next(c for c in conns if c["provider"] == "gmail")["connected"] is True
    # rejected either way: 405 when the frontend catch-all (GET only) is mounted, 400/404 otherwise
    assert client.post("/api/integrations/gmail/messages/..%2Fetc/analyze").status_code in (400, 404, 405)
    assert client.delete("/api/integrations/gmail").json()["deleted"] == 1


def test_netguard_verifies_tls_with_os_trust_store():
    import ssl
    assert netguard.TLS.verify_mode == ssl.CERT_REQUIRED and netguard.TLS.check_hostname


def test_netguard_blocks_non_allowlisted_hosts():
    import asyncio
    import pytest
    for url in ("http://www.virustotal.com/x", "https://169.254.169.254/latest", "https://evil.example/"):
        with pytest.raises(netguard.BlockedRequest):
            asyncio.run(netguard.request("GET", url))
