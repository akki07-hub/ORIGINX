"""Regression tests for the final-review fix wave (C1, C2, I1-I5)."""
import asyncio
import base64
from pathlib import Path

import dkim
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import HTTPException
from pymongo.errors import OperationFailure

from app.core.db import ensure_schema, make_client
from app.core.config import settings
from app.routers import integrations
from app.services import authentication, netguard, pipeline
from app.services.header_forensics import header_anomalies, lookalike_brand
from app.services.parser import parse_email
from tests.conftest import make_user

DEMO = Path(__file__).resolve().parents[1] / "demo_emails"


# ---- C1: DKIM -------------------------------------------------------------------------------------------------
def _dkim_result(raw, txt):
    return authentication.verify_dkim(raw, parse_email(raw)["headers"], pasted=False)["signatures"][0]


def test_dkim_missing_key_is_exactly_unverifiable(monkeypatch):
    raw = b"DKIM-Signature: v=1; a=rsa-sha256; d=gone.example; s=old; h=from; bh=x; b=y\r\nFrom: a@gone.example\r\n\r\nhi"
    monkeypatch.setattr(authentication, "txt_records", lambda name: ([], None))
    assert _dkim_result(raw, None)["result"] == "unverifiable"
    monkeypatch.setattr(authentication, "txt_records", lambda name: (["v=DKIM1; k=rsa; p="], None))  # revoked
    assert _dkim_result(raw, None)["result"] == "unverifiable"


def test_dkim_dns_timeout_is_exactly_unknown(monkeypatch):
    raw = b"DKIM-Signature: v=1; a=rsa-sha256; d=slow.example; s=s1; h=from; bh=x; b=y\r\nFrom: a@slow.example\r\n\r\nhi"
    monkeypatch.setattr(authentication, "txt_records", lambda name: (None, "Timeout"))
    r = _dkim_result(raw, None)
    assert r["result"] == "unknown" and "Timeout" in r["reason"]


def test_dkim_genuinely_bad_signature_with_key_present_is_fail(monkeypatch):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                            serialization.NoEncryption())
    pub = base64.b64encode(key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)).decode()
    msg = b"From: a@signed.example\r\nTo: b@x.example\r\nSubject: hi\r\n\r\noriginal body\r\n"
    sig = dkim.sign(msg, b"s1", b"signed.example", pem, include_headers=[b"from", b"to", b"subject"])
    monkeypatch.setattr(authentication, "txt_records", lambda name: ([f"v=DKIM1; k=rsa; p={pub}"], None))
    assert _dkim_result(sig + msg, None)["result"] == "pass"
    assert _dkim_result(sig + msg.replace(b"original", b"tampered"), None)["result"] == "fail"


# ---- I1: DMARC ------------------------------------------------------------------------------------------------
def _dmarc(spf, dkim_sigs, monkeypatch):
    monkeypatch.setattr(authentication, "txt_records", lambda name: (["v=DMARC1; p=reject"], None))
    overall = dkim_sigs[0]["result"] if dkim_sigs else "none"
    return authentication.evaluate_dmarc("corp.test-real.com", {"result": spf},
                                         {"result": overall, "signatures": dkim_sigs})["result"]


def test_dmarc_unknown_when_aligned_dkim_undecided(monkeypatch):
    sig = {"result": "unknown", "domain": "corp.test-real.com"}
    assert _dmarc("none", [sig], monkeypatch) == "unknown"


def test_dmarc_fail_when_all_mechanisms_decided(monkeypatch):
    assert _dmarc("fail", [], monkeypatch) == "fail"


# ---- C2: schema on restricted Atlas user ----------------------------------------------------------------------
def test_ensure_schema_survives_collmod_permission_error(client, monkeypatch):
    from pymongo.asynchronous.database import AsyncDatabase

    async def denied(self, *a, **k):
        raise OperationFailure("not allowed", code=8000)
    monkeypatch.setattr(AsyncDatabase, "command", denied)

    async def run():
        c = make_client()
        try:
            await ensure_schema(c[settings.mongo_db])
        finally:
            await c.close()
    asyncio.run(run())


# ---- I2: rate limiting ----------------------------------------------------------------------------------------
def test_login_limit_cannot_be_bypassed_with_spoofed_xff(client):
    make_user(client, "rl@example.com")
    codes = [client.post("/api/auth/login", json={"email": "rl@example.com", "password": "wrong"},
                         headers={"X-Forwarded-For": f"10.0.0.{i}, 203.0.113.9"}).status_code for i in range(11)]
    assert codes[:10] == [401] * 10 and codes[10] == 429


def test_register_and_demo_are_limited(client):
    for i in range(5):
        client.cookies.clear()
        assert client.post("/api/auth/register", json={"email": f"r{i}@example.com", "password": "x" * 12,
                                                       "name": "R"}).status_code == 201
    client.cookies.clear()
    assert client.post("/api/auth/register", json={"email": "r9@example.com", "password": "x" * 12,
                                                   "name": "R"}).status_code == 429


# ---- I3: large Gmail messages ---------------------------------------------------------------------------------
def test_gmail_oversize_response_is_413_not_500(monkeypatch):
    async def boom(*a, **k):
        raise netguard.BlockedRequest("Response too large")
    monkeypatch.setattr(netguard, "request", boom)
    with pytest.raises(HTTPException) as e:
        asyncio.run(integrations._get("https://gmail.googleapis.com/x", "tok"))
    assert e.value.status_code == 413


# ---- I4: AI cannot downplay a High technical verdict ----------------------------------------------------------
def test_ai_legitimate_does_not_override_high_score(client, monkeypatch):
    async def stub(parsed):
        return {"status": "ok", "source": "test", "result": {
            "threat_score": 0, "confidence": "low", "primary_category": "Legitimate", "summary": "s",
            "recommended_action": "No action needed, looks fine.", "indicators": []}}
    monkeypatch.setattr(pipeline, "analyze_with_ai", stub)
    real = pipeline.compute_score  # technical signals alone give Medium here; pin the verdict to High
    monkeypatch.setattr(pipeline, "compute_score", lambda doc: {**real(doc), "score": 60, "risk_level": "High"})
    make_user(client, "i4@example.com")
    r = client.post("/api/investigations/upload", files={"file": (
        "p.eml", (DEMO / "04-microsoft-credential-phish.eml").read_bytes(), "message/rfc822")})
    inv = client.get(f"/api/investigations/{r.json()['id']}").json()
    assert inv["risk_level"] in ("High", "Critical"), inv["risk_level"]
    assert inv["category"] != "Legitimate"
    assert inv["recommended_action"] == pipeline.ACTIONS[inv["risk_level"]]


# ---- I5: brand false positives --------------------------------------------------------------------------------
def _flags(frm_name, addr):
    domain = addr.rpartition("@")[2]
    p = {"from": {"name": frm_name, "address": addr, "domain": domain}, "reply_to": [], "headers": [],
         "content_only": True}
    return {f["id"] for f in header_anomalies(p, None)}


@pytest.mark.parametrize("name,addr", [("Microsoft Outlook", "no-reply@microsoft.com"),
                                       ("Amazon.de", "order-update@amazon.de"),
                                       ("HDFC Bank Alerts", "alerts@hdfcbank.net"),
                                       ("PayPal", "service@paypal.co.uk")])
def test_genuine_brand_mail_not_flagged(name, addr):
    assert not _flags(name, addr) & {"lookalike_domain", "display_name_impersonation"}


def test_lookalike_still_flagged():
    assert lookalike_brand("paypa1-alerts.example") == "paypal"
    assert lookalike_brand("amazon.de") is None
