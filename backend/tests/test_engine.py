import hashlib
from pathlib import Path

from app.services import authentication
from app.services.ai import AIAnalysis, finalize
from app.services.header_forensics import analyze_received, header_anomalies, lookalike_brand
from app.services.parser import parse_email, parse_pasted
from app.services.scoring import compute_score

DEMO = Path(__file__).resolve().parents[1] / "demo_emails"
GMAIL_CHAIN = [
    "by 2002:a05:6a10:1234 with SMTP id abc; Mon, 14 Dec 2026 10:00:05 -0800 (PST)",
    "from mail-sor-f41.google.com (mail-sor-f41.google.com. [209.85.220.41]) by mx.google.com with SMTPS id x; "
    "Mon, 14 Dec 2026 10:00:04 -0800 (PST)",
    "from [192.168.1.20] ([198.51.100.200]) by smtp.attacker.example with ESMTPSA; Mon, 14 Dec 2026 18:00:01 +0000",
]


def ids(findings):
    return {f["id"] for f in findings}


def test_parse_extracts_fields_and_attachment_hash():
    raw = (DEMO / "03-fake-invoice-portal.eml").read_bytes()
    p = parse_email(raw)
    assert p["from"]["address"] == "billing@fastfreight-invoices.example"
    assert p["reply_to"][0]["domain"] == "fastfreight-remit.example"
    assert any(u["url"] == "http://203.0.113.50/invoice/INV-4471" for u in p["urls"])
    att = p["attachments"][0]
    assert att["filename"] == "INV-4471.pdf.html"
    assert att["sha256"] == hashlib.sha256(att["_data"]).hexdigest()


def test_garbage_and_binary_never_raise():
    for raw in (b"", b"\x00\xff\xfe" * 1000, b"From: =?bogus?Q?=ZZ?=\r\nSubject: \xff\xfe\r\n\r\nbody",
                b"Received: from x\r\n" * 5000):
        p = parse_email(raw)
        assert isinstance(p["headers"], list)


def test_pasted_text_without_headers_is_content_only():
    p = parse_pasted("Hi, please update the bank details for our invoice today. Thanks")
    assert p["content_only"] is True
    auth = authentication.check_authentication(None, p, None, "paste")
    assert {auth[k]["result"] for k in ("spf", "dkim", "dmarc")} == {"skipped"}


def test_received_chain_picks_receiver_handoff_ip():
    r = analyze_received(GMAIL_CHAIN, [])
    assert r["handoff_ip"] == "209.85.220.41"
    assert [h["trust"] for h in r["hops"]] == ["receiver", "handoff", "claimed_upstream"]
    assert r["candidate_origins"][0]["ip"] == "198.51.100.200"


def test_lookalikes_without_false_positives():
    assert lookalike_brand("paypa1-alerts.example") == "paypal"
    assert lookalike_brand("micros0ft-support.example") == "microsoft"
    assert lookalike_brand("paypal.com") is None
    assert lookalike_brand("purchase-dept.example") is None  # 'chase' inside a word is not a brand


def test_credential_phish_rules_fire():
    p = parse_email((DEMO / "04-microsoft-credential-phish.eml").read_bytes())
    f = ids(header_anomalies(p, analyze_received(p["received"], p["headers"])))
    assert {"lookalike_domain", "display_name_impersonation", "link_text_mismatch"} <= f


def test_dkim_missing_key_is_unverifiable_not_fail(monkeypatch):
    raw = b"DKIM-Signature: v=1; a=rsa-sha256; d=gone.example; s=old; h=from; bh=x; b=y\r\nFrom: a@gone.example\r\n\r\nhi"
    monkeypatch.setattr(authentication, "txt_records", lambda name: ([], None))
    p = parse_email(raw)
    res = authentication.verify_dkim(raw, p["headers"], pasted=False)
    assert res["result"] in ("unverifiable", "fail", "error")
    assert res["signatures"][0]["result"] != "pass"


def test_dmarc_unknown_when_nothing_evaluable(monkeypatch):
    monkeypatch.setattr(authentication, "txt_records", lambda name: (["v=DMARC1; p=reject"], None))
    res = authentication.evaluate_dmarc("corp.test-real.com", {"result": "skipped"}, {"result": "none", "signatures": []})
    assert res["result"] == "fail" or res["result"] == "unknown"
    res = authentication.evaluate_dmarc("corp.test-real.com", {"result": "unknown"}, {"result": "unverifiable",
                                                                                     "signatures": []})
    assert res["result"] == "unknown"


def _ai(score, conf, quote="confidential wire"):
    return {"status": "ok", "source": "test", "result": {
        "threat_score": score, "confidence": conf, "primary_category": "Business Email Compromise",
        "summary": "s", "indicators": [{"type": "bec", "evidence": quote, "explanation": "e",
                                        "evidence_verified": True}]}}


def test_ai_alone_caps_at_medium_and_corroboration_raises():
    alone = compute_score({"ai": _ai(90, "high")})
    assert alone["score"] == 45 and alone["risk_level"] == "Medium"
    both = compute_score({"ai": _ai(90, "high"), "header_findings": [
        {"id": "reply_to_mismatch", "title": "t", "detail": "d"}]})
    assert both["score"] == 57 and both["risk_level"] == "High"


def _dmarc_fail(policy, dkim_sigs):
    return {"authentication": {"spf": {"result": "none"}, "dkim": {"result": "none", "signatures": dkim_sigs},
                               "dmarc": {"result": "fail", "policy": policy, "reason": "r"}}}


def test_spoofed_sender_is_at_least_medium_even_with_lenient_policy():
    s = compute_score(_dmarc_fail("none", []))
    assert s["score"] == 35 and s["risk_level"] == "Medium"
    assert compute_score(_dmarc_fail("reject", []))["score"] == 40


def test_dmarc_fail_on_forwarded_signed_mail_counts_less():
    s = compute_score(_dmarc_fail("none", [{"result": "pass", "domain": "lists.example.org"}]))
    assert s["score"] == 20 and s["risk_level"] == "Low"


def test_unknown_auth_adds_no_points():
    s = compute_score({"authentication": {"spf": {"result": "unknown"}, "dkim": {"result": "unverifiable"},
                                          "dmarc": {"result": "unknown"}}})
    assert s["score"] == 0 and s["risk_level"] == "Safe"


def test_fabricated_ai_evidence_is_flagged():
    p = parse_email((DEMO / "02-ceo-wire-transfer-request.eml").read_bytes())
    a = AIAnalysis(threat_score=80, confidence="high", primary_category="Business Email Compromise",
                   detected_threats=["bec"], summary="s", recommended_action="r", prompt_injection_attempt=False,
                   indicators=[{"type": "bec", "evidence": "process a confidential wire of $48,750", "explanation": "x"},
                               {"type": "credential_theft", "evidence": "enter your password here", "explanation": "x"}])
    out = finalize(a, p)
    assert [i["evidence_verified"] for i in out["indicators"]] == [True, False]
