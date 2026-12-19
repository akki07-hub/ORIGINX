"""Transparent, auditable risk score. Each verified signal adds visible points; unknown results add nothing.
Claude contributes at most 50 points, so content suspicion alone cannot exceed 'Medium'."""

FINDING_POINTS = {
    "reply_to_mismatch": 12, "lookalike_domain": 20, "punycode_domain": 10, "display_name_impersonation": 15,
    "link_text_mismatch": 10, "ip_literal_url": 8, "url_shortener": 4, "punycode_url": 6, "userinfo_url": 8,
    "lookalike_url": 15, "dangerous_attachment": 20, "macro_document": 12, "future_date": 3, "missing_date": 3,
    "received_out_of_order": 3, "many_hops": 2,
}
BANDS = [(75, "Critical"), (55, "High"), (35, "Medium"), (15, "Low"), (0, "Safe")]
CONFIDENCE = {"high": 1.0, "medium": 0.75, "low": 0.5}
AI_MAX = 50


def risk_level(score: int) -> str:
    return next(label for floor, label in BANDS if score >= floor)


def _auth_signals(auth: dict) -> list[dict]:
    out = []
    dmarc, spf, dkim = auth.get("dmarc", {}), auth.get("spf", {}), auth.get("dkim", {})
    if dmarc.get("result") == "fail":
        # The From address is not backed by its domain. That is evidence of spoofing whatever policy the domain
        # publishes. Forwarding and mailing lists break DMARC on genuine mail but still carry a valid signature
        # from someone, so a signed message counts less than a completely unauthenticated one.
        signed = any(s.get("result") == "pass" for s in dkim.get("signatures", []))
        strict = dmarc.get("policy") in ("reject", "quarantine")
        if signed:
            pts, what = 20, "From domain not authenticated (validly signed by another domain, e.g. forwarding)"
        else:
            pts, what = (40 if strict else 35), "Sender address is spoofed: nothing authenticates the From domain"
        out.append({"signal": f"DMARC fail: {what}", "points": pts,
                    "source": "DNS-verified DMARC evaluation",
                    "evidence": f"{dmarc.get('reason', '')} (domain policy: {dmarc.get('policy')})"})
    if spf.get("result") == "fail":
        out.append({"signal": "SPF fail: sending server not authorised", "points": 10,
                    "source": "DNS-verified SPF", "evidence": spf.get("reason", "")})
    elif spf.get("result") == "softfail":
        out.append({"signal": "SPF softfail", "points": 5, "source": "DNS-verified SPF",
                    "evidence": spf.get("reason", "")})
    if dkim.get("result") == "fail":
        out.append({"signal": "DKIM signature invalid", "points": 10, "source": "Cryptographic DKIM verification",
                    "evidence": next((s["reason"] for s in dkim.get("signatures", []) if s["result"] == "fail"), "")})
    if spf.get("result") == "none" and dkim.get("result") == "none" and dmarc.get("result") == "none":
        out.append({"signal": "No SPF, DKIM or DMARC protection at all", "points": 8,
                    "source": "DNS + header inspection", "evidence": "Sender domain cannot be authenticated"})
    return out


def _reputation_signals(origin: dict) -> list[dict]:
    out, best_vt, vt_hit = [], 0, ""
    for group in ("ips", "domains", "urls"):
        for item in origin.get(group, []):
            for lk in item.get("lookups", []):
                if lk["source"] == "VirusTotal" and lk["status"] == "ok":
                    m = lk["result"].get("malicious", 0)
                    if m > best_vt:
                        best_vt, vt_hit = m, item.get("ip") or item.get("domain") or item.get("url")
    if best_vt:
        out.append({"signal": f"VirusTotal: {best_vt} engine(s) flag {vt_hit} as malicious",
                    "points": 25 if best_vt >= 3 else 10, "source": "VirusTotal", "evidence": vt_hit})
    for ip in origin.get("ips", []):
        if ip.get("role") != "handoff":
            continue
        for lk in ip.get("lookups", []):
            if lk["source"] == "AbuseIPDB" and lk["status"] == "ok":
                c = lk["result"].get("abuseConfidenceScore") or 0
                if c >= 25:
                    out.append({"signal": f"AbuseIPDB abuse confidence {c}% for sending IP {ip['ip']}",
                                "points": 15 if c >= 75 else 7, "source": "AbuseIPDB",
                                "evidence": f"{lk['result'].get('totalReports')} reports in 90 days"})
    return out


def _ai_signal(ai: dict) -> list[dict]:
    if ai.get("status") != "ok":
        return []
    r = ai["result"]
    factor = CONFIDENCE[r["confidence"]]
    inds = r.get("indicators", [])
    unverified = sum(not i.get("evidence_verified") for i in inds)
    note = ""
    if inds and unverified * 2 > len(inds):
        factor *= 0.5
        note = f" (halved: {unverified} of {len(inds)} quoted evidence not found in the email)"
    points = round(r["threat_score"] * (AI_MAX / 100) * factor)
    if points <= 0:
        return []
    return [{"signal": f"AI content analysis: {r['primary_category']} ({r['confidence']} confidence){note}",
             "points": points, "source": ai["source"], "evidence": r.get("summary", "")}]


def compute_score(inv: dict) -> dict:
    breakdown = _auth_signals(inv.get("authentication", {}))
    for f in inv.get("header_findings", []):
        if (pts := FINDING_POINTS.get(f["id"])):
            breakdown.append({"signal": f["title"], "points": pts, "source": "ORIGINX rule engine",
                              "evidence": f["detail"]})
    breakdown += _reputation_signals(inv.get("origin", {}))
    breakdown += _ai_signal(inv.get("ai", {}))
    score = min(100, sum(b["points"] for b in breakdown))
    return {"score": score, "risk_level": risk_level(score), "breakdown": breakdown,
            "method": "Sum of independent signal points, capped at 100. Unknown or unverifiable results add 0. "
                      f"AI content analysis contributes at most {AI_MAX}. Bands: Safe <15, Low 15-34, "
                      "Medium 35-54, High 55-74, Critical >=75."}
