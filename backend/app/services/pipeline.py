"""The single investigation engine used by upload, paste, mailbox and demo sources."""
import asyncio
import logging

from app.core import audit
from app.core.db import new_id, now
from app.services import evidence
from app.services.ai import analyze_with_ai
from app.services.authentication import check_authentication
from app.services.correlation import correlate, extract_indicators, shingles
from app.services.header_forensics import analyze_received, header_anomalies
from app.services.origin import gather_origin
from app.services.parser import parse_email, parse_pasted
from app.services.scoring import compute_score

log = logging.getLogger("originx.pipeline")

ACTIONS = {
    "Safe": "No action needed. Stay alert to unexpected requests.",
    "Low": "Treat with normal caution. Verify unexpected requests through a known channel.",
    "Medium": "Do not click links or open attachments until the sender is verified by phone or a known address.",
    "High": "Do not interact. Report the email to your security team and delete it from your inbox.",
    "Critical": "Do not interact. Report to your security team immediately; if you clicked a link or entered "
                "credentials, change your password and alert IT.",
}


async def run_investigation(db, user: dict, *, raw: bytes | None = None, text: str | None = None,
                            source: str = "upload", filename: str | None = None, source_ref: str | None = None,
                            is_demo: bool = False) -> str:
    owner = user["_id"]
    inv_id = new_id("INV")
    timeline = []

    def mark(event: str, detail: str = ""):
        timeline.append({"at": now(), "event": event, "detail": detail})

    parsed = parse_email(raw) if raw is not None else parse_pasted(text or "")
    if raw is None and not parsed["content_only"]:
        raw = (text or "").encode("utf-8", errors="replace")  # pasted full email: keep its bytes for DKIM attempt
    ev = await evidence.store_file(db, owner, raw if raw is not None else (text or "").encode(), "evidence",
                             ".eml" if raw is not None else ".txt")
    attachments_meta = []
    for a in parsed["attachments"]:
        data = a.pop("_data")
        meta = await evidence.store_file(db, owner, data, "attachments", ".bin")  # inert extension: never opened
        attachments_meta.append({**a, "stored_path": meta["path"]})
    parsed["attachments"] = attachments_meta
    mark("evidence_preserved", f"Original stored, SHA-256 {ev['sha256']}")

    await db.investigations.insert_one({
        "_id": inv_id, "owner_id": owner, "status": "processing", "source": source, "source_ref": source_ref,
        "filename": filename, "is_demo": is_demo, "created_at": now(), "evidence": ev, "timeline": timeline})
    await audit.log(db, owner, "investigation.created", {"source": source, "sha256": ev["sha256"]}, inv_id)

    try:
        received = None if parsed["content_only"] else analyze_received(parsed["received"], parsed["headers"])
        mark("headers_analyzed", f"{len(parsed['received'])} Received hops" if received else "No headers (content only)")
        auth_task = asyncio.to_thread(check_authentication, raw, parsed, received, source)
        ai_task = analyze_with_ai(parsed)
        auth, ai = await asyncio.gather(auth_task, ai_task)
        mark("authentication_checked", f"SPF {auth['spf']['result']}, DKIM {auth['dkim']['result']}, "
                                       f"DMARC {auth['dmarc']['result']}")
        mark("ai_analysis", f"{ai['status']}" + (f": {ai['result']['primary_category']}" if ai["status"] == "ok" else ""))
        findings = header_anomalies(parsed, received)
        origin = await gather_origin(db, parsed, received)
        mark("origin_intelligence", f"{len(origin['ips'])} IPs, {len(origin['domains'])} domains, "
                                    f"{len(origin['urls'])} URLs considered")
        doc = {"parsed": parsed, "received": received, "authentication": auth, "header_findings": findings,
               "ai": ai, "origin": origin}
        score = compute_score(doc)
        category = (ai["result"]["primary_category"] if ai["status"] == "ok"
                    else "Suspicious (rule-based)" if score["score"] >= 35 else "Unclassified (no AI analysis)")
        action = ai["result"]["recommended_action"] if ai["status"] == "ok" else ACTIONS[score["risk_level"]]
        if score["risk_level"] in ("High", "Critical"):  # the AI must not downplay a strong technical verdict
            action = ACTIONS[score["risk_level"]]
            if category in ("Legitimate", "Spam"):
                category = "Suspicious (technical signals outweigh AI)"
        indicators = extract_indicators(parsed, received, origin)
        mark("scored", f"{score['score']}/100 {score['risk_level']}")
        await db.investigations.update_one({"_id": inv_id}, {"$set": {
            **doc, "score": score, "risk_score": score["score"], "risk_level": score["risk_level"],
            "category": category, "recommended_action": action, "indicator_count": len(indicators),
            "content_shingles": shingles(f"{parsed.get('subject', '')} {parsed.get('body_text', '')}"),
            "status": "completed", "completed_at": now(), "campaign_id": None}})
        if indicators:
            await db.indicators.insert_many([{**i, "owner_id": owner, "investigation_id": inv_id,
                                              "created_at": now()} for i in indicators])
        await correlate(db, owner, inv_id)
        cid = (await db.investigations.find_one({"_id": inv_id}, {"campaign_id": 1})).get("campaign_id")
        mark("correlated", f"Linked to {cid}" if cid else "No campaign link with sufficient evidence")
        await db.investigations.update_one({"_id": inv_id}, {"$set": {"timeline": timeline}})
        await audit.log(db, owner, "analysis.completed",
                        {"risk_score": score["score"], "risk_level": score["risk_level"], "campaign_id": cid}, inv_id)
    except Exception as e:
        log.exception("Investigation %s failed", inv_id)
        mark("failed", type(e).__name__)
        await db.investigations.update_one({"_id": inv_id}, {"$set": {
            "status": "failed", "error": "Analysis failed; the original evidence is preserved.", "timeline": timeline}})
        await audit.log(db, owner, "analysis.failed", {"error": type(e).__name__}, inv_id)
    return inv_id
