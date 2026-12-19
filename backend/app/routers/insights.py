"""Read-side views: dashboard metrics, campaigns + graph, origin map, audit log, platform status."""
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException
from pymongo.asynchronous.database import AsyncDatabase

from app.core import audit
from app.core.config import settings
from app.core.db import get_db, now, owned
from app.core.security import current_user
from app.routers.investigations import SUMMARY, summary

router = APIRouter(prefix="/api", tags=["insights"])

PHISHING = ["Phishing", "Credential Theft"]
BEC = ["Business Email Compromise", "Executive Impersonation", "Invoice Fraud", "Payment Redirection"]
LEVELS = ["Safe", "Low", "Medium", "High", "Critical"]


@router.get("/dashboard")
async def dashboard(user: dict = Depends(current_user), db: AsyncDatabase = Depends(get_db)):
    base = owned(user, status="completed")
    by_level = {d["_id"]: d["n"] async for d in await db.investigations.aggregate(
        [{"$match": base}, {"$group": {"_id": "$risk_level", "n": {"$sum": 1}}}])}
    by_cat = {d["_id"]: d["n"] async for d in await db.investigations.aggregate(
        [{"$match": {**base, "risk_level": {"$ne": "Safe"}}}, {"$group": {"_id": "$category", "n": {"$sum": 1}}}])}
    since = now() - timedelta(days=13)
    daily = {d["_id"]: d for d in [x async for x in await db.investigations.aggregate([
        {"$match": {**owned(user), "created_at": {"$gte": since.replace(hour=0, minute=0, second=0, microsecond=0)}}},
        {"$group": {"_id": {"$dateToString": {"format": "%Y-%m-%d", "date": "$created_at"}}, "total": {"$sum": 1},
                    "threats": {"$sum": {"$cond": [{"$in": ["$risk_level", ["Medium", "High", "Critical"]]}, 1, 0]}}}}])]}
    activity = []
    for i in range(14):
        day = (since + timedelta(days=i)).strftime("%Y-%m-%d")
        activity.append({"date": day, "total": daily.get(day, {}).get("total", 0),
                         "threats": daily.get(day, {}).get("threats", 0)})
    recent = [summary(d) async for d in db.investigations.find(owned(user), SUMMARY).sort("created_at", -1).limit(8)]
    alerts = [summary(d) async for d in db.investigations.find(
        {**base, "risk_level": {"$in": ["High", "Critical"]}}, SUMMARY).sort("created_at", -1).limit(6)]
    return {
        "totals": {"analysed": sum(by_level.values()), "safe": by_level.get("Safe", 0),
                   "suspicious": by_level.get("Low", 0) + by_level.get("Medium", 0),
                   "high_risk": by_level.get("High", 0) + by_level.get("Critical", 0),
                   "phishing": sum(by_cat.get(c, 0) for c in PHISHING), "bec": sum(by_cat.get(c, 0) for c in BEC),
                   "campaigns": await db.campaigns.count_documents(owned(user)),
                   "failed": await db.investigations.count_documents(owned(user, status="failed"))},
        "distribution": [{"level": lv, "count": by_level.get(lv, 0)} for lv in LEVELS],
        "categories": sorted([{"category": k or "Unclassified", "count": v} for k, v in by_cat.items()],
                             key=lambda x: -x["count"]),
        "activity": activity, "recent": recent, "alerts": alerts}


@router.get("/campaigns")
async def campaigns(user: dict = Depends(current_user), db: AsyncDatabase = Depends(get_db)):
    cur = db.campaigns.find(owned(user), {"links": 0}).sort("last_seen", -1)
    return [{**{k: v for k, v in c.items() if k not in ("_id", "owner_id")}, "id": c["_id"]} async for c in cur]


@router.get("/campaigns/{cid}")
async def campaign(cid: str, user: dict = Depends(current_user), db: AsyncDatabase = Depends(get_db)):
    c = await db.campaigns.find_one(owned(user, _id=cid))
    if not c:
        raise HTTPException(404, "Campaign not found")
    members = [summary(d) async for d in db.investigations.find(owned(user, _id={"$in": c["members"]}), SUMMARY)]
    c["id"] = c.pop("_id")
    c.pop("owner_id")
    return {**c, "member_details": members}


@router.get("/graph")
async def graph(investigation_id: str | None = None, user: dict = Depends(current_user),
                db: AsyncDatabase = Depends(get_db)):
    """Nodes: emails, campaigns, and non-generic indicators shared by 2+ emails (or all of a focused email's)."""
    inv_filter = owned(user, status="completed")
    focus_ids: set[str] | None = None
    if investigation_id:
        if not await db.investigations.find_one(owned(user, _id=investigation_id), {"_id": 1}):
            raise HTTPException(404, "Investigation not found")
        focus_ids = {investigation_id}
        async for l in db.investigation_links.find({"owner_id": user["_id"],
                                                    "$or": [{"a": investigation_id}, {"b": investigation_id}]}):
            focus_ids |= {l["a"], l["b"]}
        inv_filter["_id"] = {"$in": list(focus_ids)}
    invs = {d["_id"]: d async for d in db.investigations.find(inv_filter, SUMMARY).sort("created_at", -1).limit(300)}
    inds: dict[tuple, set] = {}
    async for i in db.indicators.find({"owner_id": user["_id"], "generic": False,
                                       "investigation_id": {"$in": list(invs)},
                                       "type": {"$in": ["ip", "domain", "url", "sha256"]}}):
        inds.setdefault((i["type"], i["value"]), set()).add(i["investigation_id"])
    nodes, edges = [], []
    for iid, d in invs.items():
        s = summary(d)
        nodes.append({"data": {"id": iid, "type": "email", "label": (s["subject"] or iid)[:40], "risk_level":
                               s["risk_level"], "risk_score": s["risk_score"], "is_demo": s["is_demo"]}})
    for (t, v), members in inds.items():
        if len(members) < 2 and not (investigation_id and investigation_id in members):
            continue
        nid = f"{t}:{v}"
        nodes.append({"data": {"id": nid, "type": t, "label": v if len(v) < 40 else v[:37] + "…", "value": v,
                               "shared_by": len(members)}})
        for m in members:
            edges.append({"data": {"id": f"{m}->{nid}", "source": m, "target": nid, "kind": "has_indicator",
                                   "evidence": f"{t} {v} appears in this email"}})
    async for c in db.campaigns.find(owned(user)):
        members = [m for m in c["members"] if m in invs]
        if not members:
            continue
        nodes.append({"data": {"id": c["_id"], "type": "campaign", "label": c["name"][:40],
                               "confidence": c["confidence"], "is_demo": c.get("is_demo", False)}})
        for m in members:
            edges.append({"data": {"id": f"{c['_id']}->{m}", "source": c["_id"], "target": m, "kind": "member",
                                   "evidence": f"Member of {c['_id']} ({c['confidence']} confidence)"}})
    async for l in db.investigation_links.find({"owner_id": user["_id"], "a": {"$in": list(invs)},
                                                "b": {"$in": list(invs)}}):
        content = [e for e in l["evidence"] if e["type"] == "content"]
        if content:
            edges.append({"data": {"id": f"sim:{l['a']}:{l['b']}", "source": l["a"], "target": l["b"],
                                   "kind": "similar_content", "strength": content[0]["strength"],
                                   "evidence": content[0]["detail"]}})
    return {"nodes": nodes, "edges": edges}


@router.get("/origin-map")
async def origin_map(user: dict = Depends(current_user), db: AsyncDatabase = Depends(get_db)):
    points, unmapped = [], 0
    async for d in db.investigations.find(owned(user, status="completed"),
                                          {"origin.map_points": 1, "origin.ips": 1, "risk_level": 1, "parsed.subject": 1,
                                           "is_demo": 1}).sort("created_at", -1).limit(500):
        mp = d.get("origin", {}).get("map_points", [])
        unmapped += max(0, len(d.get("origin", {}).get("ips", [])) - len(mp))
        for p in mp:
            points.append({**p, "investigation_id": d["_id"], "risk_level": d.get("risk_level"),
                           "subject": d.get("parsed", {}).get("subject", "")})
    return {"points": points, "unmapped_ips": unmapped, "geo_configured": bool(settings.geoip_city_db),
            "disclaimer": "Locations show network infrastructure, not people."}


@router.get("/audit")
async def my_audit(user: dict = Depends(current_user), db: AsyncDatabase = Depends(get_db)):
    cur = db.audit_logs.find({"owner_id": user["_id"]}, {"_id": 0, "owner_id": 0}).sort("seq", -1).limit(200)
    return {"entries": [d async for d in cur], "chain": await audit.verify_chain(db)}


@router.get("/status")
async def status(user: dict = Depends(current_user)):
    def s(ok: bool, what: str):
        return {"configured": ok, "detail": what}
    return {
        "ai": s(bool(settings.anthropic_api_key), f"Anthropic {settings.anthropic_model}"),
        "virustotal": s(bool(settings.virustotal_api_key), f"Max {settings.virustotal_max_lookups} lookups/investigation"),
        "abuseipdb": s(bool(settings.abuseipdb_api_key), "IP abuse reputation"),
        "geoip": s(bool(settings.geoip_city_db), "Local .mmdb database (DB-IP Lite or MaxMind GeoLite2)"),
        "gmail": s(bool(settings.google_client_id and settings.google_client_secret and settings.token_encryption_key),
                   "Gmail API, read-only scope"),
        "outlook": s(bool(settings.microsoft_client_id and settings.microsoft_client_secret
                          and settings.token_encryption_key), "Microsoft Graph, Mail.Read"),
        "dns": s(True, "System DNS resolver for SPF/DKIM/DMARC"),
    }
