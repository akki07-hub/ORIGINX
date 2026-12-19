"""Campaign correlation over a user's own investigations.

Pair evidence strength:
  strong   - same attachment SHA-256, same exact non-generic URL
  moderate - same non-generic sender/reply-to/link domain, same non-provider IP, body similarity >= 0.6
  weak     - body similarity 0.4-0.6, same display name, same sender local-part
Two emails are linked with >=1 strong or >=2 moderate pieces. Campaigns = connected components of links.
"""
import hashlib
import re
import zlib

from pymongo import UpdateOne

from app.core.db import now
from app.services.domains import SHORTENERS, classify_ip, is_generic_domain, org_domain

GENERIC_NAMES = {"", "admin", "support", "info", "noreply", "no-reply", "service", "team", "billing", "accounts"}


def shingles(text: str, k: int = 5) -> list[int]:
    words = re.findall(r"[a-z0-9]+", text.lower())[:3000]
    grams = {" ".join(words[i:i + k]) for i in range(max(0, len(words) - k + 1))}
    return sorted({zlib.crc32(g.encode()) for g in grams})[:600]


def jaccard(a: list[int], b: list[int]) -> float:
    sa, sb = set(a), set(b)
    return len(sa & sb) / len(sa | sb) if sa and sb else 0.0


def extract_indicators(parsed: dict, received: dict | None, origin: dict) -> list[dict]:
    out: list[dict] = []

    def add(type_, value, generic, role):
        if value and not any(i["type"] == type_ and i["value"] == value for i in out):
            out.append({"type": type_, "value": value, "generic": generic, "role": role})

    shared_ips = {e["ip"] for e in origin.get("ips", []) if e.get("shared_infrastructure")}
    if received:
        if received.get("handoff_ip"):
            ip = received["handoff_ip"]
            add("ip", ip, ip in shared_ips or classify_ip(ip) not in ("public", "documentation"), "sending_ip")
        for c in received.get("candidate_origins", []):
            add("ip", c["ip"], c["ip"] in shared_ips, "candidate_origin")
    frm = parsed.get("from") or {}
    if frm.get("domain"):
        add("domain", org_domain(frm["domain"]), is_generic_domain(frm["domain"]), "sender_domain")
        add("sender", frm["address"], False, "sender_address")
        local = frm["address"].split("@")[0]
        add("sender_local", local, local in GENERIC_NAMES, "sender_local_part")
        if frm.get("name"):
            add("display_name", frm["name"].strip().lower(), frm["name"].strip().lower() in GENERIC_NAMES,
                "display_name")
    for r in parsed.get("reply_to", []):
        add("domain", org_domain(r["domain"]), is_generic_domain(r["domain"]), "reply_to_domain")
        add("sender", r["address"], False, "reply_to_address")
    for u in parsed.get("urls", [])[:100]:
        dom = u["domain"]
        generic = is_generic_domain(dom) or org_domain(dom) in SHORTENERS
        add("url", u["url"].split("#")[0], generic or not dom, "link")
        if classify_ip(dom.strip("[]")) == "invalid":  # an IP-literal host is not a domain
            add("domain", org_domain(dom), generic, "link_domain")
    for a in parsed.get("attachments", []):
        if a["size"] > 0:
            add("sha256", a["sha256"], False, "attachment")
    return out


def _strength(t: str) -> str | None:
    if t in ("sha256", "url"):
        return "strong"
    if t in ("domain", "ip"):
        return "moderate"
    if t in ("sender", "display_name", "sender_local"):
        return "weak"  # an exact address already implies its domain; don't double count
    return None


def _linked(evidence: list[dict]) -> bool:
    strong = sum(e["strength"] == "strong" for e in evidence)
    moderate = sum(e["strength"] == "moderate" for e in evidence)
    return strong >= 1 or moderate >= 2


def _overall(evidence: list[dict]) -> str:
    if any(e["strength"] == "strong" for e in evidence):
        return "Strong"
    return "Moderate" if _linked(evidence) else "Weak"


async def correlate(db, owner_id: str, inv_id: str) -> None:
    me = await db.investigations.find_one({"_id": inv_id, "owner_id": owner_id})
    if not me:
        return
    mine = [i async for i in db.indicators.find({"investigation_id": inv_id, "generic": False})]
    pairs: dict[str, list[dict]] = {}
    if mine:
        q = {"owner_id": owner_id, "investigation_id": {"$ne": inv_id}, "generic": False,
             "$or": [{"type": i["type"], "value": i["value"]} for i in mine]}
        async for other in db.indicators.find(q):
            s = _strength(other["type"])
            if not s:
                continue
            ev = pairs.setdefault(other["investigation_id"], [])
            if not any(e["type"] == other["type"] and e["value"] == other["value"] for e in ev):
                ev.append({"type": other["type"], "value": other["value"], "strength": s,
                           "detail": f"Both emails contain {other['type'].replace('_', ' ')} {other['value']}"})
    # shortcut: content similarity scans this user's latest 500 investigations; use MinHash/LSH beyond that
    my_sh = me.get("content_shingles", [])
    if my_sh:
        async for other in db.investigations.find({"owner_id": owner_id, "_id": {"$ne": inv_id}, "status": "completed"},
                                                  {"content_shingles": 1}).sort("created_at", -1).limit(500):
            sim = jaccard(my_sh, other.get("content_shingles", []))
            if sim >= 0.4:
                pairs.setdefault(other["_id"], []).append({
                    "type": "content", "value": f"{sim:.0%}", "strength": "moderate" if sim >= 0.6 else "weak",
                    "detail": f"Message text is {sim:.0%} similar (5-word shingle Jaccard)"})
    ops = []
    for other_id, ev in pairs.items():
        a, b = sorted([inv_id, other_id])
        ops.append(UpdateOne({"owner_id": owner_id, "a": a, "b": b},
                             {"$set": {"evidence": ev, "strength": _overall(ev), "linked": _linked(ev),
                                       "updated_at": now()}}, upsert=True))
    if ops:
        await db.investigation_links.bulk_write(ops)
    await rebuild_campaigns(db, owner_id)


async def rebuild_campaigns(db, owner_id: str) -> None:
    """Recompute campaigns as connected components of linked pairs. Campaign ids are derived from the
    earliest member so they stay stable as campaigns grow."""
    parent: dict[str, str] = {}

    def find(x):
        parent.setdefault(x, x)
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    # A campaign is a set of related *suspicious* emails: two ordinary emails from the same vendor are not one.
    safe = {i["_id"] async for i in db.investigations.find({"owner_id": owner_id, "risk_level": "Safe"}, {"_id": 1})}
    links = [l async for l in db.investigation_links.find({"owner_id": owner_id, "linked": True})
             if l["a"] not in safe and l["b"] not in safe]
    for l in links:
        parent[find(l["a"])] = find(l["b"])
    groups: dict[str, list[str]] = {}
    for node in list(parent):
        groups.setdefault(find(node), []).append(node)

    keep = []
    for members in groups.values():
        if len(members) < 2:
            continue
        invs = [i async for i in db.investigations.find({"_id": {"$in": members}, "owner_id": owner_id},
                                                         {"created_at": 1, "risk_score": 1, "risk_level": 1,
                                                          "is_demo": 1, "parsed.subject": 1})]
        if len(invs) < 2:
            continue
        invs.sort(key=lambda i: i["created_at"])
        cid = "CMP-" + hashlib.sha256(invs[0]["_id"].encode()).hexdigest()[:8].upper()
        member_ids = [i["_id"] for i in invs]
        mlinks = [l for l in links if l["a"] in member_ids and l["b"] in member_ids]
        shared: dict[tuple, dict] = {}
        for l in mlinks:
            for e in l["evidence"]:
                shared.setdefault((e["type"], e["value"]), {**e, "seen_in_links": 0})["seen_in_links"] += 1
        top = sorted(shared.values(), key=lambda e: ({"strong": 0, "moderate": 1, "weak": 2}[e["strength"]],
                                                    -e["seen_in_links"]))
        name = next((f"Campaign around {e['value'][:60]}" for t in ("domain", "url", "ip") for e in top if e["type"] == t),
                    next((f"Shared-attachment campaign ({e['value'][:12]}…)" for e in top if e["type"] == "sha256"),
                         f"Related emails ({member_ids[0]})"))
        doc = {"owner_id": owner_id, "name": name, "members": member_ids,
               "links": [{"a": l["a"], "b": l["b"], "strength": l["strength"], "evidence": l["evidence"]}
                         for l in mlinks],
               "shared_indicators": top[:30], "confidence": "Strong" if any(l["strength"] == "Strong" for l in mlinks)
               else "Moderate", "first_seen": invs[0]["created_at"], "last_seen": invs[-1]["created_at"],
               "max_risk_score": max(i.get("risk_score") or 0 for i in invs),
               "is_demo": all(i.get("is_demo") for i in invs), "updated_at": now()}
        await db.campaigns.update_one({"_id": cid}, {"$set": doc, "$setOnInsert": {"created_at": now()}}, upsert=True)
        await db.investigations.update_many({"_id": {"$in": member_ids}, "owner_id": owner_id},
                                            {"$set": {"campaign_id": cid}})
        keep.append(cid)
    stale = {"owner_id": owner_id, "_id": {"$nin": keep}}
    await db.campaigns.delete_many(stale)
    await db.investigations.update_many({"owner_id": owner_id, "campaign_id": {"$nin": keep + [None]}},
                                        {"$set": {"campaign_id": None}})
