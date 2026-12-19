import re

from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile
from pydantic import BaseModel, Field
from pymongo.asynchronous.database import AsyncDatabase

from app.core import audit
from app.core.config import settings
from app.core.db import get_db, owned
from app.core.security import current_user, investigation_limiter
from app.services import evidence
from app.services.pipeline import run_investigation

router = APIRouter(prefix="/api/investigations", tags=["investigations"])

SUMMARY = {"_id": 1, "created_at": 1, "status": 1, "source": 1, "is_demo": 1, "risk_score": 1, "risk_level": 1,
           "category": 1, "campaign_id": 1, "filename": 1, "parsed.subject": 1, "parsed.from": 1,
           "parsed.content_only": 1, "evidence.sha256": 1, "authentication.spf.result": 1,
           "authentication.dkim.result": 1, "authentication.dmarc.result": 1, "ai.status": 1,
           "parsed.date_iso": 1, "parsed.attachments.filename": 1,
           # inbox-style preview line, cut in the database so list views never ship whole bodies
           "snippet": {"$substrCP": [{"$ifNull": ["$parsed.body_text", ""]}, 0, 240]}}


def summary(doc: dict) -> dict:
    p = doc.get("parsed", {})
    auth = doc.get("authentication", {})
    return {"id": doc["_id"], "created_at": doc["created_at"], "status": doc["status"], "source": doc["source"],
            "email_date": p.get("date_iso"), "snippet": " ".join((doc.get("snippet") or "").split())[:180],
            "attachments": [a.get("filename", "") for a in p.get("attachments", [])][:3],
            "is_demo": doc.get("is_demo", False), "risk_score": doc.get("risk_score"),
            "risk_level": doc.get("risk_level"), "category": doc.get("category"),
            "campaign_id": doc.get("campaign_id"), "subject": p.get("subject", ""), "from": p.get("from"),
            "content_only": p.get("content_only", False), "sha256": doc.get("evidence", {}).get("sha256"),
            "auth": {k: auth.get(k, {}).get("result") for k in ("spf", "dkim", "dmarc")},
            "ai_status": doc.get("ai", {}).get("status")}


async def get_owned(db, user, inv_id: str, projection=None) -> dict:
    doc = await db.investigations.find_one(owned(user, _id=inv_id), projection)
    if not doc:
        raise HTTPException(404, "Investigation not found")  # same answer for "missing" and "not yours"
    return doc


class PasteIn(BaseModel):
    content: str = Field(min_length=1, max_length=2_000_000)


@router.post("/upload", status_code=201)
async def upload(file: UploadFile = File(...), user: dict = Depends(current_user), db: AsyncDatabase = Depends(get_db)):
    investigation_limiter.check(user["_id"])
    name = (file.filename or "").lower()
    if not name.endswith(".eml") and file.content_type not in ("message/rfc822",):
        raise HTTPException(415, "Upload an original .eml file (message/rfc822)")
    limit = settings.max_upload_mb * 1024 * 1024
    raw = await file.read(limit + 1)
    if len(raw) > limit:
        raise HTTPException(413, f"File larger than {settings.max_upload_mb} MB")
    if not raw.strip():
        raise HTTPException(400, "File is empty")
    inv_id = await run_investigation(db, user, raw=raw, source="upload", filename=(file.filename or "")[:255])
    return summary(await get_owned(db, user, inv_id, SUMMARY))


@router.post("/paste", status_code=201)
async def paste(body: PasteIn, user: dict = Depends(current_user), db: AsyncDatabase = Depends(get_db)):
    investigation_limiter.check(user["_id"])
    inv_id = await run_investigation(db, user, text=body.content, source="paste")
    return summary(await get_owned(db, user, inv_id, SUMMARY))


@router.get("")
async def list_investigations(q: str = Query("", max_length=200), risk_level: str | None = None,
                              source: str | None = None, campaign_id: str | None = None,
                              limit: int = Query(25, ge=1, le=100), offset: int = Query(0, ge=0),
                              user: dict = Depends(current_user), db: AsyncDatabase = Depends(get_db)):
    filt = owned(user)
    if q:
        rx = {"$regex": re.escape(q), "$options": "i"}
        filt["$or"] = [{"parsed.subject": rx}, {"parsed.from.address": rx}, {"parsed.from.name": rx}, {"_id": rx},
                       {"evidence.sha256": rx}]
    if risk_level:  # one level, or several separated by commas: "Medium,High,Critical"
        levels = [lv for lv in risk_level.split(",") if lv]
        filt["risk_level"] = levels[0] if len(levels) == 1 else {"$in": levels}
    for key, val in (("source", source), ("campaign_id", campaign_id)):
        if val:
            filt[key] = val
    total = await db.investigations.count_documents(filt)
    cur = db.investigations.find(filt, SUMMARY).sort("created_at", -1).skip(offset).limit(limit)
    return {"total": total, "items": [summary(d) async for d in cur]}


@router.get("/{inv_id}")
async def get_investigation(inv_id: str, user: dict = Depends(current_user), db: AsyncDatabase = Depends(get_db)):
    doc = await get_owned(db, user, inv_id, {"content_shingles": 0})
    doc["id"] = doc.pop("_id")
    doc.pop("owner_id", None)
    return doc


@router.post("/{inv_id}/verify-evidence")
async def verify_evidence(inv_id: str, user: dict = Depends(current_user), db: AsyncDatabase = Depends(get_db)):
    doc = await get_owned(db, user, inv_id, {"evidence": 1, "parsed.attachments": 1})
    result = await evidence.verify_file(db, doc["evidence"])
    atts = []
    for a in doc.get("parsed", {}).get("attachments", []):
        r = await evidence.verify_file(db, {"path": a["stored_path"], "sha256": a["sha256"]})
        atts.append({"filename": a["filename"], **r})
    await db.investigations.update_one({"_id": inv_id}, {"$push": {"evidence_checks": {**result, "attachments": atts}}})
    await audit.log(db, user["_id"], "evidence.verified", {"status": result["status"]}, inv_id)
    return {**result, "attachments": atts,
            "note": "A matching hash proves the stored file is byte-identical to what was received at upload. "
                    "It does not prove the email itself is authentic, nor establish legal chain of custody."}


@router.get("/{inv_id}/audit")
async def investigation_audit(inv_id: str, user: dict = Depends(current_user), db: AsyncDatabase = Depends(get_db)):
    await get_owned(db, user, inv_id, {"_id": 1})
    cur = db.audit_logs.find({"owner_id": user["_id"], "investigation_id": inv_id}, {"_id": 0}).sort("seq", 1)
    return [d async for d in cur]
