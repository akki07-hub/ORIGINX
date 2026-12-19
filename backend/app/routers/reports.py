from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import Response
from pymongo.asynchronous.database import AsyncDatabase

from app.core import audit
from app.core.db import get_db, new_id, now, owned
from app.core.security import current_user
from app.routers.investigations import get_owned
from app.services import evidence
from app.services.report_pdf import build_report

router = APIRouter(prefix="/api", tags=["reports"])


@router.post("/investigations/{inv_id}/report", status_code=201)
async def generate(inv_id: str, user: dict = Depends(current_user), db: AsyncDatabase = Depends(get_db)):
    inv = await get_owned(db, user, inv_id)
    if inv["status"] != "completed":
        raise HTTPException(409, "Investigation has not completed")
    campaign = await db.campaigns.find_one(owned(user, _id=inv["campaign_id"])) if inv.get("campaign_id") else None
    at = now()
    pdf = build_report(inv, campaign, user.get("email", ""), at)
    meta = await evidence.store_file(db, user["_id"], pdf, "reports", ".pdf")
    rid = new_id("RPT")
    await db.reports.insert_one({"_id": rid, "owner_id": user["_id"], "investigation_id": inv_id, "created_at": at,
                                 "sha256": meta["sha256"], "path": meta["path"], "size": meta["size"],
                                 "risk_level": inv.get("risk_level"), "subject": inv.get("parsed", {}).get("subject", "")})
    await audit.log(db, user["_id"], "report.generated", {"report_id": rid, "sha256": meta["sha256"]}, inv_id)
    return {"id": rid, "investigation_id": inv_id, "sha256": meta["sha256"], "size": meta["size"], "created_at": at}


@router.get("/reports")
async def list_reports(user: dict = Depends(current_user), db: AsyncDatabase = Depends(get_db)):
    cur = db.reports.find(owned(user), {"owner_id": 0, "path": 0}).sort("created_at", -1).limit(200)
    return [{**{k: v for k, v in r.items() if k != "_id"}, "id": r["_id"]} async for r in cur]


@router.get("/reports/{rid}/download")
async def download(rid: str, user: dict = Depends(current_user), db: AsyncDatabase = Depends(get_db)):
    r = await db.reports.find_one(owned(user, _id=rid))
    if not r:
        raise HTTPException(404, "Report not found")
    await audit.log(db, user["_id"], "report.downloaded", {"report_id": rid}, r["investigation_id"])
    pdf = await evidence.read_file(db, r)
    if pdf is None:
        raise HTTPException(410, "Report file is no longer stored; generate it again")
    return Response(pdf, media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="ORIGINX-{rid}.pdf"'})
