"""Resettable synthetic demo dataset. Demo emails run through the real pipeline and are flagged is_demo."""
from fastapi import APIRouter, Depends
from pymongo.asynchronous.database import AsyncDatabase

from app.core import audit
from app.core.config import BACKEND_DIR
from app.core.db import get_db, owned
from app.core.security import current_user, demo_limiter
from app.services.correlation import rebuild_campaigns
from app.services.pipeline import run_investigation

router = APIRouter(prefix="/api/demo", tags=["demo"])
DEMO_DIR = BACKEND_DIR / "demo_emails"


async def _clear(db, user) -> int:
    ids = [d["_id"] async for d in db.investigations.find(owned(user, is_demo=True), {"_id": 1})]
    if ids:
        await db.investigations.delete_many(owned(user, _id={"$in": ids}))
        await db.indicators.delete_many(owned(user, investigation_id={"$in": ids}))
        await db.investigation_links.delete_many(owned(user, **{"$or": [{"a": {"$in": ids}}, {"b": {"$in": ids}}]}))
        await db.reports.delete_many(owned(user, investigation_id={"$in": ids}))
        await rebuild_campaigns(db, user["_id"])
    return len(ids)  # evidence files are content-addressed and kept; audit entries are never deleted


@router.post("/load")
async def load(user: dict = Depends(current_user), db: AsyncDatabase = Depends(get_db)):
    demo_limiter.check(user["_id"])  # each load makes several paid AI/intel calls
    removed = await _clear(db, user)
    created = []
    for path in sorted(DEMO_DIR.glob("*.eml")):
        created.append(await run_investigation(db, user, raw=path.read_bytes(), source="demo",
                                               filename=path.name, is_demo=True))
    await audit.log(db, user["_id"], "demo.loaded", {"created": len(created), "removed": removed})
    return {"created": len(created), "removed": removed}


@router.post("/reset")
async def reset(user: dict = Depends(current_user), db: AsyncDatabase = Depends(get_db)):
    removed = await _clear(db, user)
    await audit.log(db, user["_id"], "demo.reset", {"removed": removed})
    return {"removed": removed}
