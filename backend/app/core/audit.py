"""Append-only, hash-chained audit log. Nothing in the app updates or deletes audit_logs."""
import asyncio
import hashlib
import json

from pymongo.asynchronous.database import AsyncDatabase

from app.core.db import now

GENESIS = "0" * 64
_lock = asyncio.Lock()  # shortcut: serialises writers in one process; the unique seq index rejects cross-process races


def _entry_hash(prev_hash: str, entry: dict) -> str:
    canonical = json.dumps(entry, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256((prev_hash + canonical).encode()).hexdigest()


def _hashed_fields(doc: dict) -> dict:
    return {k: doc.get(k) for k in ("seq", "ts", "owner_id", "action", "investigation_id", "details")}


async def log(db: AsyncDatabase, owner_id: str | None, action: str, details: dict | None = None,
              investigation_id: str | None = None) -> None:
    async with _lock:
        last = await db.audit_logs.find_one(sort=[("seq", -1)])
        prev = last["hash"] if last else GENESIS
        entry = {"seq": (last["seq"] + 1) if last else 1, "ts": now().isoformat(), "owner_id": owner_id,
                 "action": action, "investigation_id": investigation_id, "details": details or {}}
        await db.audit_logs.insert_one({**entry, "prev_hash": prev, "hash": _entry_hash(prev, entry)})


async def verify_chain(db: AsyncDatabase) -> dict:
    prev, count = GENESIS, 0
    async for doc in db.audit_logs.find({}, sort=[("seq", 1)]):
        count += 1
        if doc["prev_hash"] != prev or doc["hash"] != _entry_hash(prev, _hashed_fields(doc)):
            return {"valid": False, "entries_checked": count, "first_invalid_seq": doc["seq"]}
        prev = doc["hash"]
    return {"valid": True, "entries_checked": count, "first_invalid_seq": None}
