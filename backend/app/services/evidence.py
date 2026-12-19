"""Evidence files live in MongoDB GridFS (bucket "evidence"), named by SHA-256 and written once.

GridFS instead of local disk so evidence survives restarts on hosts with ephemeral disks, and so the database
role can allow insert-but-never-modify on the bucket, like audit_logs.
"""
import hashlib

from gridfs import AsyncGridFSBucket
from gridfs.errors import CorruptGridFile, NoFile

from app.core.db import now

BUCKET = "evidence"


def _bucket(db) -> AsyncGridFSBucket:
    return AsyncGridFSBucket(db, bucket_name=BUCKET)


async def store_file(db, owner_id: str, data: bytes, kind: str, ext: str) -> dict:
    sha = hashlib.sha256(data).hexdigest()
    name = f"{kind}/{owner_id}/{sha}{ext}"  # content-addressed: identical bytes are stored once
    if not await db[f"{BUCKET}.files"].find_one({"filename": name}, {"_id": 1}):
        await _bucket(db).upload_from_stream(name, data, metadata={"owner_id": owner_id, "sha256": sha, "kind": kind})
    return {"sha256": sha, "size": len(data), "path": name, "stored_at": now()}


async def read_file(db, meta: dict) -> bytes | None:
    try:
        stream = await _bucket(db).open_download_stream_by_name(meta["path"])
    except NoFile:
        return None
    return await stream.read()


async def verify_file(db, meta: dict) -> dict:
    try:
        data = await read_file(db, meta)
    except CorruptGridFile:  # stored chunks no longer match the recorded length: altered after storage
        return {"status": "mismatch", "expected": meta["sha256"], "actual": None, "checked_at": now()}
    if data is None:
        return {"status": "missing", "expected": meta["sha256"], "actual": None, "checked_at": now()}
    actual = hashlib.sha256(data).hexdigest()
    return {"status": "match" if actual == meta["sha256"] else "mismatch", "expected": meta["sha256"],
            "actual": actual, "checked_at": now()}
