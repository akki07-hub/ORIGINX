"""Evidence files live on disk (not in MongoDB), named by SHA-256, written once and set read-only."""
import hashlib
import os
import stat

from app.core.config import settings
from app.core.db import now


def store_file(owner_id: str, data: bytes, kind: str, ext: str) -> dict:
    sha = hashlib.sha256(data).hexdigest()
    rel = f"{kind}/{owner_id}/{sha}{ext}"
    path = settings.storage_dir / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    if not path.exists():
        path.write_bytes(data)
        os.chmod(path, stat.S_IREAD)
    return {"sha256": sha, "size": len(data), "path": rel, "stored_at": now()}


def verify_file(meta: dict) -> dict:
    path = settings.storage_dir / meta["path"]
    if not path.is_file():
        return {"status": "missing", "expected": meta["sha256"], "actual": None, "checked_at": now()}
    actual = hashlib.sha256(path.read_bytes()).hexdigest()
    return {"status": "match" if actual == meta["sha256"] else "mismatch", "expected": meta["sha256"],
            "actual": actual, "checked_at": now()}


def read_file(meta: dict) -> bytes:
    return (settings.storage_dir / meta["path"]).read_bytes()
