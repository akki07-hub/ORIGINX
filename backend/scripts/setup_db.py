"""Idempotent database setup ("migration"): collections, JSON-schema validators, indexes, and least-privilege users.

    python scripts/setup_db.py              # schema + indexes (uses MONGO_ADMIN_URI from .mongo-admin.env if present)
    python scripts/setup_db.py --provision  # also create admin, app and test users with generated passwords

--provision writes the app and test connection strings into backend/.env and the admin one into
backend/.mongo-admin.env (both git-ignored). The app role may only *insert* into audit_logs; MongoDB enforces this
only once security.authorization is enabled (see README).
"""
import argparse
import asyncio
import secrets
import sys
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND))

from dotenv import dotenv_values  # noqa: E402 (installed with pydantic-settings)
from gridfs import AsyncGridFSBucket  # noqa: E402
from pymongo import AsyncMongoClient  # noqa: E402

from app.core.config import settings  # noqa: E402
from app.core.db import INDEXES, ensure_schema  # noqa: E402

ROLE, APP_USER, TEST_USER, ADMIN_USER = "originxApp", "originx_app", "originx_test", "originx_admin"
ENV, ADMIN_ENV, HOST = BACKEND / ".env", BACKEND / ".mongo-admin.env", "127.0.0.1:27017"


def set_env(path: Path, values: dict[str, str]) -> None:
    """Update KEY=value lines in place, appending missing keys; other lines are preserved."""
    src = path if path.exists() else BACKEND / ".env.example"
    lines = src.read_text(encoding="utf-8").splitlines() if src.exists() else []
    pending = dict(values)
    for i, line in enumerate(lines):
        key = line.split("=", 1)[0].strip()
        if key in pending:
            lines[i] = f"{key}={pending.pop(key)}"
    lines += [f"{k}={v}" for k, v in pending.items()]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


async def upsert_user(db, name: str, pwd: str, roles: list) -> None:
    exists = (await db.command("usersInfo", name))["users"]
    await db.command("updateUser" if exists else "createUser", name, pwd=pwd, roles=roles)


async def auth_enabled(client) -> bool:
    try:
        opts = await client.admin.command("getCmdLineOpts")
        return opts.get("parsed", {}).get("security", {}).get("authorization") == "enabled"
    except Exception:
        return True  # refused to tell us, which only happens with access control on


# Append-only collections: the app may read and add, never update or delete. GridFS also needs to list and
# create its own indexes on first use.
APPEND_ONLY = {"audit_logs": ["find", "insert"],
               "evidence.files": ["find", "insert", "listIndexes", "createIndex"],
               "evidence.chunks": ["find", "insert", "listIndexes", "createIndex"]}


async def migrate_disk_evidence(db) -> None:
    """One-off: copy evidence saved by older versions under storage/ into GridFS, under the same name."""
    root = settings.storage_dir
    files = [p for p in root.rglob("*") if p.is_file()] if root.is_dir() else []
    moved = 0
    for p in files:
        name = p.relative_to(root).as_posix()
        if not await db["evidence.files"].find_one({"filename": name}, {"_id": 1}):
            await AsyncGridFSBucket(db, bucket_name="evidence").upload_from_stream(name, p.read_bytes(),
                                                                                  metadata={"migrated_from_disk": True})
            moved += 1
    if files:
        print(f"Disk evidence: {len(files)} files found, {moved} copied into GridFS (originals left in place).")


async def main(provision: bool) -> None:
    admin_uri = dotenv_values(ADMIN_ENV).get("MONGO_ADMIN_URI") if ADMIN_ENV.exists() else None
    client = AsyncMongoClient(admin_uri or settings.mongo_uri, serverSelectionTimeoutMS=5000)
    db = client[settings.mongo_db]
    await ensure_schema(db)
    print(f"Schema and indexes ensured on '{settings.mongo_db}' ({len(INDEXES)} collections).")

    await migrate_disk_evidence(db)
    if provision and await auth_enabled(client) and not admin_uri:
        sys.exit("Access control is already on and no admin URI is stored; provision before enabling it.")
    if provision or admin_uri:  # keep the least-privilege role current whenever we can administer it
        data = [n for n in INDEXES if n not in APPEND_ONLY]
        privileges = [{"resource": {"db": settings.mongo_db, "collection": c},
                       "actions": ["find", "insert", "update", "remove"]} for c in data]
        privileges += [{"resource": {"db": settings.mongo_db, "collection": c}, "actions": actions}
                       for c, actions in APPEND_ONLY.items()]
        role_exists = (await db.command("rolesInfo", ROLE))["roles"]
        await db.command("updateRole" if role_exists else "createRole", ROLE, privileges=privileges, roles=[])
        print(f"Role {ROLE} updated: audit_logs and evidence are insert-only.")

    if provision:
        pw ={u: secrets.token_urlsafe(24) for u in (ADMIN_USER, APP_USER, TEST_USER)}
        await upsert_user(client.admin, ADMIN_USER, pw[ADMIN_USER], [{"role": "root", "db": "admin"}])
        await upsert_user(db, APP_USER, pw[APP_USER], [ROLE])
        await upsert_user(client.admin, TEST_USER, pw[TEST_USER], [{"role": "dbOwner", "db": "originx_test"}])

        ADMIN_ENV.write_text("# MongoDB administrator. Keep out of the app's environment; move to a password manager.\n"
                             f"MONGO_ADMIN_URI=mongodb://{ADMIN_USER}:{pw[ADMIN_USER]}@{HOST}/?authSource=admin\n",
                             encoding="utf-8")
        set_env(ENV, {"MONGO_URI": f"mongodb://{APP_USER}:{pw[APP_USER]}@{HOST}/{settings.mongo_db}"
                                   f"?authSource={settings.mongo_db}",
                      "MONGO_TEST_URI": f"mongodb://{TEST_USER}:{pw[TEST_USER]}@{HOST}/originx_test?authSource=admin"})
        print(f"Users {ADMIN_USER}, {APP_USER} (role {ROLE}) and {TEST_USER} ready.")
        print(f"Connection strings written to {ENV.name} and {ADMIN_ENV.name} (passwords not printed).")

    print("MongoDB access control:", "ENABLED" if await auth_enabled(client) else
          "DISABLED - any local process can read and write the database; the audit role is not enforced yet")
    await client.close()


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--provision", action="store_true")
    asyncio.run(main(p.parse_args().provision))
