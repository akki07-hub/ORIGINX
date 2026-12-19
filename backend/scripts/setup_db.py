"""Idempotent database setup ("migration"): collections, JSON-schema validators, indexes, and a least-privilege
application role that may only *insert* into audit_logs.

    python scripts/setup_db.py                       # schema + indexes
    python scripts/setup_db.py --create-app-user     # also create role + user (needs an admin MONGO_URI)

The role is only enforced once MongoDB runs with security.authorization: enabled (see README).
"""
import argparse
import asyncio
import getpass
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.core.config import settings  # noqa: E402
from app.core.db import INDEXES, ensure_schema, make_client  # noqa: E402

ROLE = "originxApp"


async def main(create_user: bool) -> None:
    client = make_client()
    db = client[settings.mongo_db]
    await ensure_schema(db)
    print(f"Schema and indexes ensured on database '{settings.mongo_db}' ({len(INDEXES)} collections).")
    try:
        opts = await client.admin.command("getCmdLineOpts")
        auth_on = opts.get("parsed", {}).get("security", {}).get("authorization") == "enabled"
    except Exception:
        auth_on = True  # we are not allowed to ask, which itself means auth is on
    print("MongoDB access control:", "ENABLED" if auth_on else
          "DISABLED - any local process can read/write the database and the audit role is not enforced")
    if create_user:
        data = [n for n in INDEXES if n != "audit_logs"]
        privileges = [{"resource": {"db": settings.mongo_db, "collection": c},
                       "actions": ["find", "insert", "update", "remove", "createIndex"]} for c in data]
        privileges.append({"resource": {"db": settings.mongo_db, "collection": "audit_logs"},
                           "actions": ["find", "insert"]})  # append-only: no update/remove
        try:
            await db.command("createRole", ROLE, privileges=privileges, roles=[])
        except Exception as e:
            if "already exists" not in str(e):
                raise
            await db.command("updateRole", ROLE, privileges=privileges, roles=[])
        pwd = getpass.getpass("Password for MongoDB user 'originx_app': ")
        try:
            await db.command("createUser", "originx_app", pwd=pwd, roles=[ROLE])
        except Exception as e:
            if "already exists" not in str(e):
                raise
            await db.command("updateUser", "originx_app", pwd=pwd, roles=[ROLE])
        print(f"Role '{ROLE}' and user 'originx_app' ready. Set MONGO_URI="
              f"mongodb://originx_app:<password>@127.0.0.1:27017/{settings.mongo_db}?authSource={settings.mongo_db}")
    await client.close()


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--create-app-user", action="store_true")
    asyncio.run(main(p.parse_args().create_app_user))
