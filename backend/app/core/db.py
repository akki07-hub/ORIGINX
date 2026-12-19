"""MongoDB access. Every collection that holds user data carries owner_id; callers filter with owned()."""
import logging
import secrets
from datetime import UTC, datetime

from fastapi import Request
from pymongo import ASCENDING, DESCENDING, AsyncMongoClient
from pymongo.asynchronous.database import AsyncDatabase
from pymongo.errors import CollectionInvalid, OperationFailure

from app.core.config import settings

log = logging.getLogger("originx")


def make_client() -> AsyncMongoClient:
    return AsyncMongoClient(settings.mongo_uri, tz_aware=True, serverSelectionTimeoutMS=5000)


def get_db(request: Request) -> AsyncDatabase:
    return request.app.state.db


def owned(user: dict, **filters) -> dict:
    """Query filter that restricts results to the given user's own documents."""
    return {"owner_id": user["_id"], **filters}


def now() -> datetime:
    return datetime.now(UTC)


def new_id(prefix: str) -> str:
    return f"{prefix}-{now():%Y%m%d}-{secrets.token_hex(4).upper()}"


# JSON-schema validators: MongoDB rejects documents missing these fields.
VALIDATORS = {
    "users": {"required": ["_id", "email", "password_hash", "created_at"],
              "properties": {"email": {"bsonType": "string"}, "password_hash": {"bsonType": "string"}}},
    "sessions": {"required": ["token_hash", "user_id", "expires_at"]},
    "investigations": {"required": ["_id", "owner_id", "status", "source", "created_at"],
                       "properties": {"status": {"enum": ["processing", "completed", "failed"]},
                                      "source": {"enum": ["upload", "paste", "gmail", "demo"]}}},
    "indicators": {"required": ["owner_id", "investigation_id", "type", "value", "generic"]},
    "investigation_links": {"required": ["owner_id", "a", "b", "evidence", "strength"]},
    "campaigns": {"required": ["_id", "owner_id", "members"]},
    "reports": {"required": ["_id", "owner_id", "investigation_id", "sha256", "path", "created_at"]},
    "audit_logs": {"required": ["seq", "ts", "action", "prev_hash", "hash"]},
    "email_connections": {"required": ["owner_id", "provider", "token_ciphertext"]},
    "oauth_states": {"required": ["state", "owner_id", "provider", "expires_at"]},
    "intel_cache": {"required": ["key", "result", "looked_up_at"]},
}

INDEXES = {
    "users": [([("email", ASCENDING)], {"unique": True})],
    "sessions": [([("token_hash", ASCENDING)], {"unique": True}),
                 ([("expires_at", ASCENDING)], {"expireAfterSeconds": 0})],
    "investigations": [([("owner_id", ASCENDING), ("created_at", DESCENDING)], {}),
                       ([("owner_id", ASCENDING), ("risk_level", ASCENDING)], {}),
                       ([("owner_id", ASCENDING), ("campaign_id", ASCENDING)], {})],
    "indicators": [([("owner_id", ASCENDING), ("type", ASCENDING), ("value", ASCENDING)], {}),
                   ([("investigation_id", ASCENDING)], {})],
    "investigation_links": [([("owner_id", ASCENDING), ("a", ASCENDING), ("b", ASCENDING)], {"unique": True})],
    "campaigns": [([("owner_id", ASCENDING)], {})],
    "reports": [([("owner_id", ASCENDING), ("investigation_id", ASCENDING)], {})],
    "audit_logs": [([("seq", ASCENDING)], {"unique": True}),
                   ([("owner_id", ASCENDING), ("seq", DESCENDING)], {})],
    "email_connections": [([("owner_id", ASCENDING), ("provider", ASCENDING)], {"unique": True})],
    "oauth_states": [([("state", ASCENDING)], {"unique": True}),
                     ([("expires_at", ASCENDING)], {"expireAfterSeconds": 0})],
    "intel_cache": [([("key", ASCENDING)], {"unique": True}),
                    ([("looked_up_at", ASCENDING)], {"expireAfterSeconds": 86400})],
    # GridFS evidence bucket (services/evidence.py); same indexes the driver would create itself
    "evidence.files": [([("filename", ASCENDING), ("uploadDate", ASCENDING)], {})],
    "evidence.chunks": [([("files_id", ASCENDING), ("n", ASCENDING)], {"unique": True})],
}


async def ensure_schema(db: AsyncDatabase) -> None:
    """Idempotent: create collections with validators, then indexes. Safe to run on every start.
    A least-privilege app user (e.g. Atlas readWrite) may lack collMod/createIndex: log and carry on."""
    for name, schema in VALIDATORS.items():
        validator = {"$jsonSchema": {"bsonType": "object", **schema}}
        try:
            try:
                await db.create_collection(name, validator=validator)
            except CollectionInvalid:
                await db.command("collMod", name, validator=validator)
        except OperationFailure as e:
            log.warning("Could not apply schema validator to %s (error code %s); continuing", name, e.code)
    for name, specs in INDEXES.items():
        for keys, opts in specs:
            try:
                await db[name].create_index(keys, **opts)
            except OperationFailure as e:
                log.warning("Could not create index on %s (error code %s); continuing", name, e.code)
