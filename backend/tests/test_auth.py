from fastapi.testclient import TestClient
from pymongo import MongoClient

from app.main import app
from tests.conftest import TEST_URI, make_user


def test_register_login_me(client):
    make_user(client, "a@example.com")
    assert client.get("/api/auth/me").json()["email"] == "a@example.com"
    client.post("/api/auth/logout")
    assert client.get("/api/auth/me").status_code == 401
    r = client.post("/api/auth/login", json={"email": "a@example.com", "password": "correct horse battery"})
    assert r.status_code == 200
    assert client.get("/api/auth/me").status_code == 200


def test_wrong_password_and_duplicate(client):
    make_user(client, "b@example.com")
    assert client.post("/api/auth/login", json={"email": "b@example.com", "password": "nope"}).status_code == 401
    r = client.post("/api/auth/register", json={"email": "b@example.com", "password": "x" * 12, "name": "B"})
    assert r.status_code == 409


def test_csrf_header_required():
    with TestClient(app) as c:
        r = c.post("/api/auth/login", json={"email": "x@example.com", "password": "whatever"})
        assert r.status_code == 403


def test_audit_chain_detects_tampering(client):
    import asyncio
    make_user(client, "c@example.com")
    assert asyncio.run(_verify_with_fresh_client())["valid"]
    raw = MongoClient(TEST_URI)["originx_test"].audit_logs
    first = raw.find_one(sort=[("seq", 1)])
    raw.update_one({"_id": first["_id"]}, {"$set": {"action": "forged"}})
    result = asyncio.run(_verify_with_fresh_client())
    assert result == {"valid": False, "entries_checked": 1, "first_invalid_seq": first["seq"]}
    raw.update_one({"_id": first["_id"]}, {"$set": {"action": first["action"]}})
    assert asyncio.run(_verify_with_fresh_client())["valid"]


async def _verify_with_fresh_client():
    from app.core import audit
    from app.core.db import make_client
    client = make_client()
    try:
        return await audit.verify_chain(client["originx_test"])
    finally:
        await client.close()
