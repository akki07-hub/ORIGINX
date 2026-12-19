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


def test_profile_and_password_change_signs_out_other_devices(client):
    make_user(client, "pw@example.com")
    assert client.patch("/api/auth/me", json={"name": "  Priya  "}).json()["name"] == "Priya"
    this_device = client.cookies.get("originx_session")
    client.cookies.clear()  # sign in again as a second device, with its own session
    assert client.post("/api/auth/login", json={"email": "pw@example.com", "password": "correct horse battery"}).status_code == 200
    other_device = client.cookies.get("originx_session")
    client.cookies.clear(); client.cookies.set("originx_session", this_device)
    bad = client.post("/api/auth/password", json={"current_password": "wrong", "new_password": "x" * 12})
    assert bad.status_code == 400
    ok = client.post("/api/auth/password", json={"current_password": "correct horse battery", "new_password": "brand new secret"})
    assert ok.status_code == 200 and ok.json()["other_sessions_ended"] == 1
    assert client.get("/api/auth/me").status_code == 200          # this device stays signed in
    client.cookies.clear(); client.cookies.set("originx_session", other_device)
    assert client.get("/api/auth/me").status_code == 401          # the other one is signed out
    client.cookies.clear(); client.cookies.set("originx_session", this_device)
    assert client.post("/api/auth/login", json={"email": "pw@example.com", "password": "brand new secret"}).status_code == 200
    assert client.post("/api/auth/login", json={"email": "pw@example.com", "password": "correct horse battery"}).status_code == 401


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
