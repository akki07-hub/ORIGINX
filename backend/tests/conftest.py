import os
import shutil
import tempfile
from pathlib import Path

from dotenv import dotenv_values

# With MongoDB access control on, tests use their own user scoped to originx_test (see scripts/setup_db.py).
TEST_URI = dotenv_values(Path(__file__).resolve().parents[1] / ".env").get("MONGO_TEST_URI") or "mongodb://127.0.0.1:27017"
os.environ["MONGO_URI"] = TEST_URI
os.environ["MONGO_DB"] = "originx_test"
os.environ["STORAGE_DIR"] = tempfile.mkdtemp(prefix="originx-test-")
for key in ("ANTHROPIC_API_KEY", "VIRUSTOTAL_API_KEY", "ABUSEIPDB_API_KEY", "GEOIP_CITY_DB", "GEOIP_ASN_DB"):
    os.environ[key] = ""  # tests never call paid providers

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from pymongo import MongoClient  # noqa: E402

from app.main import app  # noqa: E402

HDR = {"X-Requested-With": "originx"}


@pytest.fixture(autouse=True, scope="session")
def _clean_db():
    MongoClient(TEST_URI).drop_database("originx_test")
    yield
    MongoClient(TEST_URI).drop_database("originx_test")
    shutil.rmtree(os.environ["STORAGE_DIR"], ignore_errors=True)


@pytest.fixture
def client():
    with TestClient(app) as c:
        c.headers.update(HDR)
        yield c


def make_user(c: TestClient, email: str, password: str = "correct horse battery") -> dict:
    r = c.post("/api/auth/register", json={"email": email, "password": password, "name": "Analyst"})
    assert r.status_code == 201, r.text
    return r.json()


@pytest.fixture(autouse=True)
def _reset_rate_limits():
    from app.core import security
    for lim in (security.login_limiter, security.login_email_limiter, security.register_limiter,
                security.demo_limiter, security.investigation_limiter):
        lim.hits.clear()
