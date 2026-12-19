import os
import stat
from pathlib import Path

from tests.conftest import make_user

DEMO = Path(__file__).resolve().parents[1] / "demo_emails"


def upload(c, name):
    r = c.post("/api/investigations/upload", files={"file": (name, (DEMO / name).read_bytes(), "message/rfc822")})
    assert r.status_code == 201, r.text
    return r.json()


def test_full_flow_isolation_campaigns_report_and_evidence(client):
    make_user(client, "flow@example.com")
    inv = upload(client, "04-microsoft-credential-phish.eml")
    assert inv["status"] == "completed"
    assert inv["risk_level"] in ("Medium", "High", "Critical")
    assert inv["ai_status"] == "not_configured"

    detail = client.get(f"/api/investigations/{inv['id']}").json()
    assert detail["authentication"]["spf"]["result"] == "none"  # reserved test domain, honestly 'none'
    assert all(ip["lookups"] == [] for ip in detail["origin"]["ips"])  # documentation IPs never looked up
    assert "owner_id" not in detail and "content_shingles" not in detail

    # second email shares the phishing domain and the sending IP -> two moderate links -> campaign
    second = upload(client, "05-paypal-credential-phish.eml")
    assert second["campaign_id"] and second["campaign_id"] == client.get(
        f"/api/investigations/{inv['id']}").json()["campaign_id"]
    camps = client.get("/api/campaigns").json()
    assert len(camps) == 1 and set(camps[0]["members"]) == {inv["id"], second["id"]}

    graph = client.get("/api/graph").json()
    types = {n["data"]["type"] for n in graph["nodes"]}
    assert {"email", "campaign", "ip", "domain"} <= types
    assert all(e["data"]["evidence"] for e in graph["edges"])

    dash = client.get("/api/dashboard").json()
    assert dash["totals"]["analysed"] == 2 and dash["totals"]["campaigns"] == 1

    rep = client.post(f"/api/investigations/{inv['id']}/report").json()
    pdf = client.get(f"/api/reports/{rep['id']}/download")
    assert pdf.status_code == 200 and pdf.content.startswith(b"%PDF")

    ok = client.post(f"/api/investigations/{inv['id']}/verify-evidence").json()
    assert ok["status"] == "match"
    path = Path(os.environ["STORAGE_DIR"]) / detail["evidence"]["path"]
    os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
    original = path.read_bytes()
    path.write_bytes(original + b"tampered")
    assert client.post(f"/api/investigations/{inv['id']}/verify-evidence").json()["status"] == "mismatch"
    path.write_bytes(original)

    audit = client.get("/api/audit").json()
    assert audit["chain"]["valid"] is True
    assert {"investigation.created", "analysis.completed", "report.generated", "evidence.verified"} <= {
        e["action"] for e in audit["entries"]}

    # another user cannot see any of it
    client.cookies.clear()
    make_user(client, "intruder@example.com")
    assert client.get(f"/api/investigations/{inv['id']}").status_code == 404
    assert client.post(f"/api/investigations/{inv['id']}/report").status_code == 404
    assert client.get(f"/api/reports/{rep['id']}/download").status_code == 404
    assert client.get("/api/investigations").json()["total"] == 0
    assert client.get("/api/campaigns").json() == []


def test_safe_emails_and_generic_overlap_make_no_campaign(client):
    make_user(client, "safe@example.com")
    a = upload(client, "01-legitimate-meeting-notes.eml")
    assert a["risk_level"] == "Safe" and a["campaign_id"] is None
    b = upload(client, "02-ceo-wire-transfer-request.eml")
    assert b["campaign_id"] is None


def test_demo_load_creates_both_campaigns_and_reset_clears(client):
    make_user(client, "demo@example.com")
    r = client.post("/api/demo/load").json()
    assert r["created"] == 7
    camps = client.get("/api/campaigns").json()
    assert len(camps) == 2 and all(c["is_demo"] for c in camps)
    strong = [c for c in camps if c["confidence"] == "Strong"]
    assert len(strong) == 1  # shared attachment hash
    assert client.post("/api/demo/reset").json()["removed"] == 7
    assert client.get("/api/campaigns").json() == []


def test_upload_validation(client):
    make_user(client, "val@example.com")
    r = client.post("/api/investigations/upload", files={"file": ("x.exe", b"MZ", "application/octet-stream")})
    assert r.status_code == 415
    r = client.post("/api/investigations/paste", json={"content": "Kindly verify your password at http://x.example"})
    assert r.status_code == 201 and r.json()["content_only"] is True
