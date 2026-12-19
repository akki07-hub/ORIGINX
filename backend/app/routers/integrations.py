"""Gmail + Microsoft Graph, read-only. Server-side OAuth (state + PKCE), Fernet-encrypted tokens.
ORIGINX only lists messages and downloads the raw MIME of messages the user selects."""
import asyncio
import base64
import hashlib
import json
import logging
import re
import secrets
from datetime import timedelta
from urllib.parse import quote, urlencode

from cryptography.fernet import Fernet, InvalidToken
from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import RedirectResponse
from pymongo.asynchronous.database import AsyncDatabase

from app.core import audit
from app.core.config import settings
from app.core.db import get_db, now, owned
from app.core.security import current_user, investigation_limiter
from app.routers.investigations import SUMMARY, get_owned, summary
from app.services import netguard
from app.services.pipeline import run_investigation

router = APIRouter(prefix="/api/integrations", tags=["integrations"])
log = logging.getLogger("originx.integrations")
MSG_ID = re.compile(r"^[A-Za-z0-9_\-=]{1,512}$")
GRAPH = "https://graph.microsoft.com/v1.0"
GMAIL = "https://gmail.googleapis.com/gmail/v1/users/me"


def _ms(path: str) -> str:
    return f"https://login.microsoftonline.com/{settings.microsoft_tenant}/oauth2/v2.0/{path}"


PROVIDERS = {
    "gmail": {"label": "Gmail", "auth": "https://accounts.google.com/o/oauth2/v2/auth",
              "token": "https://oauth2.googleapis.com/token",
              "scope": "https://www.googleapis.com/auth/gmail.readonly",
              "id": lambda: settings.google_client_id, "secret": lambda: settings.google_client_secret,
              "extra": {"access_type": "offline", "prompt": "consent"}},
    "outlook": {"label": "Outlook", "auth": None, "token": None, "scope": "offline_access Mail.Read User.Read",
                "id": lambda: settings.microsoft_client_id, "secret": lambda: settings.microsoft_client_secret,
                "extra": {"response_mode": "query"}},
}


def _cfg(provider: str) -> dict:
    if provider not in PROVIDERS:
        raise HTTPException(404, "Unknown provider")
    p = dict(PROVIDERS[provider])
    if provider == "outlook":
        p["auth"], p["token"] = _ms("authorize"), _ms("token")
    return p


def _configured(provider: str) -> bool:
    p = PROVIDERS[provider]
    return bool(p["id"]() and p["secret"]() and settings.token_encryption_key)


def _fernet() -> Fernet:
    return Fernet(settings.token_encryption_key.encode())


def _redirect_uri(provider: str) -> str:
    return f"{settings.public_base_url}/api/integrations/{provider}/callback"


@router.get("")
async def connections(user: dict = Depends(current_user), db: AsyncDatabase = Depends(get_db)):
    rows = {c["provider"]: c async for c in db.email_connections.find(owned(user))}
    return [{"provider": p, "label": PROVIDERS[p]["label"], "configured": _configured(p), "connected": p in rows,
             "account": rows.get(p, {}).get("account"), "connected_at": rows.get(p, {}).get("connected_at")}
            for p in PROVIDERS]


@router.get("/{provider}/connect")
async def connect(provider: str, user: dict = Depends(current_user), db: AsyncDatabase = Depends(get_db)):
    cfg = _cfg(provider)
    if not _configured(provider):
        raise HTTPException(400, f"{cfg['label']} OAuth is not configured on the server")
    state, verifier = secrets.token_urlsafe(32), secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    await db.oauth_states.insert_one({"state": state, "owner_id": user["_id"], "provider": provider,
                                      "verifier": verifier, "expires_at": now() + timedelta(minutes=10)})
    params = {"client_id": cfg["id"](), "redirect_uri": _redirect_uri(provider), "response_type": "code",
              "scope": cfg["scope"], "state": state, "code_challenge": challenge, "code_challenge_method": "S256",
              **cfg["extra"]}
    return {"auth_url": f"{cfg['auth']}?{urlencode(params)}"}


def _back(**params) -> RedirectResponse:
    return RedirectResponse(f"{settings.frontend_origin}/scanner?{urlencode(params)}", status_code=303)


@router.get("/{provider}/callback")
async def callback(provider: str, state: str = Query(""), code: str = Query(""), error: str = Query(""),
                   user: dict = Depends(current_user), db: AsyncDatabase = Depends(get_db)):
    cfg = _cfg(provider)
    st = await db.oauth_states.find_one_and_delete({"state": state, "owner_id": user["_id"], "provider": provider})
    if not st or st["expires_at"] < now():
        return _back(mailbox_error="invalid or expired sign-in state")  # blocks CSRF/login-swap on the callback
    if error or not code:
        return _back(mailbox_error=error or "authorisation was not granted")
    try:
        r = await netguard.request("POST", cfg["token"], data={
            "client_id": cfg["id"](), "client_secret": cfg["secret"](), "code": code, "code_verifier": st["verifier"],
            "redirect_uri": _redirect_uri(provider), "grant_type": "authorization_code"})
    except Exception as e:
        log.warning("%s token exchange failed: %s", provider, type(e).__name__)  # type only: may contain tokens
        return _back(mailbox_error="token exchange failed")
    if r.status_code != 200:
        log.warning("%s token exchange rejected: HTTP %s %s", provider, r.status_code,
                    (r.json().get("error") if "json" in r.headers.get("content-type", "") else ""))
        return _back(mailbox_error="token exchange was rejected")
    tokens = r.json()
    tokens["obtained_at"] = now().timestamp()
    account = await _account(provider, tokens["access_token"])
    await db.email_connections.update_one(
        {"owner_id": user["_id"], "provider": provider},
        {"$set": {"token_ciphertext": _fernet().encrypt(json.dumps(tokens).encode()).decode(),
                  "account": account, "scopes": cfg["scope"], "connected_at": now()}}, upsert=True)
    await audit.log(db, user["_id"], "mailbox.connected", {"provider": provider})
    return _back(connected=provider)


async def _account(provider: str, token: str) -> str:
    url = f"{GMAIL}/profile" if provider == "gmail" else f"{GRAPH}/me?$select=mail,userPrincipalName"
    try:
        r = await netguard.request("GET", url, headers={"Authorization": f"Bearer {token}"})
        d = r.json() if r.status_code == 200 else {}
    except Exception:
        d = {}
    return d.get("emailAddress") or d.get("mail") or d.get("userPrincipalName") or "connected account"


@router.delete("/{provider}")
async def disconnect(provider: str, user: dict = Depends(current_user), db: AsyncDatabase = Depends(get_db)):
    _cfg(provider)
    res = await db.email_connections.delete_one({"owner_id": user["_id"], "provider": provider})
    await audit.log(db, user["_id"], "mailbox.disconnected", {"provider": provider})
    return {"deleted": res.deleted_count}


async def _token(db, user: dict, provider: str) -> str:
    conn = await db.email_connections.find_one({"owner_id": user["_id"], "provider": provider})
    if not conn:
        raise HTTPException(400, "Mailbox not connected")
    try:
        tokens = json.loads(_fernet().decrypt(conn["token_ciphertext"].encode()))
    except (InvalidToken, ValueError):
        raise HTTPException(400, "Stored token cannot be decrypted; reconnect the mailbox")
    if now().timestamp() < tokens["obtained_at"] + tokens.get("expires_in", 3600) - 120:
        return tokens["access_token"]
    if not tokens.get("refresh_token"):
        raise HTTPException(401, "Mailbox session expired; reconnect")
    cfg = _cfg(provider)
    r = await netguard.request("POST", cfg["token"], data={
        "client_id": cfg["id"](), "client_secret": cfg["secret"](), "refresh_token": tokens["refresh_token"],
        "grant_type": "refresh_token"})
    if r.status_code != 200:
        raise HTTPException(401, "Mailbox session expired; reconnect")
    fresh = {**tokens, **r.json(), "obtained_at": now().timestamp()}
    await db.email_connections.update_one({"_id": conn["_id"]}, {"$set": {
        "token_ciphertext": _fernet().encrypt(json.dumps(fresh).encode()).decode()}})
    return fresh["access_token"]


async def _get(url: str, token: str, **kw):
    r = await netguard.request("GET", url, headers={"Authorization": f"Bearer {token}", **kw.pop("headers", {})}, **kw)
    if r.status_code == 401:
        raise HTTPException(401, "Mailbox rejected the token; reconnect")
    if r.status_code != 200:
        raise HTTPException(502, f"Mailbox API error ({r.status_code})")
    return r


@router.get("/{provider}/messages")
async def messages(provider: str, q: str = Query("", max_length=200), user: dict = Depends(current_user),
                   db: AsyncDatabase = Depends(get_db)):
    _cfg(provider)
    token = await _token(db, user, provider)
    if provider == "gmail":
        ids = (await _get(f"{GMAIL}/messages", token, params={"maxResults": 20, "q": q})).json().get("messages", [])

        async def meta(mid):
            d = (await _get(f"{GMAIL}/messages/{quote(mid)}", token, params=[
                ("format", "metadata"), ("metadataHeaders", "From"), ("metadataHeaders", "Subject"),
                ("metadataHeaders", "Date")])).json()
            h = {x["name"].lower(): x["value"] for x in d.get("payload", {}).get("headers", [])}
            return {"id": d["id"], "from": h.get("from", ""), "subject": h.get("subject", ""), "date": h.get("date", ""),
                    "snippet": d.get("snippet", "")[:160]}
        return await asyncio.gather(*(meta(m["id"]) for m in ids))
    params = {"$top": 20, "$select": "id,subject,from,receivedDateTime,bodyPreview"}
    if q:
        params["$search"] = f'"{q.replace(chr(34), "")}"'
    else:
        params["$orderby"] = "receivedDateTime desc"
    items = (await _get(f"{GRAPH}/me/messages", token, params=params)).json().get("value", [])
    return [{"id": m["id"], "subject": m.get("subject") or "", "date": m.get("receivedDateTime", ""),
             "from": (m.get("from") or {}).get("emailAddress", {}).get("address", ""),
             "snippet": (m.get("bodyPreview") or "")[:160]} for m in items]


@router.post("/{provider}/messages/{message_id}/analyze", status_code=201)
async def analyze(provider: str, message_id: str, user: dict = Depends(current_user), db: AsyncDatabase = Depends(get_db)):
    _cfg(provider)
    if not MSG_ID.match(message_id):
        raise HTTPException(400, "Invalid message id")
    investigation_limiter.check(user["_id"])
    token = await _token(db, user, provider)
    if provider == "gmail":
        raw_b64 = (await _get(f"{GMAIL}/messages/{quote(message_id)}", token, params={"format": "raw"})).json()["raw"]
        raw = base64.urlsafe_b64decode(raw_b64 + "=" * (-len(raw_b64) % 4))
    else:
        raw = (await _get(f"{GRAPH}/me/messages/{quote(message_id)}/$value", token)).content
    if len(raw) > settings.max_upload_mb * 1024 * 1024:
        raise HTTPException(413, f"Message larger than {settings.max_upload_mb} MB")
    inv_id = await run_investigation(db, user, raw=raw, source=provider, source_ref=message_id)
    return summary(await get_owned(db, user, inv_id, SUMMARY))
