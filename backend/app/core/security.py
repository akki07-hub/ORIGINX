import hashlib
import hmac
import secrets
import time
from collections import defaultdict, deque
from datetime import timedelta

from fastapi import Depends, HTTPException, Request
from pymongo.asynchronous.database import AsyncDatabase

from app.core.config import settings
from app.core.db import get_db, now

SESSION_COOKIE = "originx_session"
CSRF_HEADER = "x-requested-with"
CSRF_VALUE = "originx"


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return f"scrypt${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        _, salt_hex, digest_hex = stored.split("$")
    except ValueError:
        return False
    digest = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt_hex), n=2**14, r=8, p=1, dklen=32)
    return hmac.compare_digest(digest.hex(), digest_hex)


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


async def create_session(db: AsyncDatabase, user_id: str) -> str:
    token = secrets.token_urlsafe(32)
    await db.sessions.insert_one({"token_hash": token_hash(token), "user_id": user_id,
                                  "created_at": now(),
                                  "expires_at": now() + timedelta(hours=settings.session_hours)})
    return token


async def delete_session(db: AsyncDatabase, token: str) -> None:
    await db.sessions.delete_one({"token_hash": token_hash(token)})


async def current_user(request: Request, db: AsyncDatabase = Depends(get_db)) -> dict:
    token = request.cookies.get(SESSION_COOKIE)
    if not token:
        raise HTTPException(401, "Not signed in")
    session = await db.sessions.find_one({"token_hash": token_hash(token)})
    if not session or session["expires_at"] < now():
        raise HTTPException(401, "Session expired")
    user = await db.users.find_one({"_id": session["user_id"]}, {"password_hash": 0})
    if not user:
        raise HTTPException(401, "Not signed in")
    return user


class RateLimiter:
    """shortcut: in-memory, per process; move to a shared store if the API runs as several workers."""

    def __init__(self, limit: int, window_seconds: int):
        self.limit, self.window = limit, window_seconds
        self.hits: dict[str, deque] = defaultdict(deque)

    def check(self, key: str) -> None:
        q, t = self.hits[key], time.monotonic()
        while q and q[0] < t - self.window:
            q.popleft()
        if len(q) >= self.limit:
            raise HTTPException(429, "Too many requests, slow down")
        q.append(t)


def client_ip(request: Request) -> str:
    """Rightmost X-Forwarded-For entry: the one appended by our own proxy (Render). Entries to its left are
    supplied by the client and can be spoofed, so they must never key a rate limit."""
    xff = request.headers.get("x-forwarded-for")
    if xff:
        return xff.rsplit(",", 1)[-1].strip()
    return request.client.host if request.client else "?"


login_limiter = RateLimiter(10, 60)
login_email_limiter = RateLimiter(20, 600)
register_limiter = RateLimiter(5, 3600)
demo_limiter = RateLimiter(3, 600)
investigation_limiter = RateLimiter(30, 60)
