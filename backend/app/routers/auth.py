import asyncio
import secrets

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, EmailStr, Field
from pymongo.asynchronous.database import AsyncDatabase
from pymongo.errors import DuplicateKeyError

from app.core import audit
from app.core.config import settings
from app.core.db import get_db, now
from app.core.security import (SESSION_COOKIE, create_session, current_user, delete_session, hash_password,
                               client_ip, login_email_limiter, login_limiter, register_limiter,
                               token_hash, verify_password)

router = APIRouter(prefix="/api/auth", tags=["auth"])


class RegisterIn(BaseModel):
    email: EmailStr
    password: str = Field(min_length=10, max_length=128)
    name: str = Field(min_length=1, max_length=80)


class LoginIn(BaseModel):
    email: EmailStr
    password: str = Field(max_length=128)


def _public(user: dict) -> dict:
    return {"id": user["_id"], "email": user["email"], "name": user.get("name", "")}


def _set_cookie(response: Response, token: str) -> None:
    response.set_cookie(SESSION_COOKIE, token, httponly=True, samesite="lax", secure=settings.cookie_secure,
                        max_age=settings.session_hours * 3600, path="/")


@router.post("/register", status_code=201)
async def register(body: RegisterIn, request: Request, response: Response, db: AsyncDatabase = Depends(get_db)):
    if not settings.allow_registration:
        raise HTTPException(403, "Registration is disabled")
    register_limiter.check(client_ip(request))
    user = {"_id": secrets.token_hex(12), "email": body.email.lower(), "name": body.name.strip(),
            "password_hash": await asyncio.to_thread(hash_password, body.password), "created_at": now()}
    try:
        await db.users.insert_one(user)
    except DuplicateKeyError:
        raise HTTPException(409, "An account with this email already exists")
    await audit.log(db, user["_id"], "user.registered")
    _set_cookie(response, await create_session(db, user["_id"]))
    return _public(user)


@router.post("/login")
async def login(body: LoginIn, request: Request, response: Response, db: AsyncDatabase = Depends(get_db)):
    email = body.email.lower()
    login_limiter.check(f"{client_ip(request)}:{email}")
    login_email_limiter.check(email)  # spoofing the IP cannot get around this one
    user = await db.users.find_one({"email": email})
    if not user or not await asyncio.to_thread(verify_password, body.password, user["password_hash"]):
        raise HTTPException(401, "Invalid email or password")
    await audit.log(db, user["_id"], "user.login")
    _set_cookie(response, await create_session(db, user["_id"]))
    return _public(user)


@router.post("/logout")
async def logout(request: Request, response: Response, db: AsyncDatabase = Depends(get_db)):
    if token := request.cookies.get(SESSION_COOKIE):
        await delete_session(db, token)
    response.delete_cookie(SESSION_COOKIE, path="/")
    return {"ok": True}


@router.get("/me")
async def me(user: dict = Depends(current_user)):
    return _public(user)


class ProfileIn(BaseModel):
    name: str = Field(min_length=1, max_length=80)


@router.patch("/me")
async def update_profile(body: ProfileIn, user: dict = Depends(current_user), db: AsyncDatabase = Depends(get_db)):
    await db.users.update_one({"_id": user["_id"]}, {"$set": {"name": body.name.strip()}})
    return _public({**user, "name": body.name.strip()})


class PasswordIn(BaseModel):
    current_password: str = Field(max_length=128)
    new_password: str = Field(min_length=10, max_length=128)


@router.post("/password")
async def change_password(body: PasswordIn, request: Request, user: dict = Depends(current_user),
                          db: AsyncDatabase = Depends(get_db)):
    login_limiter.check(f"pw:{user['_id']}")  # same brute-force limit as sign-in
    stored = await db.users.find_one({"_id": user["_id"]}, {"password_hash": 1})
    if not await asyncio.to_thread(verify_password, body.current_password, stored["password_hash"]):
        raise HTTPException(400, "Current password is incorrect")
    await db.users.update_one({"_id": user["_id"]}, {"$set": {"password_hash": await asyncio.to_thread(hash_password, body.new_password)}})
    # sign out every other device; this one stays signed in
    current = token_hash(request.cookies.get(SESSION_COOKIE, ""))
    signed_out = (await db.sessions.delete_many({"user_id": user["_id"], "token_hash": {"$ne": current}})).deleted_count
    await audit.log(db, user["_id"], "user.password_changed", {"other_sessions_ended": signed_out})
    return {"ok": True, "other_sessions_ended": signed_out}
