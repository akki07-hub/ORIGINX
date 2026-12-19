import secrets

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, EmailStr, Field
from pymongo.asynchronous.database import AsyncDatabase
from pymongo.errors import DuplicateKeyError

from app.core import audit
from app.core.config import settings
from app.core.db import get_db, now
from app.core.security import (SESSION_COOKIE, create_session, current_user, delete_session, hash_password,
                               login_limiter, verify_password)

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
async def register(body: RegisterIn, response: Response, db: AsyncDatabase = Depends(get_db)):
    if not settings.allow_registration:
        raise HTTPException(403, "Registration is disabled")
    user = {"_id": secrets.token_hex(12), "email": body.email.lower(), "name": body.name.strip(),
            "password_hash": hash_password(body.password), "created_at": now()}
    try:
        await db.users.insert_one(user)
    except DuplicateKeyError:
        raise HTTPException(409, "An account with this email already exists")
    await audit.log(db, user["_id"], "user.registered")
    _set_cookie(response, await create_session(db, user["_id"]))
    return _public(user)


@router.post("/login")
async def login(body: LoginIn, request: Request, response: Response, db: AsyncDatabase = Depends(get_db)):
    login_limiter.check(f"{request.client.host if request.client else '?'}:{body.email.lower()}")
    user = await db.users.find_one({"email": body.email.lower()})
    if not user or not verify_password(body.password, user["password_hash"]):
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
