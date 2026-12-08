import os
from datetime import timedelta
from hashlib import sha256
from secrets import compare_digest, token_urlsafe
from typing import Annotated

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import delete, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from .db import Audit, LoginLimit, LoginSession, User, get_db, utcnow

router = APIRouter()
Db = Annotated[Session, Depends(get_db, scope="function")]
hasher = PasswordHasher()
dummy = hasher.hash(token_urlsafe())
COOKIE = "sentinelsoc_session"


class Login(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str = Field(pattern=r"^[a-zA-Z0-9._-]{1,64}$")
    password: str = Field(min_length=1, max_length=128)


def digest(value: str) -> str:
    return sha256(value.encode()).hexdigest()


def origin(request: Request) -> None:
    if request.headers.get("origin") != os.getenv(
        "APP_ORIGIN", "http://localhost:18473"
    ):
        raise HTTPException(403, "Unexpected origin")


def session(request: Request, db: Db) -> LoginSession:
    token = request.cookies.get(COOKIE, "")
    row = db.get(LoginSession, digest(token)) if token and len(token) < 100 else None
    if row is None or row.expires <= utcnow():
        raise HTTPException(401, "Sign in required")
    if request.method not in {"GET", "HEAD", "OPTIONS"}:
        origin(request)
        csrf = request.headers.get("x-csrf-token", "")
        if not csrf.isascii() or not compare_digest(row.csrf, csrf):
            raise HTTPException(403, "Invalid CSRF token")
    return row


SessionRow = Annotated[LoginSession, Depends(session)]


def current(row: SessionRow, db: Db) -> User:
    user = db.get(User, row.user_id)
    if user is None:
        raise HTTPException(401, "Sign in required")
    return user


Actor = Annotated[User, Depends(current)]


def administrator(user: Actor) -> User:
    if user.role != "admin":
        raise HTTPException(403, "Administrator access required")
    return user


Admin = Annotated[User, Depends(administrator)]


def audit(db: Session, user_id: int | None, action: str, target: str) -> None:
    db.add(Audit(user_id=user_id, action=action, target=target))


@router.post("/login")
def login(data: Login, request: Request, response: Response, db: Db):
    origin(request)
    now = utcnow()
    key = digest(request.client.host if request.client else "local")
    db.execute(delete(LoginLimit).where(LoginLimit.expires < now))
    db.execute(
        insert(LoginLimit)
        .values(key=key, attempts=0, expires=now + timedelta(minutes=5))
        .on_conflict_do_nothing()
    )
    limit = db.scalar(select(LoginLimit).where(LoginLimit.key == key).with_for_update())
    assert limit is not None
    if limit.attempts >= 8:
        raise HTTPException(
            429, "Too many sign-in attempts", headers={"Retry-After": "300"}
        )
    limit.attempts += 1
    user = db.scalar(select(User).where(User.username == data.username.lower()))
    try:
        hasher.verify(user.password_hash if user else dummy, data.password)
    except VerifyMismatchError:
        audit(db, user.id if user else None, "login_failed", "session")
        db.commit()
        raise HTTPException(401, "Invalid credentials") from None
    if user is None:
        raise HTTPException(401, "Invalid credentials")
    limit.attempts -= 1
    db.execute(delete(LoginSession).where(LoginSession.expires < now))
    previous = request.cookies.get(COOKIE)
    if previous:
        db.execute(delete(LoginSession).where(LoginSession.digest == digest(previous)))
    token, csrf = token_urlsafe(32), token_urlsafe(32)
    db.add(
        LoginSession(
            digest=digest(token),
            user_id=user.id,
            csrf=csrf,
            expires=now + timedelta(hours=8),
        )
    )
    audit(db, user.id, "login", "session")
    response.set_cookie(
        COOKIE,
        token,
        httponly=True,
        samesite="strict",
        max_age=28800,
        secure=os.getenv("COOKIE_SECURE", "false").lower() == "true",
    )
    return {"id": user.id, "username": user.username, "role": user.role, "csrf": csrf}


@router.get("/session")
def identity(user: Actor, row: SessionRow):
    return {
        "id": user.id,
        "username": user.username,
        "role": user.role,
        "csrf": row.csrf,
    }


@router.post("/logout")
def logout(row: SessionRow, response: Response, db: Db):
    audit(db, row.user_id, "logout", "session")
    db.delete(row)
    response.delete_cookie(COOKIE)
    return {"signed_out": True}
