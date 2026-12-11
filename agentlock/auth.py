import os
import secrets
from passlib.context import CryptContext
from fastapi import HTTPException, Request
from sqlalchemy.orm import Session

from models import User


pwd_context = CryptContext(schemes=["pbkdf2_sha256"], deprecated="auto")


def hash_password(password: str) -> str:
    return pwd_context.hash(password)


def verify_password(password: str, hashed: str) -> bool:
    return pwd_context.verify(password, hashed)


def csrf_token(request: Request) -> str:
    if "csrf" not in request.session:
        request.session["csrf"] = secrets.token_urlsafe(24)
    return request.session["csrf"]


def verify_csrf(request: Request, token: str | None):
    expected = request.session.get("csrf", "")
    if not expected or not token or not secrets.compare_digest(expected, token):
        raise HTTPException(status_code=403, detail="Invalid form token. Refresh the page and try again.")


def current_user(request: Request, db: Session) -> User | None:
    user_id = request.session.get("user_id")
    user = db.get(User, user_id) if user_id else None
    if user and user.is_active:
        return user
    if user_id:
        request.session.clear()
    return None


def require_user(request: Request, db: Session) -> User:
    user = current_user(request, db)
    if not user:
        raise HTTPException(status_code=401, detail="Please sign in to continue.")
    return user


def require_admin(request: Request, db: Session) -> User:
    user = require_user(request, db)
    if user.role != "ADMIN":
        raise HTTPException(status_code=403, detail="Administrator access required.")
    return user
