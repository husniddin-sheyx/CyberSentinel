"""Security helpers: bcrypt hashing, JWT access/refresh tokens, RBAC, and rate limiting."""
import time
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Optional

import bcrypt
import jwt
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from backend.config import (
    JWT_ACCESS_EXPIRE_MINUTES,
    JWT_ALGORITHM,
    JWT_REFRESH_EXPIRE_DAYS,
    JWT_SECRET_KEY,
    RATE_LIMIT_PER_MINUTE,
)
from backend.database import AuditLog, User, get_db

bearer_scheme = HTTPBearer(auto_error=False)

# Simple in-memory sliding-window rate limiter per client IP
_rate_buckets: dict[str, list[float]] = defaultdict(list)


def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


def verify_password(password: str, password_hash: str) -> bool:
    return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("utf-8"))


def create_token(user: User, token_type: str = "access") -> str:
    now = datetime.now(timezone.utc)
    delta = (
        timedelta(minutes=JWT_ACCESS_EXPIRE_MINUTES)
        if token_type == "access"
        else timedelta(days=JWT_REFRESH_EXPIRE_DAYS)
    )
    payload = {
        "sub": str(user.id),
        "username": user.username,
        "role": user.role,
        "type": token_type,
        "iat": int(now.timestamp()),
        "exp": int((now + delta).timestamp()),
    }
    return jwt.encode(payload, JWT_SECRET_KEY, algorithm=JWT_ALGORITHM)


def decode_token(token: str) -> dict:
    try:
        return jwt.decode(token, JWT_SECRET_KEY, algorithms=[JWT_ALGORITHM])
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Token muddati tugagan")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Yaroqsiz token")


def rate_limit_guard(request: Request):
    ip = request.client.host if request.client else "unknown"
    now = time.time()
    window = _rate_buckets[ip]
    _rate_buckets[ip] = [t for t in window if now - t < 60.0]
    if len(_rate_buckets[ip]) >= RATE_LIMIT_PER_MINUTE:
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail="So'rovlar limiti oshib ketdi")
    _rate_buckets[ip].append(now)


def get_current_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> User:
    if not credentials:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Avtorizatsiya talab qilinadi")
    payload = decode_token(credentials.credentials)
    if payload.get("type") != "access":
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Access token kerak")
    user = db.get(User, int(payload["sub"]))
    if not user or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Foydalanuvchi topilmadi")
    return user


def require_roles(*allowed_roles: str):
    def _checker(user: User = Depends(get_current_user)) -> User:
        if user.role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Ruxsat yo'q. Kerakli rol: {', '.join(allowed_roles)}",
            )
        return user
    return _checker


def record_audit(
    db: Session,
    action: str,
    user: Optional[User] = None,
    username: str = "system",
    target_type: str = "",
    target_id: str = "",
    details: Optional[dict] = None,
):
    entry = AuditLog(
        user_id=user.id if user else None,
        username=user.username if user else username,
        action=action,
        target_type=target_type,
        target_id=str(target_id),
        details=details or {},
    )
    db.add(entry)
    db.commit()
    return entry
