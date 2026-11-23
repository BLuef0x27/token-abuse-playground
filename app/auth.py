"""Core session endpoints shared by every challenge: login and whoami.

The session cookie carries a signed JWT. These surfaces keep strict policy in
both modes; the vulnerabilities live inside the challenge modules so each
lesson stays isolated and auditable.
"""

from __future__ import annotations

import secrets

from fastapi import APIRouter, HTTPException, Request, Response
from pydantic import BaseModel

from app.config import SESSION_TTL_SECONDS
from app.security.deps import LabDep, session_payload
from app.security.jwt_utils import encode_hs256
from app.security.tokens import access_claims
from app.store import LabState, User, verify_password

router = APIRouter(prefix="/auth", tags=["auth"])


class LoginRequest(BaseModel):
    username: str
    password: str


def issue_session_token(lab: LabState, user: User) -> str:
    claims = access_claims(user, extra={"typ": "session"})
    return encode_hs256(claims, lab.primary_key)


@router.post("/login")
def login(body: LoginRequest, lab: LabDep, response: Response) -> dict:
    user = lab.users.get(body.username)
    if user is None or not verify_password(body.password, user.password_hash):
        raise HTTPException(status_code=401, detail="invalid credentials")
    token = issue_session_token(lab, user)
    refresh = lab.issue_refresh_token(user.username)
    response.set_cookie("piap_session", token, httponly=True, samesite="lax", path="/")
    response.set_cookie("piap_csrf", secrets.token_urlsafe(24), samesite="lax", path="/")
    return {
        "access_token": token,
        "refresh_token": refresh.token,
        "token_type": "bearer",
        "expires_in": SESSION_TTL_SECONDS,
        "username": user.username,
        "scopes": user.scopes,
    }


@router.get("/me")
def whoami(request: Request, lab: LabDep) -> dict:
    payload = session_payload(request, lab)
    return {
        "username": payload.get("sub"),
        "role": payload.get("role"),
        "scopes": payload.get("scopes"),
        "typ": payload.get("typ"),
        "jti": payload.get("jti"),
        "exp": payload.get("exp"),
    }
