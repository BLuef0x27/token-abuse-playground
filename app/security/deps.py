"""Shared request helpers: lab state access, bearer parsing, session auth."""

from __future__ import annotations

from typing import Annotated

from fastapi import Depends, HTTPException, Request

from app.security.jwt_utils import TokenError, verify_hs256
from app.security.policy import check_claims
from app.store import LabState


def get_lab(request: Request) -> LabState:
    return request.app.state.lab


LabDep = Annotated[LabState, Depends(get_lab)]


def bearer_token(request: Request) -> str | None:
    header = request.headers.get("authorization", "")
    if header.lower().startswith("bearer "):
        return header[7:].strip()
    return None


def session_payload(
    request: Request, lab: LabState, *, check_revocation: bool | None = None
) -> dict:
    """Authenticate via bearer token or session cookie with strict policy.

    Used by the core surfaces (login, /auth/me) that stay secure in both
    modes. Challenge endpoints implement their own verification policy.
    """
    token = bearer_token(request) or request.cookies.get("piap_session")
    if not token:
        raise HTTPException(status_code=401, detail="missing credentials")
    try:
        payload = verify_hs256(token, lab.primary_key)
        check_claims(payload, check_exp=True)
        enforce_revocation = lab.secure_mode if check_revocation is None else check_revocation
        if enforce_revocation and lab.is_jti_revoked(str(payload.get("jti", ""))):
            raise TokenError("token has been revoked", code="revoked")
    except TokenError as exc:
        raise HTTPException(status_code=401, detail=f"invalid token: {exc}") from exc
    return payload


def require_bearer_payload(request: Request, lab: LabState) -> dict:
    """Strict bearer-token authentication for challenge endpoints."""
    token = bearer_token(request)
    if not token:
        raise HTTPException(status_code=401, detail="missing bearer token")
    try:
        payload = verify_hs256(token, lab.primary_key)
        check_claims(payload, check_exp=True)
    except TokenError as exc:
        raise HTTPException(status_code=401, detail=f"invalid token: {exc}") from exc
    return payload
