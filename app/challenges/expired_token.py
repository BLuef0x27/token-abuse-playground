"""Challenge 7: expired token acceptance.

The vulnerable vault verifies the signature but never reads the exp claim,
so stale tokens (a leaked old session, a cached token, a stolen backup)
remain valid forever.

Secure mode: the exp claim is enforced on every request.
"""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Query, Request

from app.security.deps import LabDep, bearer_token
from app.security.jwt_utils import TokenError, verify_hs256
from app.security.policy import check_claims
from app.security.tokens import mint_access_token

router = APIRouter(prefix="/challenges/expired-token", tags=["challenges"])


@router.get("/token")
def issue_token(
    lab: LabDep,
    user: str = "alice",
    offset_seconds: int = Query(default=-3600, ge=-86400, le=86400),
) -> dict:
    """Issue a token whose exp is now plus offset; negative offsets simulate
    a stale cached token that was minted in the past."""
    account = lab.users.get(user)
    if account is None:
        raise HTTPException(status_code=400, detail="unknown user")
    return {
        "access_token": mint_access_token(lab, account, ttl=offset_seconds),
        "token_type": "bearer",
        "exp_offset_seconds": offset_seconds,
        "expired": offset_seconds <= 0,
    }


@router.post("/vault")
def vault(request: Request, lab: LabDep) -> dict:
    token = bearer_token(request)
    if not token:
        raise HTTPException(status_code=401, detail="missing bearer token")
    try:
        payload = verify_hs256(token, lab.primary_key)
        if lab.secure_mode:
            # Fix: exp is enforced on every request.
            check_claims(payload, check_exp=True)
        # Vulnerable mode: signature checked, exp silently ignored.
    except TokenError as exc:
        raise HTTPException(status_code=401, detail=f"invalid token: {exc}") from exc
    return {
        "ok": True,
        "as": payload.get("sub"),
        "exp": payload.get("exp"),
        "vault": "flag-expired-token-accepted",
    }
