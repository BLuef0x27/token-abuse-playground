"""Challenge 8: missing audience (aud) validation.

Tokens minted for other services (different aud values) are accepted by the
vulnerable vault because it never checks aud. A token leaked from a partner
service therefore works here, and vice versa.

Secure mode: the vault requires aud to equal this service's identifier.
"""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request

from app.config import AUDIENCE
from app.security.deps import LabDep, bearer_token
from app.security.jwt_utils import TokenError, verify_hs256
from app.security.policy import check_claims
from app.security.tokens import mint_access_token

router = APIRouter(prefix="/challenges/missing-audience", tags=["challenges"])


@router.get("/token")
def issue_token(lab: LabDep, user: str = "alice", aud: str = "billing-service") -> dict:
    """Mint a token for an arbitrary audience, simulating a token issued for
    a different service that somehow ends up in an attacker's hands."""
    account = lab.users.get(user)
    if account is None:
        raise HTTPException(status_code=400, detail="unknown user")
    return {
        "access_token": mint_access_token(lab, account, extra={"aud": aud}),
        "token_type": "bearer",
        "aud": aud,
    }


@router.post("/vault")
def vault(request: Request, lab: LabDep) -> dict:
    token = bearer_token(request)
    if not token:
        raise HTTPException(status_code=401, detail="missing bearer token")
    try:
        payload = verify_hs256(token, lab.primary_key)
        if lab.secure_mode:
            # Fix: the audience must name this service.
            check_claims(payload, check_exp=True, expected_aud=AUDIENCE)
        # Vulnerable mode: aud is ignored, so foreign-audience tokens work.
    except TokenError as exc:
        raise HTTPException(status_code=401, detail=f"invalid token: {exc}") from exc
    return {
        "ok": True,
        "as": payload.get("sub"),
        "aud": payload.get("aud"),
        "vault": "flag-foreign-audience-accepted",
    }
