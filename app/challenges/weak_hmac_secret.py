"""Challenge 2: weak HMAC signing secret.

Vulnerable mode: tokens are signed with a short dictionary secret that the
bundled wordlist recovers in milliseconds. Once recovered, anyone can mint
admin tokens at will.

Secure mode: signing keys are 256 bits of CSPRNG output, so dictionary
attacks fail and the forged token is rejected as a bad signature.
"""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request

from app.security.deps import LabDep, bearer_token
from app.security.jwt_utils import TokenError, verify_hs256
from app.security.policy import check_claims
from app.security.tokens import mint_access_token

router = APIRouter(prefix="/challenges/weak-hmac-secret", tags=["challenges"])


@router.get("/token")
def issue_token(lab: LabDep, user: str = "alice") -> dict:
    account = lab.users.get(user)
    if account is None:
        raise HTTPException(status_code=400, detail="unknown user")
    key = lab.primary_key if lab.secure_mode else lab.weak_key
    return {
        "access_token": mint_access_token(lab, account, key=key),
        "token_type": "bearer",
        "signed_with": "strong random key" if lab.secure_mode else "weak dictionary secret",
    }


@router.post("/admin")
def admin(request: Request, lab: LabDep) -> dict:
    token = bearer_token(request)
    if not token:
        raise HTTPException(status_code=401, detail="missing bearer token")
    # Vulnerable mode verifies against the guessable secret; secure mode
    # verifies against 256 bits of CSPRNG key material.
    key = lab.primary_key if lab.secure_mode else lab.weak_key
    try:
        payload = verify_hs256(token, key)
        check_claims(payload, check_exp=True)
    except TokenError as exc:
        raise HTTPException(status_code=401, detail=f"invalid token: {exc}") from exc
    if payload.get("role") != "admin":
        raise HTTPException(status_code=403, detail="admin role required")
    return {
        "ok": True,
        "as": payload.get("sub"),
        "vault": "flag-weak-secret-forged",
    }
