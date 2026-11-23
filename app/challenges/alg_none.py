"""Challenge 1: JWT alg=none acceptance.

Vulnerable mode: the admin endpoint trusts any token whose header says
alg=none and skips signature verification entirely, so an attacker rewrites
claims without knowing any key material.

Secure mode: the algorithm allowlist is pinned to HS256 and unsigned tokens
are rejected before any claim is read. See RFC 8725 section 3.1.
"""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request

from app.security.deps import LabDep, bearer_token
from app.security.jwt_utils import TokenError, parse_unverified, verify_hs256
from app.security.policy import check_claims
from app.security.tokens import mint_access_token

router = APIRouter(prefix="/challenges/alg-none", tags=["challenges"])


@router.get("/token")
def issue_token(lab: LabDep, user: str = "alice") -> dict:
    account = lab.users.get(user)
    if account is None:
        raise HTTPException(status_code=400, detail="unknown user")
    return {
        "access_token": mint_access_token(lab, account),
        "token_type": "bearer",
        "note": "Properly signed HS256 token; forge an alg=none token to bypass the admin check.",
    }


def _invalid(reason: str) -> HTTPException:
    return HTTPException(status_code=401, detail=f"invalid token: {reason}")


@router.post("/admin")
def admin(request: Request, lab: LabDep) -> dict:
    token = bearer_token(request)
    if not token:
        raise HTTPException(status_code=401, detail="missing bearer token")
    header, payload = parse_unverified(token)
    if header.get("alg") == "none":
        if lab.secure_mode:
            # Fix: the algorithm allowlist admits HS256 only.
            raise _invalid("alg=none is not accepted; signature verification is mandatory")
        # Vulnerability: an unsigned token is accepted on the word of its header.
    else:
        try:
            payload = verify_hs256(token, lab.primary_key)
            check_claims(payload, check_exp=True)
        except TokenError as exc:
            raise _invalid(str(exc)) from exc
    if payload.get("role") != "admin":
        raise HTTPException(status_code=403, detail="admin role required")
    return {
        "ok": True,
        "alg": header.get("alg"),
        "as": payload.get("sub"),
        "vault": "flag-alg-none-admin-bypass",
    }
