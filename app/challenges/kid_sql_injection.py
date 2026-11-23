"""Challenge 4: kid header SQL injection.

The vulnerable verifier interpolates the kid header straight into a SQLite
query that selects the signing key. A UNION SELECT lets the attacker choose
the returned secret and therefore sign a token the server will accept.

Secure mode: kid must match a strict identifier format and the lookup uses a
parameterized query, so injected SQL never executes.
"""

from __future__ import annotations

import re

from fastapi import APIRouter, HTTPException, Request

from app.security.deps import LabDep, bearer_token
from app.security.jwt_utils import TokenError, parse_unverified, verify_hs256
from app.security.policy import check_claims
from app.security.tokens import mint_access_token

router = APIRouter(prefix="/challenges/kid-sql-injection", tags=["challenges"])

_KID_RE = re.compile(r"[A-Za-z0-9._-]{1,64}")


@router.get("/token")
def issue_token(lab: LabDep, user: str = "alice") -> dict:
    account = lab.users.get(user)
    if account is None:
        raise HTTPException(status_code=400, detail="unknown user")
    secret = lab.key_secret_safe("lab-key-2026-a")
    if secret is None:
        raise HTTPException(status_code=500, detail="server key material missing")
    return {
        "access_token": mint_access_token(
            lab, account, key=secret.encode("utf-8"), extra_headers={"kid": "lab-key-2026-a"}
        ),
        "token_type": "bearer",
        "kid": "lab-key-2026-a",
    }


@router.post("/vault")
def vault(request: Request, lab: LabDep) -> dict:
    token = bearer_token(request)
    if not token:
        raise HTTPException(status_code=401, detail="missing bearer token")
    header, _ = parse_unverified(token)
    kid = header.get("kid")
    if lab.secure_mode:
        # Fix: strict format validation plus a parameterized query.
        if not isinstance(kid, str) or not _KID_RE.fullmatch(kid):
            raise HTTPException(status_code=401, detail="invalid token: kid format rejected")
        secret = lab.key_secret_safe(kid)
    else:
        # Vulnerability: unvalidated kid flows into a string-built query.
        secret = lab.key_secret_unsafe(kid) if isinstance(kid, str) else None
    if secret is None:
        raise HTTPException(status_code=401, detail="invalid token: unknown kid")
    try:
        payload = verify_hs256(token, secret.encode("utf-8"))
        check_claims(payload, check_exp=True)
    except TokenError as exc:
        raise HTTPException(status_code=401, detail=f"invalid token: {exc}") from exc
    if payload.get("role") != "admin":
        raise HTTPException(status_code=403, detail="admin role required")
    return {"ok": True, "as": payload.get("sub"), "kid": kid, "vault": "flag-kid-sqli"}
