"""Challenge 3: kid header path traversal.

The verifier resolves the kid header against the key directory with no
sanitization, so any readable file on disk becomes a signing key. The lab
publishes one such file (a team notes file) over HTTP, which is everything
the attacker needs: read the file, sign with its bytes, point kid at it.

Secure mode: kid must match a strict identifier format and must be one of
the registered key ids; path separators and traversal segments are rejected.
"""

from __future__ import annotations

import re

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import FileResponse

from app.security.deps import LabDep, bearer_token
from app.security.jwt_utils import TokenError, parse_unverified, verify_hs256
from app.security.policy import check_claims
from app.security.tokens import mint_access_token

router = APIRouter(prefix="/challenges/kid-path-traversal", tags=["challenges"])

_KID_RE = re.compile(r"[A-Za-z0-9_-]{1,64}")


@router.get("/token")
def issue_token(lab: LabDep, user: str = "alice") -> dict:
    account = lab.users.get(user)
    if account is None:
        raise HTTPException(status_code=400, detail="unknown user")
    key = lab.kid_key_bytes("lab_key_1")
    if key is None:
        raise HTTPException(status_code=500, detail="server key material missing")
    token = mint_access_token(lab, account, key=key, extra_headers={"kid": "lab_key_1"})
    return {
        "access_token": token,
        "token_type": "bearer",
        "kid": "lab_key_1",
    }


@router.get("/notes")
def public_notes(lab: LabDep) -> FileResponse:
    """Simulates any publicly readable file whose contents the attacker knows."""
    return FileResponse(lab.public_notes_file, media_type="text/plain")


@router.post("/vault")
def vault(request: Request, lab: LabDep) -> dict:
    token = bearer_token(request)
    if not token:
        raise HTTPException(status_code=401, detail="missing bearer token")
    header, _ = parse_unverified(token)
    kid = header.get("kid")
    if lab.secure_mode:
        # Fix: kid is an untrusted identifier; validate format and registration.
        if not isinstance(kid, str) or not _KID_RE.fullmatch(kid) or kid not in lab.known_kids:
            raise HTTPException(
                status_code=401, detail="invalid token: kid is not a registered key id"
            )
        key = lab.kid_key_bytes(kid)
    else:
        # Vulnerability: kid is used as a raw filesystem path (../ escapes the
        # key directory, and any readable file can become the signing key).
        key = lab.kid_key_bytes(kid) if isinstance(kid, str) else None
        if key is None:
            raise HTTPException(status_code=401, detail="invalid token: unknown kid")
    try:
        payload = verify_hs256(token, key)
        check_claims(payload, check_exp=True)
    except TokenError as exc:
        raise HTTPException(status_code=401, detail=f"invalid token: {exc}") from exc
    if payload.get("role") != "admin":
        raise HTTPException(status_code=403, detail="admin role required")
    return {"ok": True, "as": payload.get("sub"), "kid": kid, "vault": "flag-kid-traversal"}
