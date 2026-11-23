"""Challenge 10: refresh token reuse without rotation.

Vulnerable mode: /auth/refresh accepts the same refresh token forever and
never rotates it, so a single stolen refresh token yields endless sessions.

Secure mode: every refresh rotates the token, and presenting an already
rotated token is treated as theft: the whole token family is revoked.
"""

from __future__ import annotations

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from app.security.deps import LabDep
from app.security.tokens import mint_access_token
from app.store import RefreshTokenRecord

router = APIRouter(prefix="/auth", tags=["challenges"])


class RefreshRequest(BaseModel):
    refresh_token: str


def _access_for(lab: LabDep, username: str) -> str:
    user = lab.users.get(username)
    if user is None:
        raise HTTPException(status_code=401, detail="unknown user")
    return mint_access_token(lab, user)


@router.post("/refresh")
def refresh(body: RefreshRequest, lab: LabDep) -> dict:
    record: RefreshTokenRecord | None = lab.refresh_tokens.get(body.refresh_token)
    if record is None or record.revoked:
        raise HTTPException(status_code=401, detail="invalid refresh token")
    if lab.secure_mode and record.used:
        # Fix: reuse of a rotated token means someone cloned the family.
        lab.revoke_family(record.family_id)
        raise HTTPException(
            status_code=401,
            detail="refresh token reuse detected; token family revoked",
        )
    if lab.secure_mode:
        record.used = True
        rotated = lab.issue_refresh_token(record.username, family_id=record.family_id)
        new_refresh_token = rotated.token
    else:
        # Vulnerability: no rotation; the same token keeps working forever.
        new_refresh_token = record.token
    return {
        "access_token": _access_for(lab, record.username),
        "refresh_token": new_refresh_token,
        "token_type": "bearer",
        "rotated": lab.secure_mode,
    }
