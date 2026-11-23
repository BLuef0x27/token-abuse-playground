"""Challenge 14: scope escalation via body parameter.

The token minting endpoint copies the client-supplied scope parameter
verbatim into the new token. Any user can therefore mint a token carrying
scopes they were never granted and call privileged endpoints.

Secure mode: requested scopes are intersected with the grants the user
actually holds before they are minted into the token.
"""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from app.security.deps import LabDep, require_bearer_payload
from app.security.tokens import mint_access_token

router = APIRouter(prefix="/challenges/scope-escalation", tags=["challenges"])


class ScopeRequest(BaseModel):
    scope: str


@router.post("/token")
def issue_token(request: Request, lab: LabDep, body: ScopeRequest) -> dict:
    payload = require_bearer_payload(request, lab)
    account = lab.users.get(str(payload.get("sub")))
    if account is None:
        raise HTTPException(status_code=401, detail="unknown user")
    requested = body.scope.split()
    if lab.secure_mode:
        # Fix: only scopes within the user's grants survive.
        granted = [scope for scope in requested if scope in account.scopes]
    else:
        # Vulnerability: client-supplied scope is minted verbatim.
        granted = requested
    token = mint_access_token(lab, account, extra={"scopes": granted, "typ": "access"})
    return {
        "access_token": token,
        "requested": requested,
        "granted": granted,
        "escalated": any(scope not in account.scopes for scope in granted),
    }


@router.get("/admin")
def admin(request: Request, lab: LabDep) -> dict:
    payload = require_bearer_payload(request, lab)
    scopes = payload.get("scopes") or []
    if "admin" not in scopes:
        raise HTTPException(status_code=403, detail="admin scope required")
    return {"ok": True, "as": payload.get("sub"), "vault": "flag-scope-escalated"}
