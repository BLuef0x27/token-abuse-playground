"""Challenge 9: session cookie without CSRF protection.

The profile update endpoint authenticates exclusively through the session
cookie, which browsers attach automatically to every request to this site.
Vulnerable mode performs no origin check and requires no CSRF token, so any
cross-site form the victim submits can drive it.

Secure mode: state-changing requests must be same-origin (the Origin header,
when present, must match) and must carry the double-submit CSRF token that
matches the non-HttpOnly piap_csrf cookie.
"""

from __future__ import annotations

import hmac

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from app.security.deps import LabDep
from app.security.jwt_utils import TokenError, verify_hs256
from app.security.policy import check_claims

router = APIRouter(prefix="/challenges/cookie-session-csrf", tags=["challenges"])

# Origins this deployment considers same-site. The test client uses
# http://testserver; local browsing uses the localhost forms.
ALLOWED_ORIGINS = {"http://127.0.0.1:8000", "http://localhost:8000", "http://testserver"}


class ProfileUpdate(BaseModel):
    email: str


def _require_cookie_session(request: Request, lab: LabDep) -> dict:
    token = request.cookies.get("piap_session")
    if not token:
        raise HTTPException(status_code=401, detail="missing session cookie")
    try:
        payload = verify_hs256(token, lab.primary_key)
        check_claims(payload, check_exp=True)
    except TokenError as exc:
        raise HTTPException(status_code=401, detail=f"invalid token: {exc}") from exc
    return payload


@router.get("/profile")
def get_profile(request: Request, lab: LabDep) -> dict:
    payload = _require_cookie_session(request, lab)
    user = lab.users.get(str(payload.get("sub")))
    if user is None:
        raise HTTPException(status_code=401, detail="unknown user")
    return {"username": user.username, "email": user.email}


@router.post("/profile")
def update_profile(request: Request, lab: LabDep, body: ProfileUpdate) -> dict:
    payload = _require_cookie_session(request, lab)
    if lab.secure_mode:
        # Fix 1: a present Origin header must be same-origin. Browsers send it
        # on cross-site POSTs, which is exactly what CSRF abuse needs.
        origin = request.headers.get("origin")
        if origin is not None and origin not in ALLOWED_ORIGINS:
            raise HTTPException(status_code=403, detail="cross-origin request rejected")
        # Fix 2: double-submit CSRF token. An attacker on another origin can
        # send the cookie but cannot read it to fill the header.
        cookie_token = request.cookies.get("piap_csrf") or ""
        header_token = request.headers.get("x-csrf-token") or ""
        csrf_ok = (
            bool(cookie_token)
            and bool(header_token)
            and hmac.compare_digest(cookie_token, header_token)
        )
        if not csrf_ok:
            raise HTTPException(status_code=403, detail="missing or invalid CSRF token")
    # Vulnerable mode falls straight through: cookie alone authorizes a write.
    user = lab.users.get(str(payload.get("sub")))
    if user is None:
        raise HTTPException(status_code=401, detail="unknown user")
    user.email = body.email
    return {"username": user.username, "email": user.email, "updated": True}
