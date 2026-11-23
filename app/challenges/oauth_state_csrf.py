"""Challenge 12: missing OAuth state validation (login CSRF).

The callback exchanges the code for a session. Vulnerable mode never checks
the state parameter, so an attacker who initiated a flow for their own
account can have a victim's browser complete it with any state value, logging
the victim in as the attacker (OAuth CSRF / session injection).

Secure mode: the callback requires the state to be present, to match the
authorization request server-side, and to match the state cookie bound to
the initiating browser. Codes are single use in both modes.
"""

from __future__ import annotations

import hmac

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse

from app.auth import issue_session_token
from app.security.deps import LabDep
from app.store import OAuthCodeRecord

router = APIRouter(prefix="/oauth", tags=["challenges"])


@router.get("/callback")
def callback(request: Request, lab: LabDep, code: str, state: str | None = None) -> JSONResponse:
    record: OAuthCodeRecord | None = lab.oauth_codes.get(code)
    if record is None or record.used:
        raise HTTPException(
            status_code=400,
            detail={"error": "invalid_grant", "error_description": "unknown or already used code"},
        )
    if lab.secure_mode:
        cookie_state = request.cookies.get("piap_oauth_state") or ""
        state_ok = (
            bool(state)
            and bool(record.state)
            and hmac.compare_digest(state, record.state or "")
            and hmac.compare_digest(state, cookie_state)
        )
        if not state_ok:
            # Fix: reject forged, missing, or replayed state.
            raise HTTPException(
                status_code=400,
                detail={
                    "error": "invalid_state",
                    "error_description": "state is missing, forged, or not bound to this browser",
                },
            )
    # Vulnerable mode: state is ignored entirely; any value (or none) logs the
    # presenting browser in as the code's user.
    record.used = True
    user = lab.users.get(record.user)
    if user is None:
        raise HTTPException(
            status_code=400,
            detail={
                "error": "invalid_grant",
                "error_description": "code references an unknown user",
            },
        )
    token = issue_session_token(lab, user)
    response = JSONResponse({"logged_in_as": record.user, "client_id": record.client_id})
    response.set_cookie("piap_session", token, httponly=True, samesite="lax", path="/")
    return response
