"""Challenge 15: JWT revocation gap after logout.

Logout clears the cookie, but the JWT itself remains valid until exp because
nothing server-side tracks it. A stolen token outlives its owner's logout.

Secure mode: logout records the token's jti in a server-side revocation list
(expiry-aware), and protected endpoints refuse revoked tokens. Long lived
deployments often prefer server-side sessions for exactly this reason.
"""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request, Response
from fastapi.responses import JSONResponse

from app.security.deps import LabDep, bearer_token
from app.security.jwt_utils import TokenError, verify_hs256
from app.security.policy import check_claims

router = APIRouter(tags=["challenges"])


@router.post("/auth/logout")
def logout(request: Request, lab: LabDep) -> Response:
    token = bearer_token(request) or request.cookies.get("piap_session") or ""
    revoked = False
    if token:
        try:
            payload = verify_hs256(token, lab.primary_key)
            check_claims(payload, check_exp=True)
            if lab.secure_mode:
                jti = payload.get("jti")
                if isinstance(jti, str) and jti:
                    lab.revoke_jti(jti, int(payload.get("exp", 0)))
                    revoked = True
        except TokenError:
            revoked = False
    response = JSONResponse({"logged_out": True, "token_revoked_server_side": revoked})
    response.delete_cookie("piap_session", path="/")
    return response


@router.get("/challenges/jwt-revocation/vault")
def vault(request: Request, lab: LabDep) -> dict:
    token = bearer_token(request)
    if not token:
        raise HTTPException(status_code=401, detail="missing bearer token")
    try:
        payload = verify_hs256(token, lab.primary_key)
        check_claims(payload, check_exp=True)
        if lab.secure_mode and lab.is_jti_revoked(str(payload.get("jti", ""))):
            # Fix: the revocation list is consulted before trusting the token.
            raise TokenError("token has been revoked", code="revoked")
        # Vulnerable mode: nothing server-side tracks logged-out JWTs.
    except TokenError as exc:
        raise HTTPException(status_code=401, detail=f"invalid token: {exc}") from exc
    return {
        "ok": True,
        "as": payload.get("sub"),
        "jti": payload.get("jti"),
        "vault": "flag-token-valid-after-logout",
    }
