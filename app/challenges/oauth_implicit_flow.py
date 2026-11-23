"""Challenge 11: OAuth implicit flow token leak.

Vulnerable mode: response_type=token puts the access token into the redirect
URI fragment. The token then leaks through browser history, the Referer
header on the client's next outbound request, and any proxy that logs URLs.

Secure mode: the implicit flow is disabled outright. The authorization code
flow (which production deployments should pair with PKCE) remains available
in both modes because challenge 12 builds on it.
"""

from __future__ import annotations

import uuid
from urllib.parse import urlencode

from fastapi import APIRouter, HTTPException
from fastapi.responses import RedirectResponse

from app.security.deps import LabDep
from app.security.tokens import mint_access_token
from app.store import OAuthCodeRecord

router = APIRouter(prefix="/oauth", tags=["challenges"])

REGISTERED_CLIENTS = {
    "demo-client": {"redirect_uris": ["https://client.example/callback"]},
}


def _oauth_error(status: int, error: str, description: str) -> HTTPException:
    return HTTPException(
        status_code=status,
        detail={"error": error, "error_description": description},
    )


@router.get("/authorize")
def authorize(
    lab: LabDep,
    response_type: str,
    client_id: str,
    redirect_uri: str,
    user: str = "alice",
    state: str | None = None,
) -> RedirectResponse:
    client = REGISTERED_CLIENTS.get(client_id)
    if client is None:
        raise _oauth_error(400, "unauthorized_client", "unknown client_id")
    if redirect_uri not in client["redirect_uris"]:
        raise _oauth_error(400, "invalid_request", "redirect_uri is not registered")
    account = lab.users.get(user)
    if account is None:
        raise _oauth_error(400, "invalid_request", "unknown resource owner")

    if response_type == "token":
        if lab.secure_mode:
            # Fix: implicit flow disabled; codes with PKCE instead.
            raise _oauth_error(
                400,
                "unsupported_response_type",
                "implicit flow is disabled; use the authorization code flow with PKCE",
            )
        # Vulnerability: the access token travels in the URL fragment.
        token = mint_access_token(lab, account)
        fragment: dict = {"access_token": token, "token_type": "bearer", "expires_in": "3600"}
        if state:
            fragment["state"] = state
        return RedirectResponse(
            f"{redirect_uri}#{urlencode(fragment)}",
            status_code=302,
            headers={"Cache-Control": "no-store"},
        )

    if response_type == "code":
        # The code flow stays available; challenge 12 hardens its callback.
        code = uuid.uuid4().hex
        lab.oauth_codes[code] = OAuthCodeRecord(
            code=code,
            user=user,
            client_id=client_id,
            redirect_uri=redirect_uri,
            state=state,
        )
        params: dict = {"code": code}
        if state:
            params["state"] = state
        response = RedirectResponse(
            f"{redirect_uri}?{urlencode(params)}",
            status_code=302,
            headers={"Cache-Control": "no-store"},
        )
        # Bind the state to this browser so a forged callback cannot satisfy
        # it; challenge 12 enforces the binding in secure mode.
        if state:
            response.set_cookie("piap_oauth_state", state, httponly=True, samesite="lax", path="/")
        return response

    raise _oauth_error(400, "unsupported_response_type", "unsupported response_type")
