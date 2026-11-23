"""Challenge 13: open redirect via post_logout_redirect_uri.

The logout endpoint honors any post_logout_redirect_uri it is handed, so
attackers craft logout links that bounce users to phishing pages after the
session cookie is cleared. Scheme-relative values (//evil.example) work too.

Secure mode: only pre-registered post-logout redirect URIs are honored; the
safe default is the local index page.
"""

from __future__ import annotations

from fastapi import APIRouter, HTTPException
from fastapi.responses import RedirectResponse, Response

from app.security.deps import LabDep

router = APIRouter(tags=["challenges"])

ALLOWED_POST_LOGOUT_REDIRECTS = {"https://client.example/signed-out"}


@router.get("/logout")
def logout(lab: LabDep, post_logout_redirect_uri: str | None = None) -> Response:
    response = RedirectResponse("/", status_code=302)
    response.delete_cookie("piap_session", path="/")
    if post_logout_redirect_uri is None:
        return response
    if lab.secure_mode:
        # Fix: exact allowlist, no pattern matching, no scheme-relative games.
        if post_logout_redirect_uri not in ALLOWED_POST_LOGOUT_REDIRECTS:
            raise HTTPException(
                status_code=400,
                detail={
                    "error": "invalid_post_logout_redirect_uri",
                    "error_description": "post-logout redirect is not on the allowlist",
                },
            )
        return RedirectResponse(post_logout_redirect_uri, status_code=302)
    # Vulnerability: any attacker-supplied URI is honored verbatim.
    return RedirectResponse(post_logout_redirect_uri, status_code=302)
