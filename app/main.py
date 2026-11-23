"""FastAPI application factory for the token abuse playground.

Run locally with: uvicorn app:app --port 8000
Start hardened with: PIAP_SECURE_MODE=1 uvicorn app:app

create_app builds an isolated instance each time it is called; the test
suite uses that to build vulnerable and secure configurations side by side.
"""

from __future__ import annotations

import re
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from app.auth import router as auth_router
from app.challenges.alg_none import router as alg_none_router
from app.challenges.cookie_session_csrf import router as cookie_session_csrf_router
from app.challenges.expired_token import router as expired_token_router
from app.challenges.issuer_confusion import router as issuer_confusion_router
from app.challenges.jku_header_injection import router as jku_header_injection_router
from app.challenges.jwt_revocation import router as jwt_revocation_router
from app.challenges.kid_path_traversal import router as kid_path_traversal_router
from app.challenges.kid_sql_injection import router as kid_sql_injection_router
from app.challenges.missing_audience import router as missing_audience_router
from app.challenges.oauth_implicit_flow import router as oauth_implicit_flow_router
from app.challenges.oauth_state_csrf import router as oauth_state_csrf_router
from app.challenges.post_logout_open_redirect import router as post_logout_open_redirect_router
from app.challenges.refresh_token_rotation import router as refresh_token_rotation_router
from app.challenges.registry import challenge_payloads
from app.challenges.scope_escalation import router as scope_escalation_router
from app.challenges.weak_hmac_secret import router as weak_hmac_secret_router
from app.config import base_dir_from_env, secure_mode_from_env
from app.store import LabState

PROJECT_ROOT = Path(__file__).resolve().parent.parent
STATIC_DIR = PROJECT_ROOT / "static"
DOCS_DIR = PROJECT_ROOT / "docs" / "challenges"

_LAB_WARNING = (
    "DELIBERATELY VULNERABLE TEACHING LAB. Every vulnerability in this "
    "application exists on purpose. Run it against localhost only and never "
    "expose it to real traffic."
)

_DOC_NAME_RE = re.compile(r"[a-z0-9-]{1,64}\.md")

_CHALLENGE_ROUTERS = (
    alg_none_router,
    weak_hmac_secret_router,
    kid_path_traversal_router,
    kid_sql_injection_router,
    jku_header_injection_router,
    issuer_confusion_router,
    expired_token_router,
    missing_audience_router,
    cookie_session_csrf_router,
    refresh_token_rotation_router,
    oauth_implicit_flow_router,
    oauth_state_csrf_router,
    post_logout_open_redirect_router,
    scope_escalation_router,
    jwt_revocation_router,
)


def create_app(secure_mode: bool | None = None, base_dir: Path | None = None) -> FastAPI:
    """Build an isolated app instance for the requested mode."""
    if secure_mode is None:
        secure_mode = secure_mode_from_env()
    if base_dir is None:
        base_dir = base_dir_from_env() or PROJECT_ROOT
    lab = LabState(secure_mode=secure_mode, base_dir=base_dir)

    app = FastAPI(
        title="token-abuse-playground",
        description=_LAB_WARNING,
        version="0.1.0",
        docs_url="/api/docs",
        redoc_url=None,
        openapi_url="/api/openapi.json",
    )
    app.state.lab = lab

    if STATIC_DIR.is_dir():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    app.include_router(auth_router)
    for challenge_router in _CHALLENGE_ROUTERS:
        app.include_router(challenge_router)

    @app.get("/", include_in_schema=False)
    def index() -> FileResponse:
        return FileResponse(STATIC_DIR / "index.html")

    @app.get("/api/meta", include_in_schema=False)
    def meta() -> dict:
        return {
            "app": "token-abuse-playground",
            "mode": "secure" if lab.secure_mode else "vulnerable",
            "secure_mode": lab.secure_mode,
            "warning": _LAB_WARNING,
        }

    @app.get("/api/challenges", include_in_schema=False)
    def challenges() -> list[dict]:
        return challenge_payloads("secure" if lab.secure_mode else "vulnerable")

    @app.get("/docs/challenges/{name}", include_in_schema=False)
    def challenge_doc(name: str) -> FileResponse:
        if not _DOC_NAME_RE.fullmatch(name):
            raise HTTPException(status_code=404, detail="challenge document not found")
        path = DOCS_DIR / name
        if not path.is_file():
            raise HTTPException(status_code=404, detail="challenge document not found")
        return FileResponse(path, media_type="text/markdown; charset=utf-8")

    return app


app = create_app()
