"""Token minting helpers shared by core auth and the challenge modules."""

from __future__ import annotations

import uuid

from app.config import AUDIENCE, ISSUER, SESSION_TTL_SECONDS
from app.security.jwt_utils import encode_hs256
from app.security.policy import now_ts
from app.store import LabState, User


def access_claims(user: User, *, ttl: int = SESSION_TTL_SECONDS, extra: dict | None = None) -> dict:
    """Build the standard claim set for a lab-issued token."""
    now = now_ts()
    claims = {
        "sub": user.username,
        "uid": user.user_id,
        "role": user.role,
        "scopes": list(user.scopes),
        "typ": "access",
        "iss": ISSUER,
        "aud": AUDIENCE,
        "iat": now,
        "exp": now + ttl,
        "jti": uuid.uuid4().hex,
    }
    claims.update(extra or {})
    return claims


def mint_access_token(
    lab: LabState,
    user: User,
    *,
    key: bytes | None = None,
    extra: dict | None = None,
    extra_headers: dict | None = None,
    ttl: int = SESSION_TTL_SECONDS,
) -> str:
    """Mint an access token; challenges override key, claims, and headers."""
    claims = access_claims(user, ttl=ttl, extra=extra)
    signing_key = lab.primary_key if key is None else key
    return encode_hs256(claims, signing_key, extra_headers=extra_headers)
