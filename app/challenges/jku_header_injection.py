"""Challenge 5: jku/x5u header injection.

The vulnerable verifier fetches signing keys from the URL named in the
token's jku (or x5u) header. Attackers host their own JWKS, point the header
at it, and sign tokens with a key the server itself downloads.

Secure mode: key material never comes from token-controlled URLs; the jku
and x5u headers cause immediate rejection. In production, pin keys to a
configured issuer JWKS with a domain allowlist and TLS certificate pinning.
"""

from __future__ import annotations

import json
import urllib.request

from fastapi import APIRouter, HTTPException, Request

from app.security.deps import LabDep, bearer_token
from app.security.jwt_utils import TokenError, b64url_decode, parse_unverified, verify_hs256
from app.security.policy import check_claims
from app.security.tokens import mint_access_token

router = APIRouter(prefix="/challenges/jku-header-injection", tags=["challenges"])

FETCH_TIMEOUT_SECONDS = 3


def _fetch_jwks(url: str) -> dict:
    with urllib.request.urlopen(url, timeout=FETCH_TIMEOUT_SECONDS) as response:  # noqa: S310
        return json.loads(response.read())


def _key_from_jwks(jwks: dict, kid: str | None) -> bytes | None:
    keys = jwks.get("keys") if isinstance(jwks, dict) else None
    if not isinstance(keys, list):
        return None
    preferred = [k for k in keys if isinstance(k, dict) and (kid is None or k.get("kid") == kid)]
    for entry in preferred or keys:
        if (
            isinstance(entry, dict)
            and entry.get("kty") == "oct"
            and isinstance(entry.get("k"), str)
        ):
            return b64url_decode(entry["k"])
    return None


@router.get("/token")
def issue_token(lab: LabDep, user: str = "alice") -> dict:
    account = lab.users.get(user)
    if account is None:
        raise HTTPException(status_code=400, detail="unknown user")
    return {
        "access_token": mint_access_token(lab, account),
        "token_type": "bearer",
        "note": "Host your own JWKS, sign a token with it, and set the jku header to its URL.",
    }


@router.post("/vault")
def vault(request: Request, lab: LabDep) -> dict:
    token = bearer_token(request)
    if not token:
        raise HTTPException(status_code=401, detail="missing bearer token")
    header, _ = parse_unverified(token)
    key_url = header.get("jku") or header.get("x5u")
    if lab.secure_mode:
        # Fix: token-controlled key URLs are never trusted.
        if key_url:
            raise HTTPException(
                status_code=401,
                detail="invalid token: external key URLs (jku/x5u) are not trusted",
            )
        key = lab.primary_key
    elif key_url:
        # Vulnerability: the server fetches and trusts attacker-hosted keys.
        try:
            jwks = _fetch_jwks(str(key_url))
        except (OSError, ValueError) as exc:
            raise HTTPException(
                status_code=401, detail=f"invalid token: jku fetch failed ({exc})"
            ) from exc
        key = _key_from_jwks(jwks, header.get("kid"))
        if key is None:
            raise HTTPException(
                status_code=401, detail="invalid token: no usable key in fetched JWKS"
            )
    else:
        key = lab.primary_key
    try:
        payload = verify_hs256(token, key)
        check_claims(payload, check_exp=True)
    except TokenError as exc:
        raise HTTPException(status_code=401, detail=f"invalid token: {exc}") from exc
    if payload.get("role") != "admin":
        raise HTTPException(status_code=403, detail="admin role required")
    return {"ok": True, "as": payload.get("sub"), "vault": "flag-jku-key-injection"}
