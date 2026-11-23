"""Challenge 6: issuer (iss) confusion.

The vulnerable verifier accepts any https:// issuer and then selects the
verification key from the issuer claim itself. One of those issuers is a
partner integration whose sandbox shared secret is publicly documented, so
anyone can mint tokens that the prefix check waves through.

Secure mode: iss must equal exactly one configured value and verification
always uses the lab's own key. Trust is selected by configuration, never by
token input or loose string matching.
"""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request

from app.config import ISSUER
from app.security.deps import LabDep, bearer_token
from app.security.jwt_utils import TokenError, parse_unverified, verify_hs256
from app.security.policy import check_claims
from app.store import LabState

router = APIRouter(prefix="/challenges/issuer-confusion", tags=["challenges"])

# A partner integration whose sandbox credential is public. Real deployments
# keep integration secrets in vaults; the lab models the leak instead.
PARTNER_ISSUER = "https://partner-sandbox.demo"
PARTNER_SANDBOX_SECRET = "partner-sandbox-shared-secret-2026"


def _keys_by_issuer(lab: LabState) -> dict[str, bytes]:
    return {
        ISSUER: lab.primary_key,
        PARTNER_ISSUER: PARTNER_SANDBOX_SECRET.encode("utf-8"),
    }


@router.get("/issuer-info")
def issuer_info(lab: LabDep) -> dict:
    return {
        "expected_issuer": ISSUER,
        "partner_sandbox": {
            "issuer": PARTNER_ISSUER,
            "shared_secret": PARTNER_SANDBOX_SECRET,
            "note": "Publicly documented sandbox credential for the partner integration.",
        },
    }


@router.post("/vault")
def vault(request: Request, lab: LabDep) -> dict:
    token = bearer_token(request)
    if not token:
        raise HTTPException(status_code=401, detail="missing bearer token")
    try:
        _, payload = parse_unverified(token)
        if lab.secure_mode:
            # Fix: exact issuer match against configuration, lab key only.
            check_claims(payload, check_exp=True, expected_iss=ISSUER)
            payload = verify_hs256(token, lab.primary_key)
        else:
            # Vulnerability: any https:// issuer passes, and the key is chosen
            # by the attacker-controlled iss claim.
            iss = payload.get("iss")
            if not isinstance(iss, str) or not iss.startswith("https://"):
                raise TokenError("issuer must be an https URL", code="invalid_issuer")
            key = _keys_by_issuer(lab).get(iss)
            if key is None:
                raise TokenError("unknown issuer", code="invalid_issuer")
            payload = verify_hs256(token, key)
            check_claims(payload, check_exp=True)
    except TokenError as exc:
        raise HTTPException(status_code=401, detail=f"invalid token: {exc}") from exc
    if payload.get("role") != "admin":
        raise HTTPException(status_code=403, detail="admin role required")
    return {
        "ok": True,
        "as": payload.get("sub"),
        "iss": payload.get("iss"),
        "vault": "flag-issuer-confusion",
    }
