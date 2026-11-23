"""Claim-level policy checks shared by challenge verifiers.

Vulnerable challenge branches simply do not call the relevant check; secure
branches call them all. Keeping policy explicit makes every fix auditable
and lets the walkthroughs point at the exact line that changed.
"""

from __future__ import annotations

from datetime import datetime, timezone

from app.security.jwt_utils import TokenError


def now_ts() -> int:
    return int(datetime.now(timezone.utc).timestamp())


def check_claims(
    payload: dict,
    *,
    check_exp: bool = True,
    expected_iss: str | None = None,
    expected_aud: str | None = None,
    now: int | None = None,
) -> None:
    """Enforce claim policy and raise TokenError on the first violation."""
    current = now if now is not None else now_ts()
    if check_exp:
        exp = payload.get("exp")
        if isinstance(exp, bool) or not isinstance(exp, (int, float)) or current >= exp:
            raise TokenError("token is expired or missing exp", code="expired_token")
    if expected_iss is not None and payload.get("iss") != expected_iss:
        raise TokenError("unexpected issuer", code="invalid_issuer")
    if expected_aud is not None:
        aud = payload.get("aud")
        if aud != expected_aud and not (isinstance(aud, list) and expected_aud in aud):
            raise TokenError("unexpected audience", code="invalid_audience")
