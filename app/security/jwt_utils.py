"""JWT sign/verify helpers for the lab.

PyJWT is used when it is installed. When PyJWT is unavailable the module
falls back to a compact HS256 implementation built on hmac and hashlib from
the standard library, so the lab keeps working in offline environments. Both
paths produce identical compact JWS serialization for HS256, and both reject
any algorithm other than HS256 at this layer. Algorithm confusion (such as
alg=none acceptance) is modeled explicitly by the challenge modules.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import warnings

try:  # PyJWT when available; stdlib fallback otherwise.
    import jwt as _pyjwt

    from jwt.exceptions import InsecureKeyLengthWarning as _KeyLengthWarning

    HAVE_PYJWT = True
except ImportError:  # pragma: no cover - only exercised without PyJWT installed
    _pyjwt = None
    _KeyLengthWarning = Warning
    HAVE_PYJWT = False

_PYJWT_OPTIONS = {
    "verify_exp": False,
    "verify_nbf": False,
    "verify_iat": False,
    "verify_aud": False,
    "verify_iss": False,
    "verify_sub": False,
    "verify_jti": False,
}


class TokenError(Exception):
    """Raised when a token cannot be parsed or fails signature checks."""

    def __init__(self, message: str, code: str = "invalid_token") -> None:
        super().__init__(message)
        self.code = code


def b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


def _json_section(section: str) -> dict:
    try:
        value = json.loads(b64url_decode(section))
    except (ValueError, TypeError) as exc:
        raise TokenError("malformed token encoding", code="malformed") from exc
    if not isinstance(value, dict):
        raise TokenError("token section is not a JSON object", code="malformed")
    return value


def parse_unverified(token: str) -> tuple[dict, dict]:
    """Return (header, payload) without any signature validation."""
    parts = token.split(".")
    if len(parts) not in (2, 3):
        raise TokenError("token must have 2 or 3 segments", code="malformed")
    return _json_section(parts[0]), _json_section(parts[1])


def encode_hs256(payload: dict, key: bytes, extra_headers: dict | None = None) -> str:
    """Sign payload with HS256 and return the compact serialization."""
    if HAVE_PYJWT:
        with warnings.catch_warnings():
            # The lab deliberately signs with weak material for the weak-secret
            # challenge, so PyJWT's key-length advisory is noise here.
            warnings.simplefilter("ignore", _KeyLengthWarning)
            return _pyjwt.encode(payload, key, algorithm="HS256", headers=extra_headers or None)
    header = {"alg": "HS256", "typ": "JWT"}
    header.update(extra_headers or {})
    header_b64 = b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    payload_b64 = b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    signature = hmac.new(key, signing_input, hashlib.sha256).digest()
    return f"{header_b64}.{payload_b64}.{b64url_encode(signature)}"


def verify_hs256(token: str, key: bytes) -> dict:
    """Verify an HS256 token and return its payload.

    This layer enforces algorithm and signature only. Claim policy (exp, iss,
    aud) lives in app.security.policy so challenge modules can model missing
    checks explicitly instead of hiding them inside one verifier.
    """
    header, _ = parse_unverified(token)
    if header.get("alg") != "HS256":
        raise TokenError(f"unexpected alg {header.get('alg')!r}", code="bad_algorithm")
    if HAVE_PYJWT:
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", _KeyLengthWarning)
                return _pyjwt.decode(token, key, algorithms=["HS256"], options=_PYJWT_OPTIONS)
        except _pyjwt.PyJWTError as exc:
            raise TokenError(f"signature verification failed: {exc}", code="bad_signature") from exc
    parts = token.split(".")
    signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
    try:
        signature = b64url_decode(parts[2])
    except (ValueError, TypeError) as exc:
        raise TokenError("malformed signature", code="malformed") from exc
    expected = hmac.new(key, signing_input, hashlib.sha256).digest()
    if not hmac.compare_digest(signature, expected):
        raise TokenError("signature mismatch", code="bad_signature")
    return _json_section(parts[1])
