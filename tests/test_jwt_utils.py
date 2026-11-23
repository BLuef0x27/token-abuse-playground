"""Unit tests for the JWT helpers, including the PyJWT/stdlib fallback split."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json

import pytest

from app.security import jwt_utils
from app.security.jwt_utils import TokenError, encode_hs256, parse_unverified, verify_hs256


def test_roundtrip_and_header():
    payload = {"sub": "alice", "exp": 4102444800}
    token = encode_hs256(payload, b"key-material")
    assert verify_hs256(token, b"key-material") == payload
    header, parsed = parse_unverified(token)
    assert header["alg"] == "HS256"
    assert parsed == payload


def test_custom_headers_survive_encoding():
    token = encode_hs256({"sub": "x"}, b"key", extra_headers={"kid": "lab_key_1", "jku": "http://x"})
    header, _ = parse_unverified(token)
    assert header["alg"] == "HS256"
    assert header["kid"] == "lab_key_1"
    assert header["jku"] == "http://x"


def test_wrong_key_rejected():
    token = encode_hs256({"sub": "alice"}, b"key-a")
    with pytest.raises(TokenError):
        verify_hs256(token, b"key-b")


def test_tampered_payload_rejected():
    token = encode_hs256({"sub": "alice"}, b"key")
    header_b64, _, signature = token.split(".")
    forged = base64.urlsafe_b64encode(
        json.dumps({"sub": "admin"}, separators=(",", ":")).encode()
    ).rstrip(b"=").decode()
    with pytest.raises(TokenError):
        verify_hs256(f"{header_b64}.{forged}.{signature}", b"key")


def test_alg_none_rejected_by_verifier():
    token = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.e30."
    with pytest.raises(TokenError):
        verify_hs256(token, b"key")


def test_malformed_token_rejected():
    with pytest.raises(TokenError):
        verify_hs256("not-a-token", b"key")


def test_signature_matches_manual_stdlib_implementation():
    """The PyJWT path and the hmac/hashlib fallback must agree byte for byte."""
    payload = {"sub": "alice", "counter": 1}
    token = encode_hs256(payload, b"k")
    header_b64, payload_b64, signature_b64 = token.split(".")
    expected = hmac.new(b"k", f"{header_b64}.{payload_b64}".encode(), hashlib.sha256).digest()
    assert jwt_utils.b64url_encode(expected) == signature_b64


def test_pyjwt_availability_flag_is_boolean():
    assert isinstance(jwt_utils.HAVE_PYJWT, bool)
