"""Shared fixtures and helpers: one isolated app instance per mode.

The client is the httpx-based ASGI test client (starlette's TestClient is a
subclass of httpx.Client driving the app through its ASGI transport).
"""

from __future__ import annotations

import base64
import json
import warnings
from typing import Iterator

import pytest

with warnings.catch_warnings():
    # Starlette emits a deprecation notice about its httpx dependency at
    # import time; it is noise for this lab.
    warnings.simplefilter("ignore")
    from starlette.testclient import TestClient

from app.main import create_app

DEMO_PASSWORDS = {
    "alice": "alice-password",
    "bob": "bob-password",
    "admin": "admin-password",
    "attacker": "attacker-password",
}


def make_client(secure_mode: bool, tmp_path, name: str) -> TestClient:
    """Build an app instance with its own state, keys, and sqlite database."""
    application = create_app(secure_mode=secure_mode, base_dir=tmp_path / name)
    return TestClient(application, base_url="http://testserver", follow_redirects=False)


@pytest.fixture
def vulnerable(tmp_path) -> Iterator[TestClient]:
    client = make_client(False, tmp_path, "vulnerable")
    yield client
    client.close()


@pytest.fixture
def secure(tmp_path) -> Iterator[TestClient]:
    client = make_client(True, tmp_path, "secure")
    yield client
    client.close()


def login(client: TestClient, username: str = "alice", password: str | None = None) -> dict:
    response = client.post(
        "/auth/login",
        json={"username": username, "password": password or DEMO_PASSWORDS[username]},
    )
    assert response.status_code == 200, response.text
    return response.json()


def bearer(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def none_token(payload: dict) -> str:
    """Build an alg=none token with an empty signature."""
    header = {"alg": "none", "typ": "JWT"}
    sections = [
        base64.urlsafe_b64encode(json.dumps(part, separators=(",", ":")).encode())
        .rstrip(b"=")
        .decode()
        for part in (header, payload)
    ]
    return f"{sections[0]}.{sections[1]}."


def admin_claims(exp_offset: int = 600, **extra) -> dict:
    from app.security.policy import now_ts

    now = now_ts()
    claims = {"sub": "admin", "role": "admin", "typ": "access", "iat": now, "exp": now + exp_offset}
    claims.update(extra)
    return claims


def sign(payload: dict, key: bytes, headers: dict | None = None) -> str:
    from app.security.jwt_utils import encode_hs256

    return encode_hs256(payload, key, extra_headers=headers)
