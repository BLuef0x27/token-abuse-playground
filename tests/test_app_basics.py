"""App-level tests: index page, registry API, docs serving, and core auth."""

from __future__ import annotations

from conftest import bearer, login


def test_index_page_renders_warning_banner(vulnerable):
    response = vulnerable.get("/")
    assert response.status_code == 200
    assert "DELIBERATELY VULNERABLE" in response.text
    assert "token-abuse-playground" in response.text


def test_api_challenges_lists_all_15(vulnerable):
    data = vulnerable.get("/api/challenges").json()
    assert len(data) == 15
    assert len({entry["slug"] for entry in data}) == 15
    assert all(entry["docs"].startswith("/docs/challenges/") for entry in data)
    assert all(entry["mode"] == "vulnerable" for entry in data)


def test_meta_reports_current_mode(vulnerable, secure):
    assert vulnerable.get("/api/meta").json()["mode"] == "vulnerable"
    assert secure.get("/api/meta").json()["mode"] == "secure"


def test_login_and_me_roundtrip(vulnerable):
    tokens = login(vulnerable, "admin")
    assert tokens["username"] == "admin"
    me = vulnerable.get("/auth/me", headers=bearer(tokens["access_token"]))
    assert me.status_code == 200
    assert me.json()["username"] == "admin"
    assert "admin" in me.json()["scopes"]


def test_login_rejects_bad_password(vulnerable):
    response = vulnerable.post("/auth/login", json={"username": "alice", "password": "wrong"})
    assert response.status_code == 401


def test_docs_endpoint_serves_walkthroughs(vulnerable):
    response = vulnerable.get("/docs/challenges/01-alg-none.md")
    assert response.status_code == 200
    assert "Attack walkthrough" in response.text
    assert vulnerable.get("/docs/challenges/does-not-exist.md").status_code == 404


def test_cookie_session_grants_access_to_me(vulnerable):
    login(vulnerable, "bob")
    response = vulnerable.get("/auth/me")
    assert response.status_code == 200
    assert response.json()["username"] == "bob"
