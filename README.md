# token-abuse-playground

A deliberately vulnerable, self-contained FastAPI lab that teaches 15
JWT, OAuth, and session token vulnerabilities. Every challenge ships both a
working attack and the correct fix, so learners practice exploitation and
remediation side by side.

## Warning

> **LAB ONLY - DELIBERATELY VULNERABLE SOFTWARE**
>
> Every vulnerability in this repository exists on purpose for security
> training. Do not deploy this application to production or any shared
> infrastructure. Do not expose it to the network beyond your machine. All
> attacks documented here target the lab's own localhost endpoints only.
> Point it at systems you do not own and you are on your own legally.

## Purpose

This is portfolio work for an Application Security Engineering role. It
demonstrates:

- Hands-on exploitation of real token-handling flaws (JWT, OAuth, sessions).
- Writing precise, minimal fixes for each flaw.
- Regression tests that prove both halves: the exploit works when
  vulnerable and fails when fixed.
- Teaching material a security team could reuse for internal training.

## Quick start

Python 3.11+ (tested on 3.13). From the project root:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
uvicorn app:app --port 8000
```

Then open http://127.0.0.1:8000 for the challenge index. Each row links to a
full walkthrough with curl proofs of concept.

Run the guided demo (starts the lab, fires three attacks in vulnerable mode,
then shows the same attacks being blocked in secure mode):

```bash
bash scripts/demo_attacks.sh
```

## The 15 challenges

| # | Challenge | Category | Vulnerable endpoint | Secure-mode fix |
|---|-----------|----------|---------------------|-----------------|
| 1 | JWT alg=none acceptance | JWT | `POST /challenges/alg-none/admin` | Pin algorithm allowlist to HS256, always verify signatures |
| 2 | Weak HMAC signing secret | JWT | `POST /challenges/weak-hmac-secret/admin` | 256-bit CSPRNG keys, rotation |
| 3 | kid header path traversal | JWT | `POST /challenges/kid-path-traversal/vault` | Strict kid format plus registered key table |
| 4 | kid header SQL injection | JWT | `POST /challenges/kid-sql-injection/vault` | Parameterized query plus format allowlist |
| 5 | jku/x5u header injection | JWT | `POST /challenges/jku-header-injection/vault` | Never fetch keys from token-controlled URLs |
| 6 | Issuer (iss) confusion | JWT | `POST /challenges/issuer-confusion/vault` | Exact issuer match, configuration-driven trust |
| 7 | Expired token acceptance | JWT | `POST /challenges/expired-token/vault` | Enforce exp on every request |
| 8 | Missing audience (aud) check | JWT | `POST /challenges/missing-audience/vault` | Require aud to name this service |
| 9 | Session cookie without CSRF | Session | `POST /challenges/cookie-session-csrf/profile` | Same-origin check plus double-submit CSRF token |
| 10 | Refresh token reuse, no rotation | Session | `POST /auth/refresh` | Rotate on use, revoke family on reuse |
| 11 | OAuth implicit flow token leak | OAuth | `GET /oauth/authorize` (response_type=token) | Disable implicit flow, use code flow with PKCE |
| 12 | Missing OAuth state validation | OAuth | `GET /oauth/callback` | Validate state, bind it to the browser, single-use codes |
| 13 | Open redirect via post_logout_redirect_uri | OAuth | `GET /logout` | Exact allowlist of registered post-logout URIs |
| 14 | Scope escalation via body param | OAuth | `POST /challenges/scope-escalation/token` | Intersect requested scope with actual grants |
| 15 | JWT revocation gap after logout | JWT | `GET /challenges/jwt-revocation/vault` | Server-side revocation list keyed by jti |

A sixteenth candidate (session fixation) was cut on purpose to keep the set
at 15 challenges; the cookie and CSRF challenge already covers the session
surface it would exercise.

## Secure mode

The lab runs vulnerable by default. Set `PIAP_SECURE_MODE=1` to enable every
fix at once:

```bash
PIAP_SECURE_MODE=1 uvicorn app:app --port 8000
```

In secure mode every challenge's exploit returns an HTTP 401/403/400 while
honest flows keep working, which is exactly what the test suite asserts.
The mode is visible on the index page and at `GET /api/meta`.

Two environment variables control a running instance:

- `PIAP_SECURE_MODE`: `1` enables the secure branch in every challenge.
- `PIAP_BASE_DIR`: optional directory for runtime key material (defaults to
  the project root; tests point this at temporary directories).

## Demo credentials

All accounts are lab fixtures seeded at startup; they are not secrets.

| Username | Password | Role | Scopes |
|----------|----------|------|--------|
| alice | alice-password | user | read |
| bob | bob-password | user | read, write |
| admin | admin-password | admin | read, write, admin |
| attacker | attacker-password | user | read |

## JWT implementation note

The lab uses PyJWT when it is installed. If PyJWT is unavailable, a compact
HS256 implementation built on `hmac` and `hashlib` from the standard library
takes over and produces byte-identical tokens; the test suite pins the two
paths together. The split lives in `app/security/jwt_utils.py` and is
documented there.

## Testing

```bash
pytest
```

Roughly 30 tests. Each challenge has one test that builds two isolated app
instances via the factory (`create_app`) and asserts the exploit succeeds
against the vulnerable instance and is rejected by the secure one, with
positive controls proving honest flows survive the fix. The suite uses the
httpx-based ASGI test client, so no network sockets are needed beyond the
one local JWKS server used by the jku challenge.

Lint (ruff is optional but configured):

```bash
ruff check app tests scripts
```

## Project layout

```
token-abuse-playground/
├── app/
│   ├── auth.py                     # core login/me surfaces (strict in both modes)
│   ├── config.py                   # env-driven settings and constants
│   ├── main.py                     # FastAPI factory, index page, docs routes
│   ├── store.py                    # in-memory users, keys, sqlite, revocation
│   ├── security/
│   │   ├── jwt_utils.py            # PyJWT or stdlib HS256 sign/verify
│   │   ├── policy.py               # exp/iss/aud claim enforcement
│   │   ├── deps.py                 # bearer parsing, session auth, lab state
│   │   └── tokens.py               # shared token minting
│   └── challenges/                 # one module per challenge (15 total)
├── docs/challenges/                # 15 attack walkthroughs with curl PoCs
├── scripts/
│   ├── demo_attacks.sh             # guided demo: 3 attacks, both modes
│   ├── forge_token.py              # stdlib JWT forger for the PoCs
│   └── wordlist.txt                # wordlist for the weak-secret challenge
├── static/                         # plain HTML/JS challenge index (no build step)
├── tests/                          # pytest suite, vulnerable vs secure per challenge
└── .github/workflows/ci.yml        # ruff (best effort), smoke, pytest
```

## Responsible use rules

1. Run the lab on 127.0.0.1 only. Do not bind it to a public interface.
2. Attack nothing except the lab itself. The walkthroughs assume the lab is
   the only target.
3. Treat everything you learn as defensive material: the point of each
   challenge is the fix column in the table above.

## License

MIT, see LICENSE. Copyright (c) 2026 Christopher M. Huffstetler.
