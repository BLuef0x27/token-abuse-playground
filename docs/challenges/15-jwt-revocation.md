# Challenge 15: JWT revocation gap after logout

- Category: JWT
- Vulnerable endpoint: `GET /challenges/jwt-revocation/vault`
- Difficulty: advanced

## What is wrong

Logout clears the cookie, but the JWT itself is stateless and nothing
server-side tracks it. The token remains fully valid until its `exp`. A
token stolen before logout (or a token saved by a browser extension or a
log) keeps working after the user signs out, which is the opposite of what
users believe logout does.

## Attack walkthrough (local lab only)

Start the lab:

```bash
uvicorn app:app --port 8000
```

Log in, save the token, then log out with it:

```bash
LOGIN=$(curl -s -X POST http://127.0.0.1:8000/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"alice","password":"alice-password"}')
TOKEN=$(echo "$LOGIN" | python3 -c 'import sys, json; print(json.load(sys.stdin)["access_token"])')
curl -s -X POST http://127.0.0.1:8000/auth/logout -H "Authorization: Bearer $TOKEN"
```

Now replay the same token against the vault, exactly as a thief would:

```bash
curl -s http://127.0.0.1:8000/challenges/jwt-revocation/vault \
  -H "Authorization: Bearer $TOKEN"
```

Expected result (vulnerable mode): HTTP 200. Logout happened, yet the token
still opens the vault.

## Secure mode

Restart with `PIAP_SECURE_MODE=1` and repeat. Logout records the token's
`jti` in a server-side revocation list (expiry aware), and the vault returns
HTTP 401 with a revoked-token reason. The revocation check also protects
session-authenticated surfaces such as `/auth/me` in secure mode.

## Fix

- Track issued tokens server-side when logout must be immediate: a denylist
  keyed by `jti` with TTL until `exp` is the minimum.
- Consult the revocation list on every protected request.
- For stronger guarantees, keep sessions server-side and make logout a
  server-side state change.
- Keep token lifetimes short so the gap between expiries stays small.

## Code pointers

- Logout and vault: `app/challenges/jwt_revocation.py`.
- Revocation list: `app/store.py` (`LabState.revoke_jti`, `LabState.is_jti_revoked`).

## References

- RFC 7009 (OAuth 2.0 token revocation).
- RFC 7519, section 4.1.7 (jti claim).
