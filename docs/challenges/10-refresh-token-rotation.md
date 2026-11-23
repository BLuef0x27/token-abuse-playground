# Challenge 10: Refresh token reuse without rotation

- Category: Session
- Vulnerable endpoint: `POST /auth/refresh`
- Difficulty: intermediate

## What is wrong

Vulnerable mode never rotates refresh tokens: the same refresh token can be
replayed forever. A single stolen refresh token yields endless access token
sessions, and the server has no signal that anything is wrong.

## Attack walkthrough (local lab only)

Start the lab:

```bash
uvicorn app:app --port 8000
```

Log in as alice and steal the refresh token (simulate theft):

```bash
LOGIN=$(curl -s -X POST http://127.0.0.1:8000/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"alice","password":"alice-password"}')
RT=$(echo "$LOGIN" | python3 -c 'import sys, json; print(json.load(sys.stdin)["refresh_token"])')
```

Use the same refresh token twice:

```bash
curl -s -X POST http://127.0.0.1:8000/auth/refresh \
  -H 'Content-Type: application/json' -d "{\"refresh_token\":\"$RT\"}"
curl -s -X POST http://127.0.0.1:8000/auth/refresh \
  -H 'Content-Type: application/json' -d "{\"refresh_token\":\"$RT\"}"
```

Expected result (vulnerable mode): both requests return HTTP 200, both hand
back the same refresh token, and reuse is silently accepted forever.

## Secure mode

Restart with `PIAP_SECURE_MODE=1` and repeat:

- The first refresh returns HTTP 200 with a brand new refresh token
  (rotation) and marks the old one used.
- Presenting the old token again returns HTTP 401 and revokes the entire
  token family, including the replacement just issued, because reuse is
  treated as evidence of theft.

## Fix

- Rotate the refresh token on every use; the old one becomes invalid.
- Detect reuse of a rotated token and revoke the whole family (OAuth 2.0
  token swap detection pattern).
- Keep refresh tokens scoped and short lived, and bind them to clients.

## Code pointers

- Vulnerable branch: `app/challenges/refresh_token_rotation.py` (`refresh`).
- Family revocation: `app/store.py` (`LabState.revoke_family`).

## References

- RFC 6749, section 6 (refreshing an access token).
- OAuth 2.0 Security Best Current Practice, refresh token rotation.
