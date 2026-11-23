# Challenge 07: Expired token acceptance

- Category: JWT
- Vulnerable endpoint: `POST /challenges/expired-token/vault`
- Difficulty: introductory

## What is wrong

The vulnerable vault verifies the signature but never reads the `exp`
claim. Tokens therefore never expire in practice: a token stolen months ago
in a log or backup keeps working until the signing key rotates.

## Attack walkthrough (local lab only)

Start the lab:

```bash
uvicorn app:app --port 8000
```

Mint a token that was already expired an hour ago (the offset parameter
simulates a stale cached token):

```bash
TOKEN=$(curl -s "http://127.0.0.1:8000/challenges/expired-token/token?offset_seconds=-3600" \
  | python3 -c 'import sys, json; print(json.load(sys.stdin)["access_token"])')
```

Use it:

```bash
curl -s -X POST http://127.0.0.1:8000/challenges/expired-token/vault \
  -H "Authorization: Bearer $TOKEN"
```

Expected result (vulnerable mode): HTTP 200. The response includes the `exp`
timestamp, which is in the past.

## Secure mode

Restart with `PIAP_SECURE_MODE=1` and repeat. The endpoint returns HTTP 401
with an expired-token reason. The positive control still works: minting with
`offset_seconds=3600` (not yet expired) returns HTTP 200 in both modes.

## Fix

- Enforce `exp` on every request before acting on the token.
- Allow at most a small clock-skew window (tens of seconds), not minutes.
- Keep token lifetimes short and pair them with a revocation story
  (see challenge 15).

## Code pointers

- Vulnerable branch: `app/challenges/expired_token.py` (`vault`).
- Claim enforcement: `app/security/policy.py` (`check_claims`).

## References

- RFC 7519, section 4.1.4 (exp claim).
- OWASP Cheat Sheet: Authentication.
