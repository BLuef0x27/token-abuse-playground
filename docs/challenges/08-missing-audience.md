# Challenge 08: Missing audience (aud) validation

- Category: JWT
- Vulnerable endpoint: `POST /challenges/missing-audience/vault`
- Difficulty: introductory

## What is wrong

The vulnerable vault never checks the `aud` claim, so a token minted for a
completely different service (`billing-service` in the walkthrough) is
accepted here. Tokens become bearer credentials for your entire fleet: one
leak compromises every service that shares the signing key.

## Attack walkthrough (local lab only)

Start the lab:

```bash
uvicorn app:app --port 8000
```

Mint a token intended for another service:

```bash
TOKEN=$(curl -s "http://127.0.0.1:8000/challenges/missing-audience/token?aud=billing-service" \
  | python3 -c 'import sys, json; print(json.load(sys.stdin)["access_token"])')
```

Use it here:

```bash
curl -s -X POST http://127.0.0.1:8000/challenges/missing-audience/vault \
  -H "Authorization: Bearer $TOKEN"
```

Expected result (vulnerable mode): HTTP 200, with the response showing the
foreign audience value that was accepted.

## Secure mode

Restart with `PIAP_SECURE_MODE=1` and repeat. The endpoint returns HTTP 401
because `aud` must equal `token-abuse-playground`. The positive control
still works: minting with `aud=token-abuse-playground` returns HTTP 200 in
both modes.

## Fix

- Require `aud` to match this service's identifier on every accepted token.
- When tokens serve multiple audiences, verify this service is in the list
  and reject tokens intended solely for others.
- Treat tokens as per-service credentials, not fleet-wide ones.

## Code pointers

- Vulnerable branch: `app/challenges/missing_audience.py` (`vault`).
- Claim enforcement: `app/security/policy.py` (`check_claims`).

## References

- RFC 7519, section 4.1.3 (aud claim).
- RFC 8725, section 3.3 (audience validation).
