# Challenge 14: Scope escalation via body parameter

- Category: OAuth
- Vulnerable endpoint: `POST /challenges/scope-escalation/token`
- Difficulty: introductory

## What is wrong

The token minting endpoint copies the client-supplied `scope` parameter
verbatim into the newly minted token. Any authenticated user can therefore
ask for `read write admin` and receive it, then call privileged endpoints.
Authorization decisions must come from server-side grants, never from a
parameter the client controls.

## Attack walkthrough (local lab only)

Start the lab:

```bash
uvicorn app:app --port 8000
```

Log in as alice, who holds only the `read` scope:

```bash
LOGIN=$(curl -s -X POST http://127.0.0.1:8000/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"alice","password":"alice-password"}')
ACCESS=$(echo "$LOGIN" | python3 -c 'import sys, json; print(json.load(sys.stdin)["access_token"])')
```

Mint an escalated token:

```bash
MINTED=$(curl -s -X POST http://127.0.0.1:8000/challenges/scope-escalation/token \
  -H "Authorization: Bearer $ACCESS" \
  -H 'Content-Type: application/json' \
  -d '{"scope":"read write admin"}' \
  | python3 -c 'import sys, json; print(json.load(sys.stdin)["access_token"])')
```

Use it on the admin endpoint:

```bash
curl -s http://127.0.0.1:8000/challenges/scope-escalation/admin \
  -H "Authorization: Bearer $MINTED"
```

Expected result (vulnerable mode): HTTP 200. The minted token carries the
requested admin scope even though alice was never granted it.

## Secure mode

Restart with `PIAP_SECURE_MODE=1` and repeat. The minted token carries only
the intersection with alice's actual grants (`read`), so the admin endpoint
returns HTTP 403.

## Fix

- Intersect requested scopes with the grants the user or client actually
  holds before minting the token.
- Record the authoritative grant server-side; treat the request as a filter,
  not a source of truth.
- Test authorization at every privilege boundary, not only at login.

## Code pointers

- Vulnerable mint: `app/challenges/scope_escalation.py` (`issue_token`).
- Scope check: same module (`admin`).

## References

- RFC 6749, section 3.3 (scope).
- OWASP API Security Top 10, broken authorization.
