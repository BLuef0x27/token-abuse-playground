# Challenge 12: Missing OAuth state validation (login CSRF)

- Category: OAuth
- Vulnerable endpoint: `GET /oauth/callback`
- Difficulty: advanced

## What is wrong

The callback exchanges the code for a session but never validates the
`state` parameter. An attacker who initiates a flow for their own account
receives a code, then crafts a callback link and gets a victim's browser to
open it (email, forum post, redirect). The victim is silently logged in as
the attacker: sessions, history, and anything the victim types now belong to
the attacker's account. This is OAuth CSRF, also called login CSRF.

## Attack walkthrough (local lab only)

Start the lab:

```bash
uvicorn app:app --port 8000
```

Step 1, as the attacker: initiate a code flow for your own account.

```bash
curl -s -D - -o /dev/null \
  "http://127.0.0.1:8000/oauth/authorize?response_type=code&client_id=demo-client&redirect_uri=https%3A%2F%2Fclient.example%2Fcallback&user=attacker&state=attacker-state-123"
```

Copy the `code` value from the Location header.

Step 2, as the victim: open the forged callback link with a different state
(or none at all).

```bash
curl -s -D - "http://127.0.0.1:8000/oauth/callback?code=<attacker-code>&state=anything-the-victim-guesses"
```

Expected result (vulnerable mode): HTTP 200 with `logged_in_as: attacker`
and a session cookie set for the victim's browser.

## Secure mode

Restart with `PIAP_SECURE_MODE=1` and repeat. The forged callback returns
HTTP 400 with `invalid_state`. The honest flow still works: complete the
authorize step in the same browser session and present the matching state,
and the callback returns HTTP 200. The secure fix requires three things at
once: the state is present, it matches the server-side binding created at
authorize time, and it matches the state cookie bound to this browser.

## Fix

- Generate an unguessable state at authorize time and validate it at the
  callback before issuing any session.
- Bind state to the initiating browser (cookie or server-side session
  record) so replaying it from another context fails.
- Make codes single use and short lived.

## Code pointers

- Vulnerable callback: `app/challenges/oauth_state_csrf.py` (`callback`).
- State binding cookie: `app/challenges/oauth_implicit_flow.py` (`authorize`).

## References

- RFC 6749, section 10.12 (CSRF protection with state).
- OAuth 2.0 Security Best Current Practice, section 4.6 (state).
