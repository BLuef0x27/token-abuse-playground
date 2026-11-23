# Challenge 09: Session cookie without CSRF protection

- Category: Session
- Vulnerable endpoint: `POST /challenges/cookie-session-csrf/profile`
- Difficulty: intermediate

## What is wrong

The profile update endpoint authenticates exclusively through the session
cookie, and browsers attach that cookie automatically to every request aimed
at this site. Vulnerable mode performs no origin check and requires no CSRF
token, so a hidden form on any other website can change the victim's data
with the victim's session.

## Attack walkthrough (local lab only)

Start the lab:

```bash
uvicorn app:app --port 8000
```

Log in and keep the session cookie (as a victim's browser would):

```bash
curl -s -c cookies.txt -X POST http://127.0.0.1:8000/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"alice","password":"alice-password"}' > /dev/null
```

Send exactly what a cross-site form from `evil.example` would produce:
the cookie rides along, and the Origin header betrays the attacker's site:

```bash
curl -s -b cookies.txt -X POST http://127.0.0.1:8000/challenges/cookie-session-csrf/profile \
  -H 'Content-Type: application/json' \
  -H 'Origin: https://evil.example' \
  -d '{"email":"attacker-controlled@evil.example"}'
```

Expected result (vulnerable mode): HTTP 200 and the email is changed. The
attacker never needed the cookie's value, only its automatic attachment.

## Secure mode

Restart with `PIAP_SECURE_MODE=1` and repeat. The endpoint returns HTTP 403
for the cross-origin request. The honest flow still works: log in again with
the secure server, then include the CSRF token that matches the
non-HttpOnly `piap_csrf` cookie:

```bash
curl -s -b cookies.txt -X POST http://127.0.0.1:8000/challenges/cookie-session-csrf/profile \
  -H 'Content-Type: application/json' \
  -H 'Origin: http://127.0.0.1:8000' \
  -H "X-CSRF-Token: $(awk '/piap_csrf/ {print $NF}' cookies.txt)" \
  -d '{"email":"alice@update.example"}'
```

## Fix

- Enforce a same-origin check: reject state-changing requests whose Origin
  header is present and does not match the deployment origin.
- Use a CSRF token with the double-submit pattern (header must match the
  readable cookie) or synchronize tokens stored server-side.
- Attackers on another origin can send the cookie but cannot read it, which
  is exactly what the double-submit check exploits.

## Code pointers

- Vulnerable endpoint: `app/challenges/cookie_session_csrf.py` (`update_profile`).
- Secure checks: same function, `lab.secure_mode` branch.

## References

- OWASP Cheat Sheet: Cross-Site Request Forgery Prevention.
- SameSite cookie attribute documentation.
