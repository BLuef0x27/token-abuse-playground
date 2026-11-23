# Challenge 13: Open redirect via post_logout_redirect_uri

- Category: OAuth
- Vulnerable endpoint: `GET /logout`
- Difficulty: introductory

## What is wrong

The logout endpoint honors any `post_logout_redirect_uri` handed to it. An
attacker crafts a logout link that clears the session and then bounces the
user to a phishing page on another domain. Scheme-relative values such as
`//evil.example` work as well, which makes the URL look domestic at a
glance.

## Attack walkthrough (local lab only)

Start the lab:

```bash
uvicorn app:app --port 8000
```

Follow a malicious logout link and observe where it sends the victim:

```bash
curl -s -D - -o /dev/null \
  "http://127.0.0.1:8000/logout?post_logout_redirect_uri=https://evil.example/phish"
```

Expected result (vulnerable mode): HTTP 302 with
`Location: https://evil.example/phish`. In a real browser, the session
cookie would already be cleared, making the next landing page look like a
genuine sign-out followed by a plausible login prompt.

## Secure mode

Restart with `PIAP_SECURE_MODE=1` and repeat. The request returns HTTP 400
with `invalid_post_logout_redirect_uri`. Only pre-registered post-logout
URIs are honored:

```bash
curl -s -D - -o /dev/null \
  "http://127.0.0.1:8000/logout?post_logout_redirect_uri=https://client.example/signed-out"
```

That allowlisted value still redirects (HTTP 302) in secure mode.

## Fix

- Compare the requested URI against an exact allowlist of registered
  post-logout redirect URIs (OIDC `post_logout_redirect_uris`).
- Reject scheme-relative and otherwise fuzzy values; no pattern matching.
- Fall back to a safe local default when the parameter is absent.

## Code pointers

- Vulnerable branch: `app/challenges/post_logout_open_redirect.py` (`logout`).
- Allowlist: same module (`ALLOWED_POST_LOGOUT_REDIRECTS`).

## References

- OpenID Connect Core, section 3.1.2.1 (post_logout_redirect_uri).
- OWASP Cheat Sheet: Unvalidated Redirects and Forwards.
