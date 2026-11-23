# Challenge 11: OAuth implicit flow token leak

- Category: OAuth
- Vulnerable endpoint: `GET /oauth/authorize` with `response_type=token`
- Difficulty: intermediate

## What is wrong

Vulnerable mode still supports the OAuth implicit flow: the access token is
delivered in the redirect URI fragment. The token then leaks through browser
history, the Referer header when the client page loads subresources, and
proxy or SSO logs. OAuth 2.1 removes this flow for good reason.

## Attack walkthrough (local lab only)

Start the lab:

```bash
uvicorn app:app --port 8000
```

Run the implicit flow and watch the redirect:

```bash
curl -s -D - -o /dev/null \
  "http://127.0.0.1:8000/oauth/authorize?response_type=token&client_id=demo-client&redirect_uri=https%3A%2F%2Fclient.example%2Fcallback&user=alice"
```

Expected result (vulnerable mode): HTTP 302 whose Location header contains
the access token in the fragment:

```
https://client.example/callback#access_token=eyJ...&token_type=bearer&expires_in=3600
```

Everything after `#` never goes back to the server, which is exactly why
stolen tokens from fragments are hard to detect server-side.

## Secure mode

Restart with `PIAP_SECURE_MODE=1` and repeat. The same request returns
HTTP 400 with `unsupported_response_type`: the implicit flow is disabled.
The authorization code flow remains available in both modes because
challenge 12 builds on it.

## Fix

- Remove the implicit flow entirely; support `response_type=code` only.
- Pair the code flow with PKCE (RFC 7636) and exact redirect URI matching.
- Treat fragments as attacker-visible: never carry secrets in them.

## Code pointers

- Vulnerable branch: `app/challenges/oauth_implicit_flow.py` (`authorize`).
- Registered clients: same module (`REGISTERED_CLIENTS`).

## References

- OAuth 2.0 Security Best Current Practice (implicit flow deprecation).
- RFC 7636 (PKCE).
