# Verified Local Identity

Default Compose mode uses public demo aliases. The optional overlay starts a real Keycloak provider and switches the backend to signed OIDC access tokens. These modes are deliberately separate.

From this chapter directory, preserve the existing private `.env` and PostgreSQL volume:

```bash
docker compose -f compose.yaml -f compose.oidc.yaml up --build -d --wait
docker compose -f compose.yaml -f compose.oidc.yaml exec -T backend python /project/backend/verify_identity.py
```

Open <http://127.0.0.1:5193> and choose Sign in. The public PKCE client accepts the loopback callback on this port only. Keycloak runs at <http://127.0.0.1:8180/realms/mcp-expenses>. Do not expose these local-development HTTP endpoints or fixture credentials publicly.

| Fixture | Local Password | Signed Permissions |
| --- | --- | --- |
| operator | local-operator-only | context.read, review.propose |
| reviewer | local-reviewer-only | context.read, review.decide |

These are intentionally public synthetic lab credentials defined in [the realm fixture](../identity/realm.json), not production secrets. The verification-only confidential client also has a public lab credential and must not be reused outside this isolated environment.

The authorization-code flow uses S256 PKCE and a random state value. Only the short-lived verifier/state transaction is held in session storage; it is removed at exchange. Access tokens stay in JavaScript memory and expire locally. No refresh token is retained. Reloading requires sign-in again. Sign out clears the local bearer and protected UI data; it does not terminate the provider's SSO session or revoke already-issued tokens.

The backend validates RS256 signatures from the configured fixed JWKS endpoint, issuer, audience, expiry, issued-at, subject, registered actor and operation scopes (`context.read`, `review.propose`, `review.decide`, `capabilities.configure`, and `metrics.read`). The demo actor selector is hidden in strict mode. Verified scopes are propagated as trusted context to the fixed MCP subprocess; they are not accepted from tool arguments. Tokens, authorization codes and passwords are not written to verification reports.

Evidence: [real browser login](oidc-browser-verification.json), [working signed-in screenshot](screenshots/22-verified-oidc-login.png), [signature/scope tests](../backend/tests/test_oidc.py), [token expiry and cache-clearing tests](../frontend/src/auth.test.tsx). The browser check uses loopback HTTP proxies inside its disposable Compose container to retain the actual issuer/callback origins, not mocked tokens or mocked provider responses.

To return to demo mode, recreate the backend using only the base file:

```bash
docker compose -f compose.yaml up -d --wait --force-recreate backend frontend
```

The separate provider container may remain running; do not remove unrelated stacks or volumes. The imported provider data is disposable container-local lab state. Recreating only Keycloak resets its local accounts/sessions but does not touch application PostgreSQL data.

## Production Gates

TLS, managed provider credentials, key-rotation/revocation drills, provider-session logout, protected refresh/session handling, registration lifecycle, external identity mapping, failover and penetration testing remain unqualified. A successful lab login is not complete production OAuth assurance.