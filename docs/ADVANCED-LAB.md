##### Protected MCP authorization journey {#advanced-lab-20}

This isolated lab is separate from the application's `compose.oidc.yaml` login example. Read `backend/auth_lab.py`, `backend/auth_journey.py`, `backend/test_auth_lab.py`, and the public synthetic realm fixture `identity/mcp-realm.json`.

```sh
docker compose -f compose.lab.yaml run --build --rm tests
docker compose -f compose.lab.yaml run --rm journey
docker compose -f compose.lab.yaml stop
```

The journey starts real Keycloak 26.4.0 and the protected MCP endpoint. The issuer is `http://127.0.0.1:8280/realms/mcp-protocol`; the resource is `http://127.0.0.1:8290/mcp`. These loopback HTTP addresses are training-only, not production TLS guidance. Fixture credentials are intentionally public and must never be reused elsewhere.

Inspect the unauthenticated bearer challenge and `/.well-known/oauth-protected-resource/mcp`, then follow authorization code plus S256 PKCE to a successful MCP call. The verifier requires RS256, issuer, audience, expiry, issued-at, subject, and scope. A valid signature alone is insufficient. The journey rejects both a wrong PKCE verifier and reuse of a consumed authorization code; it prints outcomes, not tokens.

Verification recorded five passing unit checks and a successful real-provider journey covering metadata/challenge, wrong verifier, code replay, and authorized invocation. The headless HTTP client follows the fixed fixture issuer; this is not proof of Claude Desktop or VS Code interoperability. Local HTTP, synthetic identities, no revocation exercise, and no distributed session qualification remain explicit limits. Stop only this lab; preserve the chapter application's database and private `.env`.