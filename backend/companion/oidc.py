import os
from contextvars import ContextVar
from functools import lru_cache

import jwt

from .policy import DomainError, authenticate

TOKEN_SCOPES = ContextVar("expense_token_scopes", default=tuple(os.environ["MCP_SCOPES"].split()) if "MCP_SCOPES" in os.environ else None)
OPERATION_SCOPES = {"read": "context.read", "propose": "review.propose", "decide": "review.decide", "configure": "capabilities.configure", "metrics": "metrics.read"}


@lru_cache(maxsize=4)
def key_client(url):
    return jwt.PyJWKClient(url, cache_keys=True, lifespan=300, timeout=3)


def signing_key(token):
    return key_client(os.environ["OIDC_JWKS_URL"]).get_signing_key_from_jwt(token).key


def authenticate_token(token):
    try:
        claims = jwt.decode(token, signing_key(token), algorithms=["RS256"],
                            audience=os.environ["OIDC_AUDIENCE"], issuer=os.environ["OIDC_ISSUER"],
                            options={"require": ["exp", "iat", "iss", "aud", "sub", "mcp_actor", "mcp_scope"]}, leeway=5)
        principal = authenticate(claims["mcp_actor"])
        scopes = tuple(claims["mcp_scope"].split())
        if "context.read" not in scopes:
            raise ValueError("Missing read scope")
    except (jwt.PyJWTError, ValueError, KeyError) as error:
        raise DomainError("unauthenticated", "A valid issuer-bound, audience-bound access token is required.", 401) from error
    TOKEN_SCOPES.set(scopes)
    return principal


def enforce_scope(operation):
    if os.environ.get("AUTH_MODE", "demo") != "oidc":
        return
    scopes = TOKEN_SCOPES.get()
    if scopes is None or OPERATION_SCOPES[operation] not in scopes:
        raise DomainError("insufficient_scope", "The verified token does not grant this operation's scope.", 403)


def public_configuration():
    issuer = os.environ.get("OIDC_ISSUER", "http://127.0.0.1:8180/realms/mcp-expenses")
    return {"mode": os.environ.get("AUTH_MODE", "demo"), "issuer": issuer,
            "client_id": "mcp-expense-ui", "authorization_endpoint": issuer + "/protocol/openid-connect/auth",
            "token_endpoint": issuer + "/protocol/openid-connect/token", "scope": "openid"}