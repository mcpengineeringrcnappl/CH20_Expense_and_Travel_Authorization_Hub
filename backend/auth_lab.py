"""A remote MCP resource server; Keycloak owns login and PKCE code exchange."""

import os

import jwt
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.provider import AccessToken, TokenVerifier
from mcp.server.auth.settings import AuthSettings
from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from pydantic import BaseModel

ISSUER = "http://127.0.0.1:8280/realms/mcp-protocol"
RESOURCE = "http://127.0.0.1:8290/mcp"


class VerifiedToken(TokenVerifier):
    def __init__(self, public_key=None):
        self.public_key = public_key
        self.keys = jwt.PyJWKClient(os.environ.get("LAB_JWKS_URL", ISSUER + "/protocol/openid-connect/certs"))

    async def verify_token(self, token):
        try:
            key = self.public_key or self.keys.get_signing_key_from_jwt(token).key
            claims = jwt.decode(token, key, algorithms=["RS256"], audience=RESOURCE, issuer=ISSUER,
                                options={"require": ["iss", "aud", "exp", "iat", "sub"]})
            return AccessToken(token=token, client_id=claims.get("azp", "mcp-reader"), subject=claims["sub"],
                               scopes=claims.get("scope", "").split(), expires_at=claims["exp"], resource=RESOURCE)
        except (jwt.PyJWTError, ValueError, KeyError):
            return None


class ContextResult(BaseModel):
    subject: str
    workspace: str = "training"
    actual_expense_posted: bool = False


def create_app(verifier=None):
    server = MCPServer("authorized-expense-context", version="1.0.0", token_verifier=verifier or VerifiedToken(),
                       auth=AuthSettings(issuer_url=ISSUER, resource_server_url=RESOURCE,
                                         required_scopes=["context.read"], validate_token_resource=True))

    @server.tool(structured_output=True)
    def expense_context() -> ContextResult:
        """Return synthetic context for the verified subject, never an expense posting."""
        token = get_access_token()
        if token is None:
            raise ValueError("Authenticated context required")
        return ContextResult(subject=token.subject)

    return server.streamable_http_app(json_response=True, stateless_http=True,
        transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=True,
            allowed_hosts=["127.0.0.1:8290", "localhost:8290", "server:8290"],
            allowed_origins=["http://127.0.0.1:8291"]))


app = create_app()