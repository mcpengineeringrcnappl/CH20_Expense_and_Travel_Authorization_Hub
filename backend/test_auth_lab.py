import time

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from starlette.testclient import TestClient

from auth_lab import ISSUER, RESOURCE, VerifiedToken, create_app


@pytest.fixture
def resource_client():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    with TestClient(create_app(VerifiedToken(key.public_key())), base_url="http://127.0.0.1:8290") as client:
        yield client, key


def token(key, **changes):
    claims = {"iss": ISSUER, "aud": RESOURCE, "iat": int(time.time()), "exp": int(time.time()) + 60,
              "sub": "training-reader", "azp": "mcp-reader", "scope": "context.read"}
    claims.update(changes)
    return jwt.encode(claims, key, algorithm="RS256")


def request_context(client, bearer=None):
    headers = {"Accept": "application/json, text/event-stream", "MCP-Protocol-Version": "2026-07-28",
               "MCP-Method": "tools/call", "MCP-Name": "expense_context"}
    if bearer:
        headers["Authorization"] = "Bearer " + bearer
    return client.post("/mcp", headers=headers, json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
        "name": "expense_context", "arguments": {}, "_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": {}}}})


def test_metadata_challenge_and_authorized_call(resource_client):
    client, key = resource_client
    challenge = request_context(client)
    assert challenge.status_code == 401
    assert "resource_metadata" in challenge.headers["WWW-Authenticate"]
    metadata = client.get("/.well-known/oauth-protected-resource/mcp").json()
    assert metadata["resource"] == RESOURCE
    assert metadata["authorization_servers"] == [ISSUER]
    response = request_context(client, token(key))
    assert response.status_code == 200
    assert response.json()["result"]["structuredContent"]["subject"] == "training-reader"


@pytest.mark.parametrize("changes", [{"aud": "other-resource"}, {"iss": "http://other-issuer"}, {"exp": 1}])
def test_invalid_claims_fail_closed(resource_client, changes):
    client, key = resource_client
    assert request_context(client, token(key, **changes)).status_code == 401


def test_scope_and_signature_are_independent(resource_client):
    client, key = resource_client
    assert request_context(client, token(key, scope="other.read")).status_code == 403
    other_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    assert request_context(client, token(other_key)).status_code == 401