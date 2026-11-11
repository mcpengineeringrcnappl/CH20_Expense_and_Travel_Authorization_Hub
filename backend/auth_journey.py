"""Headless HTTP form journey against real Keycloak; never print credentials."""

import base64
import hashlib
import json
import logging
import re
import secrets
from html.parser import HTMLParser
from urllib.parse import parse_qs, urlencode, urlsplit, urlunsplit

import httpx

from auth_lab import ISSUER, RESOURCE

logging.getLogger("httpx").setLevel(logging.WARNING)
CALLBACK = "http://127.0.0.1:8291/callback"


class LoginForm(HTMLParser):
    action = None

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        if tag == "form" and attributes.get("id") == "kc-form-login":
            self.action = attributes["action"]


def exchange_journey():
    with httpx.Client(timeout=15, follow_redirects=False) as client:
        def request(method, public_url, **kwargs):
            parsed = urlsplit(public_url)
            hosts = {"127.0.0.1:8280": "keycloak:8080", "127.0.0.1:8290": "server:8290"}
            if parsed.scheme != "http" or parsed.netloc not in hosts:
                raise ValueError("Unexpected metadata or authorization endpoint")
            internal = urlunsplit(("http", hosts[parsed.netloc], parsed.path, parsed.query, ""))
            headers = kwargs.pop("headers", {})
            if parsed.netloc == "127.0.0.1:8280":
                cookies = {cookie.name: cookie.value for cookie in client.cookies.jar}
                if cookies:
                    headers["Cookie"] = "; ".join(f"{name}={value}" for name, value in cookies.items())
            return client.request(method, internal, headers={"Host": parsed.netloc, **headers}, **kwargs)

        denied = request("GET", RESOURCE)
        assert denied.status_code == 401
        pointer = re.search(r'resource_metadata="([^"]+)"', denied.headers["WWW-Authenticate"])[1]
        assert pointer == "http://127.0.0.1:8290/.well-known/oauth-protected-resource/mcp"
        metadata = request("GET", pointer).json()
        assert metadata["resource"] == RESOURCE and metadata["authorization_servers"] == [ISSUER]
        discovery = request("GET", ISSUER + "/.well-known/openid-configuration").json()
        assert discovery["issuer"] == ISSUER and "S256" in discovery["code_challenge_methods_supported"]

        def authorize(verifier):
            state = secrets.token_urlsafe(32)
            challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
            parameters = {"client_id": "mcp-reader", "redirect_uri": CALLBACK, "response_type": "code",
                          "scope": "openid context.read", "resource": RESOURCE, "state": state,
                          "code_challenge": challenge, "code_challenge_method": "S256", "prompt": "login"}
            page = request("GET", discovery["authorization_endpoint"] + "?" + urlencode(parameters))
            assert page.status_code == 200
            form = LoginForm()
            form.feed(page.text)
            assert form.action, "Provider login form is absent"
            result = request("POST", form.action, data={"username": "reader", "password": "local-training-only", "credentialId": ""})
            assert result.status_code == 302, "Provider did not complete the fixture login"
            callback = urlsplit(result.headers["Location"])
            assert urlunsplit((callback.scheme, callback.netloc, callback.path, "", "")) == CALLBACK
            returned = parse_qs(callback.query)
            assert returned["state"] == [state]
            return returned["code"][0]

        def redeem(code, verifier):
            return request("POST", discovery["token_endpoint"], data={"grant_type": "authorization_code",
                "client_id": "mcp-reader", "redirect_uri": CALLBACK, "resource": RESOURCE,
                "code": code, "code_verifier": verifier})

        verifier = secrets.token_urlsafe(48)
        wrong_code = authorize(verifier)
        assert redeem(wrong_code, secrets.token_urlsafe(48)).status_code == 400
        code = authorize(verifier)
        token_response = redeem(code, verifier)
        assert token_response.status_code == 200, "PKCE token exchange failed"
        bearer = token_response.json()["access_token"]
        assert redeem(code, verifier).status_code == 400
        response = request("POST", RESOURCE, headers={"Authorization": "Bearer " + bearer,
            "Accept": "application/json, text/event-stream", "MCP-Protocol-Version": "2026-07-28",
            "MCP-Method": "tools/call", "MCP-Name": "expense_context"}, json={"jsonrpc": "2.0", "id": 1,
            "method": "tools/call", "params": {"name": "expense_context", "arguments": {}, "_meta": {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientCapabilities": {}}}})
        assert response.status_code == 200, "Authorized MCP call failed"
        result = response.json()["result"]["structuredContent"]
        assert result["subject"] and result["actual_expense_posted"] is False
        return {"provider": "real Keycloak 26.4.0", "transport": "local HTTP only", "pkce": "S256",
                "metadata_and_challenge": "passed", "wrong_verifier": "rejected", "code_replay": "rejected",
                "authorized_mcp_call": "passed", "credential_values_recorded": False}


if __name__ == "__main__":
    print(json.dumps(exchange_journey(), indent=2))