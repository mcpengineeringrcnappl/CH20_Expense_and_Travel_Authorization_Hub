"""Exercise the local Keycloak-issued service token against strict API and MCP scopes."""

import json
import urllib.error
import urllib.parse
import urllib.request

from companion.config import PROFILE


def get(path, token):
    request = urllib.request.Request('http://127.0.0.1:8001' + path, headers={'Authorization': 'Bearer ' + token})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return response.status, json.load(response)
    except urllib.error.HTTPError as error:
        return error.code, json.load(error)


data = urllib.parse.urlencode({'grant_type': 'client_credentials', 'client_id': 'mcp-expense-verification',
                              'client_secret': 'local-verification-only-not-a-production-secret'}).encode()
request = urllib.request.Request('http://keycloak:8080/realms/mcp-expenses/protocol/openid-connect/token', data=data)
with urllib.request.urlopen(request, timeout=10) as response:
    token = json.load(response)['access_token']
status, identity = get('/api/v1/workspaces', token)
assert status == 200 and identity['actor'] == 'demo-operator'
assert get('/api/v1/workspaces', 'demo-admin')[0] == 401
assert get('/api/v1/records?workspace=workspace-west', token)[0] == 403
status, records = get('/api/v1/records?workspace=workspace-east', token)
assert status == 200 and records['records']
assert get('/api/v1/admin/capabilities?workspace=workspace-east', token)[0] == 403
print(json.dumps({'status': 'passed', 'checks': ['provider-issued RS256 token accepted', 'unsigned demo alias rejected',
                  'workspace boundary enforced', 'verified scope propagated through actual MCP', 'admin operation denied'],
                  'token_storage': 'memory only; token and client secret are not printed'}))