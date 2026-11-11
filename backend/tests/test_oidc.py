import time

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from companion import oidc
from companion.policy import DomainError, authorize


@pytest.fixture
def identity_keys(monkeypatch):
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    monkeypatch.setenv('AUTH_MODE', 'oidc')
    monkeypatch.setenv('OIDC_ISSUER', 'https://identity.example/realms/lab')
    monkeypatch.setenv('OIDC_AUDIENCE', 'expense-api')
    monkeypatch.setattr(oidc, 'signing_key', lambda token: private.public_key())
    yield private
    oidc.TOKEN_SCOPES.set(None)


def token(private, **changes):
    now = int(time.time())
    claims = {'iss': 'https://identity.example/realms/lab', 'aud': 'expense-api', 'sub': 'opaque-identity-alpha',
              'iat': now, 'exp': now + 60, 'mcp_actor': 'demo-operator', 'mcp_scope': 'context.read review.propose'}
    claims.update(changes)
    return jwt.encode(claims, private, algorithm='RS256')


def test_real_signature_issuer_audience_and_scopes(identity_keys):
    principal = oidc.authenticate_token(token(identity_keys))
    assert principal.actor == 'demo-operator'
    authorize(principal, 'workspace-east', 'propose')
    with pytest.raises(DomainError):
        authorize(principal, 'workspace-east', 'decide')


@pytest.mark.parametrize('changes', [{'aud': 'other-api'}, {'iss': 'https://attacker.example'}, {'exp': 1}, {'mcp_scope': ''}, {'mcp_actor': 'unregistered'}])
def test_invalid_identity_is_rejected(identity_keys, changes):
    with pytest.raises(DomainError) as failure:
        oidc.authenticate_token(token(identity_keys, **changes))
    assert failure.value.status == 401


def test_read_token_cannot_create_proposal(identity_keys):
    principal = oidc.authenticate_token(token(identity_keys, mcp_scope='context.read'))
    with pytest.raises(DomainError) as failure:
        authorize(principal, 'workspace-east', 'propose')
    assert failure.value.category == 'insufficient_scope'


def test_admin_identity_requires_explicit_metrics_scope(identity_keys, monkeypatch):
    from companion.api import metrics, telemetry
    monkeypatch.setattr(telemetry, 'metrics', lambda: [])
    administrator = oidc.authenticate_token(token(identity_keys, mcp_actor='demo-admin', mcp_scope='context.read'))
    with pytest.raises(DomainError) as failure:
        metrics(administrator)
    assert failure.value.category == 'insufficient_scope'
    scoped_administrator = oidc.authenticate_token(token(identity_keys, mcp_actor='demo-admin', mcp_scope='context.read metrics.read'))
    assert metrics(scoped_administrator) == {'metrics': []}


def test_wrong_signing_key_and_unsigned_demo_token_fail(identity_keys):
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    for candidate in (token(other), 'demo-admin', jwt.encode({'sub': 'forged'}, key='', algorithm='none')):
        with pytest.raises(DomainError):
            oidc.authenticate_token(candidate)


def test_caller_cannot_backdate_an_expired_delegation():
    from copy import deepcopy
    from companion.config import PROFILE, domain
    record = {**deepcopy(PROFILE['records'][0]), 'version': 1, 'source': 'sandbox://fixture', 'observed_at': '2026-11-10'}
    record['data']['grant']['expires_at'] = '2000-01-01T00:00:00+00:00'
    result = domain.evaluate(record, {**PROFILE['example_parameters'], 'at': '1999-01-01T00:00:00+00:00'})
    assert not result['allowed']