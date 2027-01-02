"""Real Core routes, three TLS origins, native consent, dispatch and restart."""

import asyncio
from contextlib import AsyncExitStack
from dataclasses import replace
from pathlib import Path
import socket
from urllib.parse import parse_qs, urlsplit

import pytest
from mcp_types.version import LATEST_HANDSHAKE_VERSION, LATEST_MODERN_VERSION, LATEST_PROTOCOL_VERSION
from pydantic import ValidationError

from kestrel_sdk.resources import ResourceConflict
from kestrel_sovereign.endpoints.auth_oauth import _create_jwt
from kestrel_sovereign.endpoints.mcp_oauth import router as public_oauth_router
from kestrel_sovereign.features.security.permissions import PermissionLevel
from kestrel_sovereign.mcp_oauth import MCPOAuthHostPolicy
from kestrel_sovereign.security.capability_authority import HostCapabilityAccessDenied

from kestrel_feature_mcp.oauth_grants import OAuthGrantStore
from kestrel_feature_mcp.oauth_policy import GrantRejected
from kestrel_feature_mcp.oauth_runtime import OAuthRuntime, OAuthSettings
from kestrel_feature_mcp.official_registry import OfficialRegistryClient, RegistrySettings
from kestrel_feature_mcp.remote import remote_owner
from tests.http_peers import serve_http
from tests.unit.test_oauth_acceptance_http import oauth_peers as oauth_peers
from tests.unit.test_oauth_credentials import credential_boundary as credential_boundary
from tests.unit.test_oauth_production_acquisition_http import approve
from kestrel_sovereign.auth import CallerContext


pytestmark = [pytest.mark.parametrize('mcp_http_server', [{'tls': True, 'oauth': {}}], indirect=True),
    pytest.mark.parametrize('oauth_peers', [{'web_identity': True, 'refresh': True}], indirect=True)]


@pytest.fixture
async def oauth_runtime(credential_boundary, tmp_path):
    b = credential_boundary
    b.app.include_router(public_oauth_router)
    await b.host.close()
    b.catalog_preset = {
        'name': 'example.com/owned', 'title': 'Owned test connector',
        'description': 'Reads synthetic test data.',
        'url': b.peer.selection.server_url, 'scopes': ['read'],
    }
    await b.feature.set_config({'oauth': {'enabled': True, 'close_seconds': 2.0,
        'connector_presets': [b.catalog_preset]}})
    b.host, b.runtime = b.feature._oauth_host, b.feature._oauth_runtime
    b.feature._official_registry = OfficialRegistryClient(RegistrySettings(
        api_url=b.peer.selection.issuer + '/v0.1',
    ))
    b.app.include_router(b.feature.get_router())
    async with AsyncExitStack() as owned:
        console = await owned.enter_async_context(serve_http(b.app, tmp_path / 'console', certificate_host='console.example'))
        origin = 'https://console.example:' + str(urlsplit(console.url).port)
        b.app.state.mcp_oauth_policy = MCPOAuthHostPolicy(console_origin=origin,
            network_seconds=2.0, operation_seconds=10.0)
        policy = b.app.state.mcp_oauth_policy
        b.peer.wire.authorities.add(('console.example', urlsplit(console.url).port))
        with b.peer.wire.bundle.open('ab') as bundle:
            bundle.write(Path(console.certificate_file).read_bytes())
        b.peer.wire.state.client_id, b.peer.wire.state.redirect_uri = policy.client_id, policy.redirect_uri
        b.peer.selection = replace(b.peer.selection, client_id=policy.client_id, redirect_uri=policy.redirect_uri)
        b.owned = owned
        yield b


async def complete_authorization(b, *, headers=None, connect_after_authorization=False):
    body = {'server_url': b.peer.selection.server_url, 'scopes': ['read']}
    if connect_after_authorization:
        body['connect_after_authorization'] = True
    response = await b.client.post('/api/mcp/oauth/authorizations', json=body, headers=headers)
    assert response.status_code == 200, response.text
    started = response.json()
    state = parse_qs(urlsplit(started['authorization_url']).query)['state'][0]
    callback = await approve(b.peer, started | {'state': state})
    result = await b.client.post('/api/mcp/oauth/authorizations/' + started['operation_id'] + '/callback', json=callback,
        headers=headers)
    return result


async def authorize(b, *, headers=None):
    result = await complete_authorization(b, headers=headers)
    assert result.status_code == 200, result.text
    assert result.json()['state'] == 'authorized'
    return result.json()['connection_id']


async def connect(b, name, *, refresh=False, headers=None):
    result = await b.client.post('/api/mcp/oauth/connections/' + name + '/connect', json={'refresh': refresh}, headers=headers)
    assert result.status_code == 200, result.text
    assert result.json()['state'] == 'connected'
    b.handle = next(name for name, owner in b.agent._tool_to_feature.items()
        if owner == remote_owner(result.json()['connection_id']) and name.endswith('__echo'))
    await b.permissions.set_permission(remote_owner(name), b.handle, PermissionLevel.ALLOW)
    return result.json()


async def test_actual_core_consent_connect_governed_call_and_opaque_enablement(oauth_runtime):
    b = oauth_runtime
    name = await authorize(b)
    await connect(b, name)
    result = await b.client.post('/api/owned-credential-call')
    assert result.status_code == 200, result.text
    assert b.peer.resource.witness == ['owned-effect']
    assert b.peer.requests.count(('POST', '/token')) == 1
    assert b.peer.requests.count(('GET', '/authorize')) == 1
    assert len(await b.host.database.fetch_all('SELECT * FROM a2a_tool_dispatches')) == 1
    saved = await b.feature._read_server_delta(name)
    assert saved['metadata'] == {'mode': 'remote', 'auth': 'oauth',
        'url': b.peer.selection.server_url, 'grant': b.runtime._credentials[name].slot_id}
    rows = (await b.client.get('/api/mcp/oauth/connections')).json()['connections']
    assert len(rows) == 1 and rows[0]['state'] == 'connected'


@pytest.mark.parametrize('connect_after_authorization', [False, True])
async def test_consent_only_mounts_tools_when_the_user_requested_connect(
    oauth_runtime, connect_after_authorization,
):
    b = oauth_runtime
    if connect_after_authorization and not getattr(b.host, 'supports_connect_after_authorization', False):
        pytest.skip('Core does not yet support Connect on consent')
    received = await complete_authorization(b, connect_after_authorization=connect_after_authorization)
    assert received.status_code == 200, received.text
    row = received.json()
    assert row['connected'] is connect_after_authorization
    assert row['state'] == ('connected' if connect_after_authorization else 'authorized')
    assert bool(b.feature._remote_connections) is connect_after_authorization
    assert (await b.client.get('/api/mcp/oauth/connections')).json() == {'connections': [row]}
    assert b.peer.resource.witness == []


@pytest.mark.parametrize('delivery', ['native-json', 'stream', 'handshake-advertisement',
    'advertised-metadata', 'root-metadata', 'offline-scope-optional', 'stale-discovery', 'cookie-free'])
async def test_public_discovery_uses_published_oauth_metadata_without_calling_tools(oauth_runtime, delivery):
    b = oauth_runtime
    settings = b.peer.resource.settings
    oauth = settings['oauth']
    oauth.update(public_discovery=True, metadata_scopes=['read', 'write'])
    if delivery == 'stream':
        oauth['public_discovery_result'] = {'sse': True, 'versions': [LATEST_MODERN_VERSION]}
    elif delivery == 'handshake-advertisement':
        oauth['public_discovery_result'] = {'versions': [LATEST_HANDSHAKE_VERSION]}
    elif delivery == 'advertised-metadata':
        oauth['metadata_path'] = '/connector-oauth-metadata'
        oauth['metadata_scopes'] = ['read', 'write']
        resource_origin = b.peer.selection.server_url.removesuffix('/mcp')
        challenge = f'Basic realm="shop, demo", bEaReR Resource_Metadata = "{resource_origin}{oauth["metadata_path"]}", Scope = "read"'
        oauth['public_discovery_result'] = {'versions': [LATEST_MODERN_VERSION],
            'challenge': challenge}
    elif delivery == 'root-metadata':
        missing = '/.well-known/oauth-protected-resource/mcp'
        resource_origin = b.peer.selection.server_url.removesuffix('/mcp')
        oauth['public_discovery_result'] = {'versions': [LATEST_MODERN_VERSION],
            'challenge': f'Bearer resource_metadata="{resource_origin}{missing}"'}
        oauth.update(metadata_path='/.well-known/oauth-protected-resource', oversized_missing_metadata=True)
    elif delivery == 'offline-scope-optional':
        b.peer.options['issuer_scopes'] = ['read', 'offline_access']
    elif delivery == 'stale-discovery':
        oauth['public_discovery_result'] = {'versions': [LATEST_MODERN_VERSION], 'ttl': -1}
    elif delivery == 'cookie-free':
        b.peer.options['metadata_cookie'] = True
    before = len(b.peer.resource.requests)
    try:
        name = await authorize(b)
        if delivery == 'stream':
            assert settings['bootstrap_body_started'].is_set()
            assert not settings['release_bootstrap_body'].is_set()
    finally:
        settings['release_bootstrap_body'].set()
    discovery = [dict(scope['headers']) for scope, _ in b.peer.resource.requests[before:]
        if scope['method'] == 'POST']
    assert [headers[b'mcp-method'] for headers in discovery] == [b'server/discover']
    assert b'authorization' not in discovery[0]
    assert b.peer.resource.witness == []
    assert b.peer.requests.count(('POST', '/token')) == 1
    expected_metadata_path = oauth.get('metadata_path', '/.well-known/oauth-protected-resource/mcp')
    metadata_headers = [dict(scope['headers']) for scope, _ in b.peer.resource.requests[before:]
        if scope['path'] == expected_metadata_path and scope['method'] == 'GET']
    assert [headers[b'mcp-protocol-version'] for headers in metadata_headers] == [LATEST_PROTOCOL_VERSION.encode()]
    if delivery == 'root-metadata':
        assert [scope['path'] for scope, _ in b.peer.resource.requests[before:] if scope['method'] == 'GET'] == [
            missing, expected_metadata_path]
    await connect(b, name, refresh=delivery == 'cookie-free')
    assert b.peer.requests.count(('POST', '/token')) == (2 if delivery == 'cookie-free' else 1)
    assert (await b.client.post('/api/owned-credential-call')).status_code == 200
    assert b.peer.resource.witness == ['owned-effect']


@pytest.mark.parametrize('hint,approved,status,code', [
    ('"read write"', ['read'], 409, 'mcp_oauth_additional_scope_approval_required'),
    ('"read\twrite"', ['read', 'write'], 400, 'invalid_mcp_oauth_request'),
    ('"read  write"', ['read', 'write'], 400, 'invalid_mcp_oauth_request'),
    ('read write', ['read', 'write'], 400, 'invalid_mcp_oauth_request'),
])
async def test_public_discovery_refuses_out_of_scope_or_malformed_scope_hints(
        oauth_runtime, hint, approved, status, code):
    b = oauth_runtime
    b.peer.resource.settings['oauth'].update(public_discovery=True,
        public_discovery_result={'versions': [LATEST_MODERN_VERSION], 'challenge': f'Bearer scope={hint}'})
    result = await b.client.post('/api/mcp/oauth/authorizations', json={
        'server_url': b.peer.selection.server_url, 'scopes': approved})
    assert result.status_code == status
    assert result.json() == {'error': {'code': code}}
    assert not await b.host.database.fetch_all('SELECT * FROM mcp_oauth_credential_slots')
    assert ('GET', '/authorize') not in b.peer.requests and ('POST', '/token') not in b.peer.requests
    assert b.peer.resource.witness == []
    assert not b.runtime.has_owners


async def test_native_sdk_401_scope_expansion_requires_new_approval(oauth_runtime):
    b = oauth_runtime
    b.peer.resource.settings['oauth']['challenge_scope'] = 'read write'
    result = await b.client.post('/api/mcp/oauth/authorizations', json={
        'server_url': b.peer.selection.server_url, 'scopes': ['read']})
    assert result.status_code == 409
    assert result.json() == {'error': {'code': 'mcp_oauth_additional_scope_approval_required'}}
    assert not await b.host.database.fetch_all('SELECT * FROM mcp_oauth_credential_slots')
    assert ('GET', '/authorize') not in b.peer.requests and ('POST', '/token') not in b.peer.requests
    assert b.peer.resource.witness == []
    assert not b.runtime.has_owners


@pytest.mark.parametrize('metadata', [{'bearer_methods_supported': ['query']},
    {'dpop_bound_access_tokens_required': True}])
async def test_public_discovery_refuses_an_incompatible_oauth_token_method(oauth_runtime, metadata):
    b = oauth_runtime
    b.peer.resource.settings['oauth'].update(public_discovery=True, metadata_scopes=['read'],
        metadata_extensions=metadata)
    before = list(b.peer.requests)
    result = await b.client.post('/api/mcp/oauth/authorizations', json={
        'server_url': b.peer.selection.server_url, 'scopes': ['read']})
    assert result.status_code == 400
    assert b.peer.requests == before
    assert not await b.host.database.fetch_all('SELECT * FROM mcp_oauth_credential_slots')


async def test_public_grant_refresh_refuses_changed_token_requirements(oauth_runtime):
    b = oauth_runtime
    oauth = b.peer.resource.settings['oauth']
    oauth.update(public_discovery=True, metadata_scopes=['read'])
    name = await authorize(b)
    await connect(b, name)
    credential = b.runtime._credentials[name]
    original = credential.snapshot
    oauth['metadata_extensions'] = {'dpop_bound_access_tokens_required': True}
    result = await b.client.post('/api/mcp/oauth/connections/' + name + '/connect', json={'refresh': True})
    assert result.status_code == 503
    assert result.json()['error']['code'] == 'mcp_oauth_outcome_unknown_do_not_replay'
    assert b.peer.requests.count(('POST', '/token')) == 1
    saved = await credential.store.read(original.binding)
    assert saved.state == 'active' and saved.revision == original.revision


@pytest.mark.parametrize('endpoint', ['resource', 'issuer'])
async def test_public_discovery_refuses_mislabeled_oauth_metadata(oauth_runtime, endpoint):
    b = oauth_runtime
    b.peer.resource.settings['oauth'].update(public_discovery=True)
    if endpoint == 'resource':
        b.peer.resource.settings['oauth']['metadata_media_type'] = 'text/plain'
    else:
        b.peer.options['issuer_media_type'] = 'text/plain'
    result = await b.client.post('/api/mcp/oauth/authorizations', json={
        'server_url': b.peer.selection.server_url, 'scopes': ['read']})
    assert result.status_code == 400
    assert ('POST', '/token') not in b.peer.requests
    assert not await b.host.database.fetch_all('SELECT * FROM mcp_oauth_credential_slots')


@pytest.mark.parametrize('profile', [
    {'grant_types_supported': ['refresh_token']}, {'response_modes_supported': ['form_post']},
    {'require_pushed_authorization_requests': True}, {'require_signed_request_object': True}])
async def test_public_discovery_refuses_an_issuer_without_direct_code_consent(oauth_runtime, profile):
    b = oauth_runtime
    b.peer.resource.settings['oauth']['public_discovery'] = True
    b.peer.options['issuer_profile'] = profile
    result = await b.client.post('/api/mcp/oauth/authorizations', json={
        'server_url': b.peer.selection.server_url, 'scopes': ['read']})
    assert result.status_code == 400
    assert ('GET', '/authorize') not in b.peer.requests and ('POST', '/token') not in b.peer.requests
    assert not await b.host.database.fetch_all('SELECT * FROM mcp_oauth_credential_slots')


@pytest.mark.parametrize('malformed', [{'ambiguous': True}, {'result_type': 'input_required'},
    {'versions': ['2099-01-01']}, {'challenge': 'Bearer scope='}, {'ttl': float('-inf')},
    {'python_field_names': True}])
async def test_invalid_public_discovery_stops_before_metadata_network_io(oauth_runtime, malformed):
    b = oauth_runtime
    b.peer.resource.settings['oauth'].update(public_discovery=True, metadata_scopes=['read'],
        public_discovery_result={'versions': [LATEST_MODERN_VERSION], **malformed})
    before = len(b.peer.resource.requests)
    result = await b.client.post('/api/mcp/oauth/authorizations', json={
        'server_url': b.peer.selection.server_url, 'scopes': ['read']})
    assert result.status_code == 400
    assert [(request['method'], request['path']) for request, _ in b.peer.resource.requests[before:]] == [
        ('POST', '/mcp')]
    assert ('POST', '/token') not in b.peer.requests


async def test_catalog_quick_setup_is_available_without_starting_consent(oauth_runtime):
    b = oauth_runtime
    before = list(b.peer.requests), list(b.peer.resource.requests)
    response = await b.client.get('/api/mcp/connectors/catalog')
    assert response.status_code == 200
    assert response.json()['connect_renews_lease'] is True
    assert response.json()['live_presets'] is True
    assert response.json()['connectors'] == [b.catalog_preset]
    assert response.json()['next_cursor'] is None
    assert (await b.client.get('/api/mcp/connectors/catalog', headers={'X-API-Key': ''})).status_code in {401, 403}
    for params in ({'q': ' a '}, {'cursor': 'missing-query'}):
        assert (await b.client.get('/api/mcp/connectors/catalog', params=params)).status_code == 422
    assert (b.peer.requests, b.peer.resource.requests) == before
    assert not await b.host.database.fetch_all('SELECT * FROM mcp_oauth_credential_slots')
    await b.feature.set_config({'oauth': {'enabled': False, 'connector_presets': [b.catalog_preset]}})
    disabled = await b.client.get('/api/mcp/connectors/catalog')
    assert disabled.status_code == 404
    assert disabled.headers['cache-control'] == 'private, no-store'


async def test_foreign_core_principal_cannot_list_connect_disconnect_or_retire_owner(oauth_runtime):
    b = oauth_runtime
    name = await authorize(b)
    await connect(b, name)
    foreign = {'X-API-Key': '', 'Authorization': 'Bearer ' + _create_jwt(b.alice)}
    listed = await b.client.get('/api/mcp/oauth/connections', headers=foreign)
    assert listed.status_code == 200 and listed.json()['connections'] == []
    before = list(b.peer.resource.requests)
    response = await b.client.post('/api/mcp/oauth/connections/' + name + '/connect', headers=foreign, json={})
    assert response.status_code == 503, response.text
    response = await b.client.delete('/api/mcp/oauth/connections/' + name, headers=foreign)
    assert response.status_code == 503, response.text
    assert b.peer.resource.requests == before
    assert b.runtime._credentials[name].withdrawal_reason is None
    assert (await b.client.post('/api/owned-credential-call')).status_code == 200
    assert b.peer.resource.witness == ['owned-effect']


@pytest.mark.parametrize("tool", ["echo", "missing"])
async def test_oauth_allowlist_mounts_only_advertised_tools(oauth_runtime, tool):
    b = oauth_runtime
    url = b.peer.selection.server_url
    await b.feature.set_config({"oauth": {"enabled": True, "close_seconds": 2.0,
        "tool_allowlists": {url: [tool]}}})
    b.host, b.runtime = b.feature._oauth_host, b.feature._oauth_runtime
    name = await authorize(b)
    if tool == "echo":
        await connect(b, name)
        [native] = b.feature._remote_connections[name].tools
        assert native.name == "echo"
        assert len([owner for owner in b.agent._tool_to_feature.values() if owner == remote_owner(name)]) == 1
        effect = await b.client.post("/api/owned-credential-call")
        assert effect.status_code == 200 and b.peer.resource.witness == ["owned-effect"]
    else:
        response = await b.client.post(f"/api/mcp/oauth/connections/{name}/connect", json={"refresh": False})
        assert not response.is_success
        assert name not in b.feature._remote_connections
        assert remote_owner(name) not in b.agent._tool_to_feature.values()


async def test_authenticated_catalog_capacity_failure_retires_connection(oauth_runtime, monkeypatch):
    b = oauth_runtime
    monkeypatch.setattr(b.agent, "MAX_DIRECT_TOOLS", 1)
    name = await authorize(b)
    response = await b.client.post(f"/api/mcp/oauth/connections/{name}/connect", json={"refresh": False})
    assert not response.is_success
    assert name not in b.feature._remote_connections and name not in b.runtime._credentials
    assert remote_owner(name) not in b.agent._tool_to_feature.values()


@pytest.mark.parametrize("profile, registration", [("true", True), (None, True), (False, False)])
async def test_unsupported_issuer_response_profiles_send_no_registration(oauth_runtime, profile, registration):
    b = oauth_runtime
    b.peer.options.update(dynamic_registration=registration,
        issuer_profile={"authorization_response_iss_parameter_supported": profile})
    response = await b.client.post("/api/mcp/oauth/authorizations", json={
        "server_url": b.peer.selection.server_url, "scopes": ["read"],
    })
    assert not response.is_success
    assert ("POST", "/register") not in b.peer.requests
    assert not b.runtime._operations


@pytest.mark.parametrize("change", ["path", "issuer"])
async def test_feature_rejects_foreign_issuer_callback_before_exchange(oauth_runtime, change):
    b = oauth_runtime
    b.peer.options.update(dynamic_registration=True, issuer_redirect=True)
    response = await b.client.post("/api/mcp/oauth/authorizations", json={
        "server_url": b.peer.selection.server_url, "scopes": ["read"],
    })
    assert response.status_code == 200
    started = response.json()
    query = parse_qs(urlsplit(started["authorization_url"]).query)
    callback = await approve(b.peer, started | {"state": query["state"][0]})
    if change == "path":
        callback["issuer_callback_path"] = "/oauth/mcp/callback/" + "0" * 64
    else:
        callback["iss"] = b.peer.selection.issuer + "/other"
    [owner] = b.runtime._operations.values()
    with pytest.raises(GrantRejected, match="issuer"):
        await owner.operation.complete(callback, lambda: None)
    assert ("POST", "/token") not in b.peer.requests
    assert (await b.client.delete("/api/mcp/oauth/authorizations/" + started["operation_id"])).is_success


@pytest.mark.parametrize('withdrawal', ['reconfigured', 'unrouted'])
async def test_pending_catalog_search_cannot_return_withdrawn_host_presets(oauth_runtime, withdrawal):
    b = oauth_runtime
    wire = b.peer.wire.state
    request = asyncio.create_task(b.client.get('/api/mcp/connectors/catalog', params={'q': 'delayed'}))
    try:
        await asyncio.wait_for(wire.registry_started.wait(), 3)
        replacement = b.catalog_preset
        if withdrawal == 'reconfigured':
            replacement = {**replacement, 'scopes': ['read_other']}
            await b.feature.set_config({'oauth': {'enabled': True, 'close_seconds': 2.0,
                'connector_presets': [replacement]}})
        else:
            b.app.state.agent = None
    finally:
        wire.registry_release.set()
        result = await asyncio.wait_for(request, 3)
        b.app.state.agent = b.agent
    assert result.status_code == (404 if withdrawal == 'reconfigured' else 403)
    assert result.headers['cache-control'] == 'private, no-store'
    fresh = await b.client.get('/api/mcp/connectors/catalog', params={'q': 'owned'})
    assert fresh.status_code == 200
    assert fresh.json()['connectors'] == [replacement]


@pytest.mark.parametrize('profile', ['cimd', 'registered', 'public-discovery-registration', 'issuer-redirect'])
async def test_durable_grant_restarts_dormant_then_explicitly_refreshes_without_consent(
        oauth_runtime, monkeypatch, profile):
    b = oauth_runtime
    dynamic_registration = profile != 'cimd'
    b.peer.options['dynamic_registration'] = True
    if profile == 'issuer-redirect':
        b.peer.options['issuer_redirect'] = True
    elif dynamic_registration:
        b.peer.options['no_cimd'] = True
    if dynamic_registration:
        b.peer.resource.settings['oauth'].update(challenge_scope=None, metadata_scopes=None)
    if profile == 'public-discovery-registration':
        b.peer.resource.settings['oauth'].update(public_discovery=True,
            public_discovery_result={'versions': [LATEST_MODERN_VERSION]})
    name = await authorize(b)
    await connect(b, name)
    binding = (await b.runtime._credentials[name].store.read_tokens(b.runtime._credentials[name].snapshot)).binding
    identity = b.app.state.mcp_oauth_policy.client_id
    assert binding.registered_with == (identity if dynamic_registration else None)
    assert (binding.client_id != identity) is dynamic_registration
    shared_redirect = b.app.state.mcp_oauth_policy.redirect_uri
    if profile == 'issuer-redirect':
        assert binding.redirect_uri != shared_redirect
        assert binding.redirect_uri == b.peer.wire.state.registered_redirect_uri
        other_redirect = b.host.issuer_redirect_uri(b.peer.selection.issuer + '/foreign')
        policy = b.app.state.mcp_oauth_policy
        identity = policy.model_dump(mode='json') | {'client_document': policy.client_document()}
        assert not b.runtime._identity_matches(
            replace(binding, redirect_uri=other_redirect), identity, b.host.issuer_redirect_uri)
    else:
        assert binding.redirect_uri == shared_redirect
    await b.host.close()
    before = list(b.peer.resource.requests), list(b.peer.requests)
    forbidden_attempts = []
    def forbidden(*args, **kwargs):
        forbidden_attempts.append(True)
        raise AssertionError('Dormant OAuth restore/status must not perform DNS or decrypt')
    with monkeypatch.context() as guard:
        guard.setattr(socket, 'getaddrinfo', forbidden)
        guard.setattr(OAuthGrantStore, '_cipher', forbidden)
        await b.feature.on_agent_ready()
        assert not b.feature._remote_connections
        await b.agent._unregister_feature_runtime(b.feature, unload=False)
        await b.agent._activate_feature_runtime(b.feature)
        b.host, b.runtime = b.feature._oauth_host, b.feature._oauth_runtime
        result = await b.client.get('/api/mcp/oauth/connections')
        assert result.status_code == 200 and result.json()['connections'][0]['state'] == 'authorized'
    assert (b.peer.resource.requests, b.peer.requests) == before
    assert forbidden_attempts == []
    await connect(b, name, refresh=True)
    assert b.peer.requests.count(('POST', '/register')) == int(dynamic_registration)
    assert b.peer.requests.count(('GET', '/authorize')) == 1
    assert b.peer.requests.count(('POST', '/token')) == 2
    result = await b.client.post('/api/owned-credential-call')
    assert result.status_code == 200 and b.peer.resource.witness == ['owned-effect'], result.text


@pytest.mark.parametrize('changed, omitted', [
    ({'redirect_uris': ['https://other.example/callback']}, ()),
    ({'token_endpoint_auth_method': 'client_secret_post', 'client_secret': 'owned-secret'}, ()),
    ({'scope': 'read write'}, ()),
    ({}, ('grant_types',)),
    ({}, ('token_endpoint_auth_method',)),
    ({'response_types': ['token']}, ()),
    ({'application_type': 'native'}, ()),
])
async def test_dynamic_registration_refuses_changed_client_receipt_before_consent(oauth_runtime, changed, omitted):
    b = oauth_runtime
    b.peer.options.update(dynamic_registration=True, no_cimd=True,
        registration_receipt_fields=changed, omitted_registration_fields=omitted)
    result = await b.client.post('/api/mcp/oauth/authorizations', json={
        'server_url': b.peer.selection.server_url, 'scopes': ['read']})
    assert result.status_code == 400
    assert 'authorization_url' not in result.json()
    assert b.peer.requests.count(('POST', '/register')) == 1
    assert not any(path in {'/authorize', '/token'} for _, path in b.peer.requests)
    assert not (await b.client.get('/api/mcp/oauth/connections')).json()['connections']


async def test_active_grant_refuses_replacement_before_dynamic_registration(oauth_runtime):
    b = oauth_runtime
    name = await authorize(b)
    before = list(b.peer.requests)
    b.peer.options.update(dynamic_registration=True, no_cimd=True)
    result = await b.client.post('/api/mcp/oauth/authorizations', json={
        'server_url': b.peer.selection.server_url, 'scopes': ['read']})
    assert result.status_code == 400 and 'authorization_url' not in result.json()
    assert ('POST', '/register') not in b.peer.requests[len(before):]
    rows = (await b.client.get('/api/mcp/oauth/connections')).json()['connections']
    assert [(row['connection_id'], row['state']) for row in rows] == [(name, 'authorized')]


@pytest.mark.parametrize('challenge, published', [('read write', None), (None, ['read', 'write'])])
async def test_dynamic_registration_refuses_excess_scope_before_registration(oauth_runtime, challenge, published):
    b = oauth_runtime
    b.peer.options.update(dynamic_registration=True, no_cimd=True)
    b.peer.resource.settings['oauth'].update(challenge_scope=challenge, metadata_scopes=published)
    result = await b.client.post('/api/mcp/oauth/authorizations', json={
        'server_url': b.peer.selection.server_url, 'scopes': ['read']})
    assert result.status_code == 409
    assert result.json()['error']['code'] == 'mcp_oauth_additional_scope_approval_required'
    assert not any(path in {'/register', '/authorize', '/token'} for _, path in b.peer.requests)


@pytest.mark.parametrize('endpoint', ['resource-origin', 'query'])
async def test_dynamic_registration_refuses_unverified_endpoint_before_network_io(oauth_runtime, endpoint):
    b = oauth_runtime
    bad_url = (b.peer.selection.server_url + '/register' if endpoint == 'resource-origin'
               else b.peer.selection.issuer + '/register?selector=other')
    b.peer.options.update(dynamic_registration=True, no_cimd=True, issuer_profile={'registration_endpoint': bad_url})
    result = await b.client.post('/api/mcp/oauth/authorizations', json={
        'server_url': b.peer.selection.server_url, 'scopes': ['read']})
    assert result.status_code == 400 and 'authorization_url' not in result.json()
    assert not any(path in {'/register', '/authorize', '/token'} for _, path in b.peer.requests)
    assert not any(scope['path'].endswith('/register') for scope, _ in b.peer.resource.requests)


async def test_local_disconnect_deletes_tokens_and_enablement_without_remote_revocation_claim(oauth_runtime):
    b = oauth_runtime
    name = await authorize(b)
    await connect(b, name)
    result = await b.client.delete('/api/mcp/oauth/connections/' + name)
    assert result.status_code == 200, result.text
    assert result.json() == {'local_tokens_deleted': True, 'remote_revocation': 'not_attempted'}
    assert await b.feature._read_server_delta(name) is None
    assert name not in b.feature._remote_connections
    assert b.handle not in b.agent._direct_tools
    rows = (await b.client.get('/api/mcp/oauth/connections')).json()['connections']
    assert rows[0]['state'] == 'revoked' and rows[0]['connected'] is False
    row = await b.host.database.fetch_one('SELECT ciphertext FROM mcp_oauth_credential_slots')
    assert row[0] is None


async def test_generic_mcp_unload_cannot_bypass_original_oauth_owner(oauth_runtime):
    b = oauth_runtime
    name = await authorize(b)
    await connect(b, name)
    result = await b.feature.unload_tool(name)
    assert result.status.value == 'error'
    assert 'authenticated MCP connection panel' in result.error
    assert name in b.feature._remote_connections
    assert await b.feature._read_server_delta(name) is not None
    assert (await b.client.post('/api/owned-credential-call')).status_code == 200
    assert b.peer.resource.witness == ['owned-effect']


async def test_disconnect_reports_unacknowledged_saved_enablement(oauth_runtime):
    b = oauth_runtime
    name = await authorize(b)
    await connect(b, name)
    await b.host.database.execute_script('''
        CREATE TRIGGER refuse_mcp_oauth_delete BEFORE DELETE ON feature_enablement
        BEGIN SELECT RAISE(IGNORE); END;
    ''')
    result = await b.client.delete('/api/mcp/oauth/connections/' + name)
    assert result.status_code == 503, result.text
    assert result.json()['error']['code'] == 'mcp_oauth_outcome_unknown_do_not_replay'
    assert await b.feature._read_server_delta(name) is not None
    assert name not in b.feature._remote_connections
    assert b.handle not in b.agent._direct_tools
    row = await b.host.database.fetch_one('SELECT ciphertext FROM mcp_oauth_credential_slots')
    assert row[0] is None



async def test_changing_oauth_configuration_recreates_both_shared_generation_hosts(oauth_runtime):
    b = oauth_runtime
    original = b.feature._oauth_host
    settings = await b.feature.get_config()
    settings['apps']['max_views'] = 16
    await b.feature.set_config(settings)
    assert original.retired
    assert b.feature._oauth_host is not original and not b.feature._oauth_maintenance.done()
    result = await b.client.get('/api/mcp/oauth/connections')
    assert result.status_code == 200, result.text


async def test_invalid_oauth_settings_cannot_retire_a_current_original_host(oauth_runtime):
    b = oauth_runtime
    original = b.feature._oauth_host
    with pytest.raises(ValidationError):
        await b.feature.set_config({'oauth': {'enabled': True, 'close_seconds': -1}})
    assert b.feature._oauth_host is original and not original.retired


@pytest.mark.parametrize('dynamic_registration', [False, True], ids=['cimd', 'registered'])
async def test_changed_native_client_identity_requires_consent_before_any_restored_credential_use(
    oauth_runtime, monkeypatch, dynamic_registration,
):
    b = oauth_runtime
    if dynamic_registration:
        b.peer.options.update(dynamic_registration=True, no_cimd=True)
    name = await authorize(b)
    await connect(b, name)
    await b.agent._unregister_feature_runtime(b.feature, unload=False)
    before = list(b.peer.resource.requests), list(b.peer.requests)
    b.app.state.mcp_oauth_policy = MCPOAuthHostPolicy(console_origin='https://changed-console.example',
        network_seconds=2.0, operation_seconds=10.0)
    forbidden_attempts = []

    def forbidden(*args, **kwargs):
        forbidden_attempts.append(True)
        raise AssertionError('A changed OAuth client identity must not resolve or decrypt the old grant')

    with monkeypatch.context() as guard:
        guard.setattr(socket, 'getaddrinfo', forbidden)
        guard.setattr(OAuthGrantStore, '_cipher', forbidden)
        await b.agent._activate_feature_runtime(b.feature)
        b.host, b.runtime = b.feature._oauth_host, b.feature._oauth_runtime
        rows = (await b.client.get('/api/mcp/oauth/connections')).json()['connections']
        assert rows[0]['state'] == 'reauthorization_required' and rows[0]['connected'] is False
        response = await b.client.post('/api/mcp/oauth/connections/' + name + '/connect', json={'refresh': True})
        assert response.status_code == 503, response.text
    assert (b.peer.resource.requests, b.peer.requests) == before
    assert forbidden_attempts == []
    assert not b.feature._remote_connections
    assert b.handle not in b.agent._direct_tools


async def test_enabled_apps_and_oauth_share_configuration_and_soft_reactivation_generation(
    oauth_runtime, apps_sandbox_url, apps_host_origin,
):
    b = oauth_runtime
    await b.feature.set_config({'apps': {'enabled': True,
        'host': {'sandbox_url': apps_sandbox_url, 'host_origin': apps_host_origin}}})
    original = b.feature._apps_host, b.feature._oauth_host
    tasks = b.feature._apps_maintenance, b.feature._oauth_maintenance
    generation = b.feature._lifecycle_generation
    configuration = await b.feature.get_config()
    configuration['oauth']['max_connections'] += 1
    await b.feature.set_config(configuration)
    assert all(host.retired for host in original) and all(task.done() for task in tasks)
    assert b.feature._lifecycle_generation == generation + 1
    assert b.feature._apps_host is not original[0] and b.feature._oauth_host is not original[1]
    assert not b.feature._apps_maintenance.done() and not b.feature._oauth_maintenance.done()
    current = b.feature._apps_host, b.feature._oauth_host
    await b.agent._unregister_feature_runtime(b.feature, unload=False)
    assert all(host.retired for host in current)
    await b.agent._activate_feature_runtime(b.feature)
    assert b.feature._apps_host is not current[0] and b.feature._oauth_host is not current[1]
    assert (await b.feature.get_config()) == configuration
    assert not b.feature._apps_maintenance.done() and not b.feature._oauth_maintenance.done()
    assert (await b.client.get('/api/mcp/oauth/connections')).status_code == 200


async def test_local_disconnect_and_actual_maintenance_tick_join_one_original_connection(
    oauth_runtime, monkeypatch,
):
    b = oauth_runtime
    await b.feature.set_config({'oauth': {'enabled': True, 'close_seconds': 2.0,
        'maintenance_seconds': 0.01}})
    b.host, b.runtime = b.feature._oauth_host, b.feature._oauth_runtime
    name = await authorize(b)
    await connect(b, name)
    maintenance = b.feature._oauth_maintenance
    connection = b.feature._remote_connections[name].connection
    credential = b.runtime._credentials[name]
    original_close, original_retire = connection.close, b.runtime._retire_idle_connection
    entered, observed_tick, release = asyncio.Event(), asyncio.Event(), asyncio.Event()
    closes = []

    async def close_original():
        closes.append(asyncio.current_task())
        # Exercise the already-in-progress tick that the former observer missed.
        await observed_tick.wait()
        entered.set()
        await release.wait()
        await original_close()

    async def retire_original(retiring_name, retiring_credential):
        # A tick can already be in progress before close enters its barrier.
        # Observe the original retirement attempt rather than the next tick.
        if (retiring_name == name and retiring_credential is credential
                and asyncio.current_task() is maintenance):
            observed_tick.set()
        await original_retire(retiring_name, retiring_credential)

    monkeypatch.setattr(connection, 'close', close_original)
    monkeypatch.setattr(b.runtime, '_retire_idle_connection', retire_original)
    disconnect = asyncio.create_task(b.client.delete('/api/mcp/oauth/connections/' + name))
    try:
        await asyncio.wait_for(entered.wait(), 2)
        await asyncio.wait_for(observed_tick.wait(), 2)
        await asyncio.sleep(0)
        release.set()
        response = await asyncio.wait_for(disconnect, 5)
        await asyncio.sleep(0.03)
        assert response.status_code == 200, response.text
        assert len(closes) == 1
        assert not maintenance.done() and not b.host.retired
        assert not b.runtime.has_owners and not b.feature._remote_connections
        assert (await b.client.get('/api/mcp/oauth/connections')).status_code == 200
    finally:
        release.set()
        await asyncio.gather(disconnect, return_exceptions=True)
        failure = maintenance.exception() if maintenance.done() and not maintenance.cancelled() else None
        try:
            await b.feature._close_oauth()
        except KeyError as error:
            # Preserve a clean fixture after reproducing this exact original
            # maintenance failure; the assertions above must still fail.
            assert error is failure


async def test_failed_native_exchange_retires_its_physical_owner_before_reconfiguration(oauth_runtime):
    b = oauth_runtime
    b.peer.options['token_error_status'] = 503
    result = await complete_authorization(b)
    assert result.status_code == 503, result.text
    assert b.peer.requests.count(('POST', '/token')) == 1
    assert not b.runtime.has_owners
    assert (await b.host.database.fetch_one('SELECT state FROM mcp_oauth_credential_slots'))[0] == 'exchanging'
    original = b.host
    await b.feature.set_config({'oauth': {'enabled': False}})
    assert original.retired and b.feature._oauth_host is None
    assert not b.peer.resource.witness


async def test_stale_maintenance_snapshot_cannot_retire_a_reconnected_native_owner(oauth_runtime, monkeypatch):
    b = oauth_runtime
    await b.feature.set_config({'oauth': {'enabled': True, 'close_seconds': 2.0,
        'maintenance_seconds': 60.0}})
    b.host, b.runtime = b.feature._oauth_host, b.feature._oauth_runtime
    first = await authorize(b)
    await connect(b, first)
    foreign = {'X-API-Key': '', 'Authorization': 'Bearer ' + _create_jwt(b.alice)}
    second = await authorize(b, headers=foreign)
    await connect(b, second, headers=foreign)
    old = b.runtime._credentials[second]
    original_close = b.feature._remote_connections[first].connection.close
    entered, release = asyncio.Event(), asyncio.Event()

    async def close_original():
        entered.set()
        await release.wait()
        await original_close()

    monkeypatch.setattr(b.feature._remote_connections[first].connection, 'close', close_original)
    b.runtime._credentials[first].withdraw('reauthorization_required')
    old.withdraw('reauthorization_required')
    retiring = asyncio.create_task(b.runtime.maintain())
    try:
        await asyncio.wait_for(entered.wait(), 2)
        await connect(b, second, headers=foreign)
        current = b.feature._remote_connections[second]
        credential = b.runtime._credentials[second]
        assert credential is not old
        release.set()
        await asyncio.wait_for(retiring, 5)
        assert b.feature._remote_connections[second] is current
        assert current.connection.is_connected and not credential.retired
        assert b.runtime._credentials[second] is credential
        assert (await b.client.post('/api/owned-credential-call', headers=foreign)).status_code == 200
        assert b.callers[-1].identity == b.alice
        assert b.peer.resource.witness == ['owned-effect']
        assert b.peer.requests.count(('GET', '/authorize')) == 2
        assert b.peer.requests.count(('POST', '/token')) == 2
    finally:
        release.set()
        await asyncio.gather(retiring, return_exceptions=True)


async def test_soft_deactivation_joins_a_cancelled_native_maintenance_retirement(oauth_runtime, monkeypatch):
    b = oauth_runtime
    await b.feature.set_config({'oauth': {'enabled': True, 'close_seconds': 2.0,
        'maintenance_seconds': 0.01}})
    b.host, b.runtime = b.feature._oauth_host, b.feature._oauth_runtime
    name = await authorize(b)
    await connect(b, name)
    old_host, maintenance = b.host, b.feature._oauth_maintenance
    connection = b.feature._remote_connections[name].connection
    original_close = connection.close
    entered, release = asyncio.Event(), asyncio.Event()

    async def close_original():
        entered.set()
        await release.wait()
        await original_close()

    monkeypatch.setattr(connection, 'close', close_original)
    old_host.withdraw()
    closing = None
    try:
        await asyncio.wait_for(entered.wait(), 2)
        closing = asyncio.create_task(b.agent._unregister_feature_runtime(b.feature, unload=False))
        await asyncio.sleep(0)
        release.set()
        await asyncio.wait_for(closing, 5)
        assert maintenance.done() and old_host.retired
        assert not connection.is_connected and not b.feature._remote_connections
        await b.agent._activate_feature_runtime(b.feature)
        assert b.feature._oauth_host is not old_host
        assert not b.feature._oauth_host.retired and not b.feature._oauth_maintenance.done()
        assert not b.feature._remote_connections
        assert (await b.client.get('/api/mcp/oauth/connections')).status_code == 200
    finally:
        release.set()
        if closing is not None:
            await asyncio.gather(closing, return_exceptions=True)


async def test_shutdown_cannot_hold_the_feature_gate_over_an_admitted_native_connect(oauth_runtime, monkeypatch):
    import kestrel_feature_mcp.feature as feature_module

    b = oauth_runtime
    name = await authorize(b)
    old_host = b.host
    resolved, release = asyncio.Event(), asyncio.Event()
    original_resolver = feature_module.assert_safe_url

    async def resolve_original(*args, **kwargs):
        endpoint = await original_resolver(*args, **kwargs)
        resolved.set()
        await release.wait()
        return endpoint

    monkeypatch.setattr(feature_module, 'assert_safe_url', resolve_original)
    before = list(b.peer.resource.requests)
    connecting = asyncio.create_task(b.client.post('/api/mcp/oauth/connections/' + name + '/connect', json={}))
    closing = None
    try:
        await asyncio.wait_for(resolved.wait(), 2)
        closing = asyncio.create_task(b.agent._unregister_feature_runtime(b.feature, unload=False))
        async with asyncio.timeout(2):
            while not b.feature._closing or not b.feature._lifecycle_transition.locked():
                await asyncio.sleep(0)
        release.set()
        _, pending = await asyncio.wait({connecting, closing}, timeout=3)
        assert not pending, 'Shutdown and the admitted connection must settle without cancelling either observer'
        closing.result()
        if connecting.exception() is not None:
            assert isinstance(connecting.exception(), HostCapabilityAccessDenied)
        else:
            assert connecting.result().status_code in {403, 503}
        assert old_host.retired and not b.feature._remote_connections
        assert b.peer.resource.requests == before
    finally:
        release.set()
        if not connecting.done():
            connecting.cancel()
        await asyncio.gather(connecting, return_exceptions=True)
        if closing is not None:
            await asyncio.gather(closing, return_exceptions=True)


async def test_physically_retired_metadata_does_not_consume_a_native_connection_slot(oauth_runtime):
    b = oauth_runtime
    await b.feature.set_config({'oauth': {'enabled': True, 'close_seconds': 2.0,
        'maintenance_seconds': 60.0, 'max_connections': 1, 'max_connections_per_principal': 1}})
    b.host, b.runtime = b.feature._oauth_host, b.feature._oauth_runtime
    first = await authorize(b)
    await connect(b, first)
    original = b.runtime._credentials[first]
    original.withdraw('reauthorization_required')
    await b.runtime.maintain()
    assert original.retired and not b.runtime.has_owners
    assert first not in b.feature._remote_connections
    foreign = {'X-API-Key': '', 'Authorization': 'Bearer ' + _create_jwt(b.alice)}
    second = await authorize(b, headers=foreign)
    await connect(b, second, headers=foreign)
    assert b.feature._remote_connections[second].connection.is_connected
    assert (await b.client.post('/api/owned-credential-call', headers=foreign)).status_code == 200
    assert b.callers[-1].identity == b.alice and b.peer.resource.witness == ['owned-effect']


async def test_unacknowledged_native_close_keeps_custody_and_capacity_until_original_retry(oauth_runtime, monkeypatch):
    b = oauth_runtime
    await b.feature.set_config({'oauth': {'enabled': True, 'close_seconds': 2.0,
        'maintenance_seconds': 60.0, 'max_connections': 1, 'max_connections_per_principal': 1}})
    b.host, b.runtime = b.feature._oauth_host, b.feature._oauth_runtime
    first = await authorize(b)
    await connect(b, first)
    record = b.feature._remote_connections[first]
    credential = b.runtime._credentials[first]
    original_close = record.connection.close

    async def lost_acknowledgement():
        await original_close()
        raise TimeoutError('Original physical close acknowledgement was lost')

    credential.withdraw('reauthorization_required')
    with monkeypatch.context() as control:
        control.setattr(record.connection, 'close', lost_acknowledgement)
        with pytest.raises(TimeoutError, match='acknowledgement'):
            await b.runtime.maintain()
        assert credential.retired and b.runtime.has_owners
        assert b.feature._remote_connections[first] is record
        foreign = {'X-API-Key': '', 'Authorization': 'Bearer ' + _create_jwt(b.alice)}
        second = await authorize(b, headers=foreign)
        before = list(b.peer.resource.requests)
        result = await b.client.post('/api/mcp/oauth/connections/' + second + '/connect', json={}, headers=foreign)
        assert result.status_code == 503 and b.peer.resource.requests == before
    await b.runtime.maintain()
    assert first not in b.feature._remote_connections and not b.runtime.has_owners
    await connect(b, second, headers=foreign)
    assert b.feature._remote_connections[second].connection.is_connected


@pytest.mark.parametrize('status', [401, 403])
async def test_recent_resource_rejection_survives_original_close_without_retaining_capacity(
    oauth_runtime, status,
):
    b = oauth_runtime
    await b.feature.set_config({'oauth': {'enabled': True, 'close_seconds': 2.0, 'maintenance_seconds': 60.0}})
    b.host, b.runtime = b.feature._oauth_host, b.feature._oauth_runtime
    name = await authorize(b)
    await connect(b, name)
    credential = b.runtime._credentials[name]
    b.peer.resource.settings['http_status'] = status
    failed = await b.client.post('/api/owned-credential-call')
    assert failed.status_code == 502 and failed.json()['error']['code'] == 'tool_effect_outcome_unconfirmed'
    assert await b.agent.tool_effect_store.database.fetchone(
        'SELECT state FROM tool_effect_claims') == ('UNCONFIRMED',)
    assert credential.withdrawal_reason == 'resource_rejected'
    assert b.peer.resource.witness == []
    await b.runtime.maintain()
    assert not b.runtime.has_owners and not b.feature._remote_connections
    rows = (await b.client.get('/api/mcp/oauth/connections')).json()['connections']
    assert rows[0]['state'] == 'resource_rejected' and not rows[0]['connected']
    foreign = {'X-API-Key': '', 'Authorization': 'Bearer ' + _create_jwt(b.alice)}
    assert (await b.client.get('/api/mcp/oauth/connections', headers=foreign)).json()['connections'] == []
    assert (await b.client.delete('/api/mcp/oauth/connections/' + name, headers=foreign)).status_code == 503
    rows = (await b.client.get('/api/mcp/oauth/connections')).json()['connections']
    assert rows[0]['state'] == 'resource_rejected'
    b.peer.resource.settings['http_status'] = None
    await connect(b, name, refresh=True)
    assert not b.runtime._resource_rejections
    assert b.peer.requests.count(('POST', '/token')) == 2
    assert (await b.client.post('/api/owned-credential-call')).status_code == 200
    assert b.peer.resource.witness == ['owned-effect']
    await b.client.delete('/api/mcp/oauth/connections/' + name)
    assert not b.runtime._resource_rejections and not b.runtime.has_owners


async def test_recent_rejection_history_is_bounded_and_excluded_from_connection_capacity(oauth_runtime):
    b = oauth_runtime
    await b.feature.set_config({'oauth': {'enabled': True, 'close_seconds': 2.0, 'maintenance_seconds': 60.0,
        'max_status_entries': 1, 'max_connections': 1, 'max_connections_per_principal': 1}})
    b.host, b.runtime = b.feature._oauth_host, b.feature._oauth_runtime
    foreign = {'X-API-Key': '', 'Authorization': 'Bearer ' + _create_jwt(b.alice)}
    names = []
    for headers in [None, foreign]:
        b.peer.resource.settings['http_status'] = None
        name = await authorize(b, headers=headers)
        names.append(name)
        await connect(b, name, headers=headers)
        b.peer.resource.settings['http_status'] = 401
        failed = await b.client.post('/api/owned-credential-call', headers=headers)
        assert failed.status_code == 502 and failed.json()['error']['code'] == 'tool_effect_outcome_unconfirmed'
        await b.runtime.maintain()
        assert not b.runtime.has_owners and not b.feature._remote_connections
        assert len(b.runtime._resource_rejections) == 1
    assert list(b.runtime._resource_rejections) == [names[-1]]
    assert (await b.client.get('/api/mcp/oauth/connections', headers=foreign)).json()['connections'][0]['state'] == 'resource_rejected'
    assert (await b.client.get('/api/mcp/oauth/connections')).json()['connections'][0]['state'] == 'authorized'
    assert b.peer.resource.witness == []
    await b.client.delete('/api/mcp/oauth/connections/' + names[-1], headers=foreign)
    assert not b.runtime._resource_rejections


async def test_resource_rejection_projection_defers_to_durable_state_and_revision(oauth_runtime):
    b = oauth_runtime
    await b.feature.set_config({'oauth': {'enabled': True, 'close_seconds': 2.0, 'maintenance_seconds': 60.0}})
    b.host, b.runtime = b.feature._oauth_host, b.feature._oauth_runtime
    name = await authorize(b)
    await connect(b, name)
    credential = b.runtime._credentials[name]
    snapshot = credential.snapshot
    b.peer.resource.settings['http_status'] = 401
    failed = await b.client.post('/api/owned-credential-call')
    assert failed.status_code == 502 and failed.json()['error']['code'] == 'tool_effect_outcome_unconfirmed'
    await b.runtime.maintain()
    assert (await b.client.get('/api/mcp/oauth/connections')).json()['connections'][0]['state'] == 'resource_rejected'
    # Pure metadata projections: a diagnostic grants no authority and cannot
    # override a different committed revision or an unknown durable outcome.
    replacement = replace(snapshot, revision='different-committed-grant-revision')
    assert b.runtime._status(replacement, credential.budgets)['state'] == 'authorized'
    for state, expected in [('exchanging', 'outcome_unknown'), ('refreshing', 'refresh_unknown'),
            ('revoked', 'revoked')]:
        metadata = replace(snapshot, state=state, reason='local' if state == 'revoked' else None)
        assert b.runtime._status(metadata, credential.budgets)['state'] == expected
    assert b.peer.resource.witness == [] and not b.runtime.has_owners


@pytest.mark.parametrize('changed', ['revision', 'binding', 'generation', 'legacy'])
async def test_status_tracks_original_authorization_across_token_revisions(oauth_runtime, changed):
    b = oauth_runtime
    name = await authorize(b)
    await connect(b, name)
    credential = b.runtime._credentials[name]
    snapshot = credential.snapshot
    # Status is metadata only. A new binding or authorization is a different
    # owner, even if its revision was identical. Legacy rows have no owner ID.
    metadata = {
        'revision': replace(snapshot, revision='different-committed-revision'),
        'binding': replace(snapshot, binding=replace(snapshot.binding, scopes=frozenset({'read', 'write'}))),
        'generation': replace(snapshot, generation='a' * 64),
        'legacy': replace(snapshot, generation=None),
    }[changed]
    status = b.runtime._status(metadata, credential.budgets)
    assert status['connected'] is (changed == 'revision')
    assert status['state'] == ('connected' if changed == 'revision' else 'authorized')
    assert credential.snapshot is snapshot
    assert b.peer.resource.witness == []


@pytest.mark.parametrize('loss', ['lease', 'expiry'])
async def test_real_core_authority_loss_after_a_continuation_never_refreshes_or_sends_again(oauth_runtime, monkeypatch, loss):
    from mcp import types
    import json

    b = oauth_runtime
    name = await authorize(b)
    await connect(b, name)
    credential = b.runtime._credentials[name]
    import kestrel_feature_mcp.oauth_credentials as native_credentials
    original_clock = native_credentials.time
    rounds = []

    async def defer(ctx, call_next):
        if ctx.method != 'tools/call':
            return await call_next(ctx)
        rounds.append(ctx.params.get('requestState'))
        b.peer.resource.witness.append('effect-before-continuation')
        if len(rounds) == 2:
            if loss == 'lease':
                credential.lease.revoke()
            else:
                import kestrel_feature_mcp.oauth_credentials as native_credentials
                from types import SimpleNamespace
                monkeypatch.setattr(native_credentials, 'time', SimpleNamespace(time=lambda: float('inf')))
        return types.InputRequiredResult(request_state='opaque-pending-operation')

    b.peer.resource.mcp.middleware.append(defer)
    result = await b.client.post('/api/owned-credential-call')
    assert result.status_code == 502, result.text
    assert len(rounds) == 2
    assert b.peer.resource.witness == ['effect-before-continuation'] * 2
    assert result.json()['error']['code'] == 'tool_effect_outcome_unconfirmed'
    assert await b.agent.tool_effect_store.database.fetchone(
        'SELECT state FROM tool_effect_claims') == ('UNCONFIRMED',)
    calls = [json.loads(body) for _, body in b.peer.resource.requests if body
        and json.loads(body).get('method') == 'tools/call']
    assert len(calls) == 2 and len({c['id'] for c in calls}) == 2
    assert b.peer.requests.count(('POST', '/token')) == 1
    # The original uncertainty reaches HTTP without becoming a model result.
    # Its UNCONFIRMED claim and one required error audit both survive delivery.
    rows = await b.host.database.fetch_all(
        'SELECT result_status, error_class FROM a2a_tool_dispatches')
    assert [tuple(row) for row in rows] == [('error', 'ResourceOutcomeUnknown')]
    snapshot = await credential.store.read_slot(credential.principal_id, name)
    assert snapshot.state == 'active'
    if loss == 'expiry':
        monkeypatch.setattr(native_credentials, 'time', original_clock)
        await connect(b, name, refresh=True)
        assert b.peer.requests.count(('POST', '/token')) == 2


@pytest.mark.parametrize('claim', ['missing', False, 1, 'yes'])
@pytest.mark.parametrize('contract,description', [
    ('supports_unconfirmed_tool_outcomes', 'unconfirmed tool outcomes'),
    ('supports_durable_tool_effects', 'durable tool-effect journal'),
])
async def test_unsupported_native_host_cannot_enable_oauth_or_start_consent(
    credential_boundary, monkeypatch, claim, contract, description,
):
    from kestrel_sovereign.agent.orchestrator_engine import OrchestratorEngineMixin
    from kestrel_feature_mcp.feature import MCPHostCapabilityError

    b = credential_boundary
    if claim == 'missing':
        monkeypatch.delattr(OrchestratorEngineMixin, contract, raising=False)
    else:
        setattr(b.agent, contract, claim)
    before = await b.feature.get_config()
    with pytest.raises(MCPHostCapabilityError, match=description):
        await b.feature.set_config({'oauth': {'enabled': True, 'close_seconds': 2.0}})
    assert await b.feature.get_config() == before
    assert b.feature._oauth_host is b.feature._oauth_runtime is None
    assert not b.peer.requests and not b.peer.resource.requests and not b.peer.resource.witness
    assert not b.feature._remote_connections


async def test_core_without_dynamic_registration_contract_cannot_enable_oauth(
    oauth_runtime, monkeypatch,
):
    from kestrel_feature_mcp import host_configuration

    b = oauth_runtime
    await b.feature.set_config({'oauth': {'enabled': False}})
    monkeypatch.setattr(host_configuration, 'version', lambda package: '0.66.18')
    before = await b.feature.get_config()
    with pytest.raises(TypeError, match='MCP OAuth requires Core 0.66.19 or newer'):
        await b.feature.set_config({'oauth': {'enabled': True}})
    assert await b.feature.get_config() == before
    assert b.feature._oauth_host is b.feature._oauth_runtime is None
    assert not b.peer.requests and not b.peer.resource.requests


async def test_unsupported_core_cannot_restore_an_enabled_oauth_host(oauth_runtime, monkeypatch):
    from kestrel_feature_mcp import host_configuration

    b = oauth_runtime
    configuration = await b.feature.get_config()
    assert configuration['oauth']['enabled']
    await b.feature._close_oauth()
    monkeypatch.setattr(host_configuration, 'version', lambda package: '0.66.18')
    with pytest.raises(TypeError, match='MCP OAuth requires Core 0.66.19 or newer'):
        await b.feature.initialize()
    assert await b.feature.get_config() == configuration
    assert b.feature._oauth_host is b.feature._oauth_runtime is b.feature._oauth_maintenance is None
    assert not b.runtime.has_owners and not b.peer.requests and not b.peer.resource.requests


async def test_native_host_reinitialization_requires_the_outcome_contract(oauth_runtime):
    from kestrel_feature_mcp.feature import MCPHostCapabilityError

    b = oauth_runtime
    original = b.feature._oauth_host, b.feature._oauth_runtime, b.feature._oauth_maintenance
    config = await b.feature.get_config()
    b.agent.supports_unconfirmed_tool_outcomes = False
    with pytest.raises(MCPHostCapabilityError, match='unconfirmed tool outcomes'):
        await b.feature.initialize()
    assert (b.feature._oauth_host, b.feature._oauth_runtime, b.feature._oauth_maintenance) == original
    assert await b.feature.get_config() == config
    assert not b.peer.requests and not b.peer.resource.requests and not b.peer.resource.witness


async def permission_mount(b, producer, monkeypatch):
    """Keep Core/SDK/TLS real; substitute only the Docker process/catalog."""
    if producer == 'remote':
        name = await authorize(b)
        await connect(b, name)
        return remote_owner(name)

    from types import SimpleNamespace
    from kestrel_feature_mcp.manager import MCPGatewayManager
    from kestrel_sdk.security.outbound import assert_safe_url

    endpoint = await assert_safe_url(b.peer.selection.server_url, allowed_schemes=('https',))
    managers = []

    async def start(servers):
        assert servers == ['owned-peer']
        return 'native-fixture-access'

    async def stop():
        return None

    async def known_catalog(servers):
        assert servers == ['owned-peer']
        return None

    def manager_factory(**kwargs):
        manager = MCPGatewayManager(**kwargs)
        manager.gateway = SimpleNamespace(endpoint_url=endpoint,
            is_running=True, start=start, stop=stop, validate_servers=known_catalog)
        managers.append(manager)
        return manager

    monkeypatch.setattr('kestrel_feature_mcp.feature.check_docker_mcp_available', lambda: True)
    monkeypatch.setattr('kestrel_feature_mcp.manager.MCPGatewayManager', manager_factory)
    b.feature._reject_unknown_servers = known_catalog
    result = await b.feature.gateway_start('owned-peer')
    assert result.status.value == 'ok', result.error
    assert len(managers) == 1 and managers[0].connection.is_connected
    b.handle = next(name for name, owner in b.agent._tool_to_feature.items()
        if owner == 'mcp:gateway' and name.endswith('__echo'))
    return 'mcp:gateway'


@pytest.mark.parametrize('producer', ['remote', 'gateway'])
@pytest.mark.parametrize('lane', ['chat', 'inline'])
async def test_native_model_permission_deny_has_no_wire_effect_or_credential_refresh(oauth_runtime, lane, producer, monkeypatch):
    import json

    b = oauth_runtime
    owner = await permission_mount(b, producer, monkeypatch)
    await b.permissions.set_permission(owner, b.handle, PermissionLevel.DENY)
    tokens_before = b.peer.requests.count(('POST', '/token'))
    result = await b.client.post('/api/owned-credential-call', params={'mode': lane})
    assert result.status_code == 200, result.text
    assert result.json()['success'] is False
    assert not b.peer.resource.witness
    assert not [json.loads(body) for _, body in b.peer.resource.requests if body
        and json.loads(body).get('method') == 'tools/call']
    assert b.peer.requests.count(('POST', '/token')) == tokens_before
    decisions = [row['decision'] for row in await b.permissions.get_audit_log()
        if row['feature'] == owner and row['tool'] == b.handle]
    assert decisions == ['auto_denied']
    rows = await b.host.database.fetch_all('SELECT result_status FROM a2a_tool_dispatches')
    assert len(rows) == 1 and rows[0][0] == 'policy_denied'


@pytest.mark.parametrize('producer', ['remote', 'gateway'])
@pytest.mark.parametrize('lane', ['chat', 'inline'])
async def test_native_model_one_shot_approval_race_cannot_authorize_the_next_call(oauth_runtime, lane, producer, monkeypatch):
    import json

    b = oauth_runtime
    owner = await permission_mount(b, producer, monkeypatch)
    await b.permissions.set_permission(owner, b.handle, PermissionLevel.ASK)
    calls = []
    try:
        first = asyncio.create_task(b.client.post('/api/owned-credential-call', params={'mode': lane}))
        calls.append(first)
        request = await asyncio.wait_for(b.approval_requests.get(), 5)
        assert (request.feature_name, request.tool_name) == (owner, b.handle)
        assert request.tool_args == {'text': 'owned-effect'}
        assert not first.done() and not b.peer.resource.witness
        assert not [json.loads(body) for _, body in b.peer.resource.requests if body
            and json.loads(body).get('method') == 'tools/call']
        accepted = await asyncio.gather(
            b.approvals.submit_decision(request.id, True, scope='once', operator_caller=CallerContext.sovereign()),
            b.approvals.submit_decision(request.id, True, scope='once', operator_caller=CallerContext.sovereign()),
        )
        assert sorted(decision.in_memory for decision in accepted) == [False, True]
        assert all(decision.persisted and not decision.awaiter_gone
            for decision in accepted if decision.in_memory)
        result = await asyncio.wait_for(first, 5)
        assert result.status_code == 200, result.text
        assert b.peer.resource.witness == ['owned-effect']
        assert not await b.approvals.submit_decision(request.id, True, scope='once', operator_caller=CallerContext.sovereign())
        second = asyncio.create_task(b.client.post('/api/owned-credential-call', params={'mode': lane}))
        calls.append(second)
        following = await asyncio.wait_for(b.approval_requests.get(), 5)
        assert following.id != request.id and not second.done()
        assert b.peer.resource.witness == ['owned-effect']
        assert await b.approvals.submit_decision(following.id, False, operator_caller=CallerContext.sovereign())
        refused = await asyncio.wait_for(second, 5)
        assert refused.status_code == 200 and refused.json()['success'] is False
        assert b.peer.resource.witness == ['owned-effect']
        wire = [json.loads(body) for _, body in b.peer.resource.requests if body
            and json.loads(body).get('method') == 'tools/call']
        assert len(wire) == 1
        decisions = [row['decision'] for row in await b.permissions.get_audit_log()
            if row['feature'] == owner and row['tool'] == b.handle]
        assert decisions.count('user_approved') == decisions.count('user_denied') == 1
        rows = await b.host.database.fetch_all('SELECT result_status FROM a2a_tool_dispatches ORDER BY id')
        assert [row[0] for row in rows] == ['success', 'policy_denied']
    finally:
        b.approvals.cancel_all()
        for call in calls:
            if not call.done():
                call.cancel()
        await asyncio.gather(*calls, return_exceptions=True)


@pytest.mark.parametrize('lane', ['chat', 'inline'])
async def test_model_dispatch_keeps_unknown_outcome_after_unexpected_native_continuation_failure(
    oauth_runtime, monkeypatch, lane,
):
    from mcp import types
    from mcp.client.session import ClientSession
    import json

    b = oauth_runtime
    name = await authorize(b)
    await connect(b, name)
    rounds = []
    async def defer(ctx, call_next):
        if ctx.method != 'tools/call':
            return await call_next(ctx)
        rounds.append(ctx.params.get('requestState'))
        b.peer.resource.witness.append('effect-before-sdk-fault')
        return types.InputRequiredResult(request_state='opaque-real-continuation')
    b.peer.resource.mcp.middleware.append(defer)
    native_call = ClientSession.call_tool
    async def fault_after_received_native_result(session, *args, **kwargs):
        result = await native_call(session, *args, **kwargs)
        if isinstance(result, types.InputRequiredResult) and len(rounds) == 2:
            # Controlled SDK fault AFTER a real second HTTP response. No wire
            # replies, authority checks or protocol validators are fabricated.
            raise KeyError('private-sdk-bug-detail')
        return result
    monkeypatch.setattr(ClientSession, 'call_tool', fault_after_received_native_result)
    result = await b.client.post('/api/owned-credential-call', params={'mode': lane})
    assert result.status_code == 502, result.text
    assert result.json()['error']['code'] == 'tool_effect_outcome_unconfirmed'
    assert 'private-sdk-bug-detail' not in result.text
    assert len(rounds) == 2 and b.peer.resource.witness == ['effect-before-sdk-fault'] * 2
    calls = [json.loads(body) for _, body in b.peer.resource.requests if body
        and json.loads(body).get('method') == 'tools/call']
    assert len(calls) == 2 and len({c['id'] for c in calls}) == 2
    rows = await b.host.database.fetch_all('SELECT result_status, error_class FROM a2a_tool_dispatches')
    assert len(rows) == 1 and tuple(rows[0]) == ('error', 'ResourceOutcomeUnknown')
    assert await b.agent.tool_effect_store.database.fetchone(
        'SELECT state FROM tool_effect_claims') == ('UNCONFIRMED',)


async def test_authenticated_recovery_renews_original_mount_without_replaying_io(oauth_runtime):
    b = oauth_runtime
    name = await authorize(b)
    await connect(b, name)
    original = b.feature._remote_connections[name]
    handle = b.agent._direct_tools[b.handle]
    credential = original.credential
    expiry = credential.lease.expires_at
    before = list(b.peer.resource.requests), list(b.peer.requests)
    # Status reads never extend authority, including reads by the same operator.
    await b.client.get('/api/mcp/oauth/connections')
    assert credential.lease.expires_at == expiry
    foreign = {'X-API-Key': '', 'Authorization': 'Bearer ' + _create_jwt(b.alice)}
    path = '/api/mcp/oauth/connections/' + name + '/connect'
    assert (await b.client.post(path, json={}, headers=foreign)).status_code != 200
    assert credential.lease.expires_at == expiry
    await connect(b, name)
    assert b.feature._remote_connections[name] is original
    assert b.agent._direct_tools[b.handle] is handle
    assert credential.lease.expires_at > expiry
    assert (b.peer.resource.requests, b.peer.requests) == before
    assert (await b.client.post('/api/owned-credential-call')).status_code == 200
    assert b.peer.resource.witness == ['owned-effect']


async def test_fresh_consent_for_the_same_slot_never_renews_the_previous_registration(oauth_runtime):
    b = oauth_runtime
    name = await authorize(b)
    await connect(b, name)
    original = b.feature._remote_connections[name]
    previous = original.credential
    await b.store.revoke_local(previous.snapshot)
    assert await authorize(b) == name
    row, = (await b.client.get('/api/mcp/oauth/connections')).json()['connections']
    assert row['state'] == 'authorized' and not row['connected']
    await connect(b, name)
    current = b.feature._remote_connections[name]
    assert current is not original and previous.retired and not original.connection.is_connected
    assert current.credential.authorization_identity != previous.authorization_identity
    assert (await b.client.post('/api/owned-credential-call')).status_code == 200
    assert b.peer.resource.witness == ['owned-effect']


async def test_evicted_oauth_tools_are_dormant_until_the_operator_recovers_them(oauth_runtime):
    b = oauth_runtime
    name = await authorize(b)
    await connect(b, name)
    original = b.feature._remote_connections[name]
    assert b.agent.unregister_dynamic_tools(remote_owner(name)) > 0
    assert original.connection.is_connected
    row, = (await b.client.get('/api/mcp/oauth/connections')).json()['connections']
    assert row['state'] == 'authorized' and not row['connected']
    await connect(b, name)
    assert original.credential.retired and not original.connection.is_connected
    assert (await b.client.post('/api/owned-credential-call')).status_code == 200
    assert b.peer.resource.witness == ['owned-effect']
    assert b.peer.requests.count(('POST', '/token')) == 1


async def test_hot_add_preset_preserves_connected_tools_and_policy(oauth_runtime):
    b = oauth_runtime
    name = await authorize(b)
    await connect(b, name)
    original = b.feature._remote_connections[name]
    added = dict(b.catalog_preset, name='example.com/second', url='https://second.example.com/mcp')
    cfg = await b.feature.get_config()
    cfg['oauth']['connector_presets'].append(added)
    await b.feature.set_config({'oauth': {'connector_presets': cfg['oauth']['connector_presets']}})
    assert await b.feature.get_config() == cfg
    assert b.feature._oauth_host is b.host and b.feature._oauth_runtime is b.runtime
    assert b.feature._remote_connections[name] is original
    result = await b.client.get('/api/mcp/connectors/catalog')
    assert result.status_code == 200
    assert [p['name'] for p in result.json()['connectors']] == [b.catalog_preset['name'], added['name']]
    assert (await b.client.post('/api/owned-credential-call')).status_code == 200
    assert b.peer.resource.witness == ['owned-effect']
    cfg['oauth']['tool_allowlists'] = {added['url']: ['echo']}
    with pytest.raises(ResourceConflict):
        await b.feature.set_config(cfg)
    assert not (await b.feature.get_config())['oauth']['tool_allowlists']


async def test_recovery_after_lease_retirement_and_real_feature_restart(oauth_runtime):
    b = oauth_runtime
    # A real short lease exercises the same maintenance cutoff as a 15-minute one.
    b.app.state.mcp_oauth_policy = b.app.state.mcp_oauth_policy.model_copy(update={'lease_seconds': 5.0})
    name = await authorize(b)
    await connect(b, name)
    original = b.feature._remote_connections[name]
    async with asyncio.timeout(6):
        while not original.credential.retired:
            await asyncio.sleep(0.05)
    assert b.handle not in b.agent._direct_tools
    await connect(b, name)
    assert (await b.client.post('/api/owned-credential-call')).status_code == 200
    await b.agent._unregister_feature_runtime(b.feature, unload=False)
    await b.agent._activate_feature_runtime(b.feature)
    b.host, b.runtime = b.feature._oauth_host, b.feature._oauth_runtime
    assert not b.feature._remote_connections
    await connect(b, name)
    assert (await b.client.post('/api/owned-credential-call')).status_code == 200
    assert b.peer.resource.witness == ['owned-effect', 'owned-effect']
    assert b.peer.requests.count(('GET', '/authorize')) == b.peer.requests.count(('POST', '/token')) == 1
    path = '/api/mcp/oauth/connections/' + name
    assert (await b.client.delete(path)).status_code == 200
    assert (await b.client.post(path + '/connect', json={})).status_code != 200
    assert not b.feature._remote_connections and b.handle not in b.agent._direct_tools


async def test_local_operator_recovers_only_selected_mount_on_attested_listener(oauth_runtime, tmp_path):
    import hashlib
    import os
    from fastapi import FastAPI
    from kestrel_sovereign.endpoints.features import router as features_router
    from kestrel_sovereign.endpoints.models import get_identity
    from kestrel_sovereign.multi_agent.process_manager import ProcessManager
    from kestrel_sovereign.multi_agent.route_name import encode_agent_route_name
    from kestrel_mcp_recover import Profile, RecoveryRefused, Target, run

    b = oauth_runtime
    name = await authorize(b)
    row, = (await b.client.get('/api/mcp/oauth/connections')).json()['connections']
    target = Target(agent='Example', did_sha256=hashlib.sha256(b.agent.did.encode()).hexdigest(),
        **{k: row[k] for k in ('server_url', 'issuer', 'resource', 'connection_id', 'scopes')})
    profile = Profile(targets=[target])
    with pytest.raises(ValidationError):
        Profile(targets=[target, target])
    for key in ('issuer', 'resource', 'server_url', 'scopes'):
        value = ['write'] if key == 'scopes' else 'https://other.example.com'
        with pytest.raises(RecoveryRefused, match='grant_mismatch'):
            target.select([{**row, key: value}])
    for state in ('revoked', 'authorizing', 'reauthorization_required', 'refresh_unknown',
                  'outcome_unknown', 'resource_rejected'):
        with pytest.raises(RecoveryRefused, match=state):
            target.select([{**row, 'state': state}])
    with pytest.raises(RecoveryRefused, match='missing_or_ambiguous'):
        target.select([row, row])
    b.app.get('/api/identity')(get_identity)
    b.app.include_router(features_router)
    app = FastAPI()
    app.mount('/api/agent-routes/' + encode_agent_route_name(target.agent), b.app)
    async with serve_http(app, tmp_path / 'operator') as endpoint:
        port = urlsplit(endpoint.url).port
        (tmp_path / 'multi_agent.toml').write_text(
            f'[host]\nport={port}\nbind="127.0.0.1"\n[agents.Example]\n'
            'data_dir="Example"\nautostart=true\nport=8101\n')
        import json
        import subprocess
        import sys

        async def operator(*args, check=False):
            # The separate operator must never attach to a live SQLite database,
            # even read-only. Exercise the real entry point and real HTTP socket.
            guard = """
import runpy, sys
def refuse_database(event, args):
    if event == 'sqlite3.connect':
        raise AssertionError('Operator attempted to open SQLite')
sys.addaudithook(refuse_database)
runpy.run_module('kestrel_mcp_recover', run_name='__main__', alter_sys=True)
"""
            cmd = [sys.executable, '-c', guard, '--project', str(tmp_path), *args]
            if check:
                cmd.append('--check')
            # An exported operator key wins for a direct host. A managed
            # launch uses the project file instead. Exercise both from real CLI processes.
            (tmp_path / '.env').write_text('KESTREL_API_KEY=' + (b.key if check else 'stale-project-key'))
            env = {**os.environ, 'KESTREL_API_KEY': 'stale-exported-key' if check else b.key}
            done = await asyncio.to_thread(subprocess.run, cmd, env=env, capture_output=True, text=True, timeout=30)
            assert done.returncode in (0, 1) and done.stdout, done.stderr
            result = json.loads(done.stdout)
            assert (done.returncode == 0) == result['ready']
            if result['ready']:
                assert result['pid'] == os.getpid()
            return result

        async def recover(config=profile, *, check=False):
            path = tmp_path / 'profile.json'
            path.write_text(config.model_dump_json())
            result = await operator('--profile', str(path), check=check)
            assert result['pid'] == os.getpid()
            return result['results']

        with pytest.raises(RecoveryRefused, match='local_host_unavailable'):
            await asyncio.to_thread(run, tmp_path, profile, check_only=False)
        ProcessManager.write_pid(tmp_path / 'logs/.host.pid', os.getpid(), root=tmp_path, port=port)
        other = target.model_copy(update={'did_sha256': '0' * 64})
        assert await recover(Profile(targets=[other])) == ['agent_changed']
        assert await recover(check=True) == ['dormant']
        assert not b.feature._remote_connections
        assert await recover() == ['recovered']
        record = b.feature._remote_connections[name]
        assert await recover() == ['renewed']
        assert b.feature._remote_connections[name] is record and record.tools_current
        # Only operator declarations live here. The agent database belongs
        # to the host and is neither present nor needed by the client.
        directory = tmp_path / target.agent
        directory.mkdir()
        preset = b.catalog_preset
        (directory / 'kestrel.toml').write_text(
            '[features.mcp.config.oauth]\nenabled=true\n'
            '[[features.mcp.config.oauth.connector_presets]]\n'
            + ''.join(f'{key}={json.dumps(value)}\n' for key, value in preset.items()))
        args = ('--sync-presets', target.agent)
        assert (await operator(*args))['error'] == 'expected_agent_required'
        assert (await operator(*args, '--did-sha256', 'A' * 64))['error'] == 'invalid_agent_digest'
        assert (await operator(*args, '--did-sha256', other.did_sha256))['error'] == 'agent_changed'
        current = await operator(*args, '--did-sha256', target.did_sha256, check=True)
        assert current['ready'] and current['presets'] == 'current'
        (directory / 'kestrel.toml').write_text('[features.mcp.config.oauth]\nenabled=true\nconnector_presets=[]\n')
        applied = await operator(*args, '--did-sha256', target.did_sha256)
        assert applied['ready'] and applied['presets'] == 'applied'
        assert (await b.feature.get_config())['oauth']['connector_presets'] == []
        assert b.feature._remote_connections[name] is record and record.tools_current
        assert await recover(check=True) == ['connected']
        assert (await b.client.delete('/api/mcp/oauth/connections/' + name)).status_code == 200
        assert await recover() == ['revoked']
        assert not b.feature._remote_connections
        assert b.peer.requests.count(('POST', '/token')) == 1
        assert not b.peer.resource.witness
