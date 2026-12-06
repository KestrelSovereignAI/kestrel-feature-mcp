"""Google's registered-client contract across independently owned TLS peers."""

import asyncio
import base64
from contextlib import AsyncExitStack
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import time
from types import SimpleNamespace
from urllib.parse import parse_qs, urlencode, urlsplit

import httpcore2
import httpx2
import pytest
from kestrel_sdk.security.outbound import assert_safe_url, pinned_httpx2_async_transport
from mcp import types
from pydantic import SecretStr
from starlette.applications import Starlette
from starlette.responses import JSONResponse, RedirectResponse
from starlette.routing import Route

from kestrel_feature_mcp.google_workspace import (
    GOOGLE_AUTHORIZATION_ENDPOINT, GOOGLE_CLIENT_SECRET_FILE, GOOGLE_ISSUER, GOOGLE_TOKEN_ENDPOINT,
    WORKSPACE_SCOPES, GoogleWorkspaceClient,
)
from kestrel_feature_mcp import MCPAgent
from kestrel_feature_mcp.oauth_acquisition import AuthorizationOperation
from kestrel_feature_mcp.oauth_grants import OAuthGrantBinding, OAuthGrantStore
from kestrel_feature_mcp.oauth_policy import (
    GrantRejected, GrantSelection, TaskObservationBlocked, validate_token_request,
)
from kestrel_feature_mcp.oauth_refresh import OAuthRefresher
from kestrel_feature_mcp.oauth_runtime import OAuthRuntime
from kestrel_feature_mcp.remote import remote_owner
from kestrel_feature_mcp.tool_contract import capture_tool_contract
from kestrel_sovereign.a2a.stores.unified.feature_enablement_store import FeatureEnablementStore
from kestrel_sovereign.mcp_oauth import MCPOAuthHostPolicy
from kestrel_sovereign.storage.db.sqlite import SQLiteBackend
from kestrel_sovereign.testing.fixtures import native_tool_effect_agent
from tests.http_peers import serve_http
from tests.unit.test_mcp_apps_host import apps_application


CLIENT_ID = "owned-fixture.apps.googleusercontent.com"
CALLBACK = "https://console.example/oauth/mcp/callback"
SECRET = "owned-test-client-secret"
OWNER = "did:test:workspace"
PRINCIPAL = "workspace-operator"
CONNECTION = "owned-workspace-resource"
BUDGET = {"network_seconds": 4, "response_max_bytes": 65536}


@pytest.mark.parametrize(("changed_fields", "message"), [
    ({"client_secret": None}, "did not authenticate the registered client"),
    ({"client_secret": "incorrect-secret"}, "did not authenticate the registered client"),
    ({"resource": "https://gmailmcp.googleapis.com/mcp/v1"}, "fields outside this client profile"),
])
async def test_google_token_request_requires_the_original_client_authentication(changed_fields, message):
    url = "https://gmailmcp.googleapis.com/mcp/v1"
    google = GoogleWorkspaceClient(CLIENT_ID, CALLBACK, SecretStr(SECRET))
    selected = GrantSelection(url, url, GOOGLE_ISSUER,
        "https://gmailmcp.googleapis.com/.well-known/oauth-protected-resource/mcp/v1",
        GOOGLE_ISSUER + "/.well-known/oauth-authorization-server",
        CLIENT_ID, CALLBACK, WORKSPACE_SCOPES[url], google)
    fields = {"client_id": CLIENT_ID, "client_secret": SECRET, "grant_type": "refresh_token",
              "refresh_token": "owned-offline-grant"}
    approved = httpx2.Request("POST", GOOGLE_TOKEN_ENDPOINT, data=fields)
    await validate_token_request(approved, selected, grant_type="refresh_token")
    changed = {key: value for key, value in (fields | changed_fields).items() if value is not None}
    request = httpx2.Request("POST", GOOGLE_TOKEN_ENDPOINT, data=changed)
    with pytest.raises(GrantRejected, match=message):
        await validate_token_request(request, selected, grant_type="refresh_token")


@pytest.mark.parametrize(("client_id", "file", "expected"), [
    ("not-a-google-id", None, "registered Google OAuth client ID"),
    (CLIENT_ID, None, GOOGLE_CLIENT_SECRET_FILE),
    (CLIENT_ID, "missing", "could not be read"),
    (CLIENT_ID, "too long or invalid\n", "secret file is invalid"),
    (CLIENT_ID, "a" * 513, "secret file is invalid"),
    (CLIENT_ID, "a" * 512 + "\nextra", "secret file is invalid"),
    (CLIENT_ID, "not-ascii-ß", "could not be read"),
])
def test_registered_google_credential_configuration(client_id, file, expected, tmp_path, monkeypatch):
    monkeypatch.delenv(GOOGLE_CLIENT_SECRET_FILE, raising=False)
    if file is not None:
        path = tmp_path / "secret"
        monkeypatch.setenv(GOOGLE_CLIENT_SECRET_FILE, str(path))
        if file != "missing":
            path.write_text(file)
    with pytest.raises(ValueError, match=expected):
        GoogleWorkspaceClient.from_registration(client_id, CALLBACK)


def test_registered_google_client_accepts_a_complete_maximum_size_secret(tmp_path, monkeypatch):
    path = tmp_path / "secret"
    path.write_text("a" * 512 + "\n")
    monkeypatch.setenv(GOOGLE_CLIENT_SECRET_FILE, str(path))
    assert len(GoogleWorkspaceClient.from_registration(CLIENT_ID, CALLBACK).secret.get_secret_value()) == 512


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="Named file descriptors require POSIX")
def test_registered_google_client_refuses_a_fifo_without_waiting_for_a_writer(tmp_path):
    path = tmp_path / "secret"
    os.mkfifo(path, 0o600)
    script = """
import sys
from kestrel_feature_mcp.google_workspace import GoogleWorkspaceClient

try:
    GoogleWorkspaceClient.from_registration(*sys.argv[1:])
except ValueError as error:
    assert "secret file could not be read" in str(error)
else:
    raise AssertionError("The Google secret must be stored in a regular file")
"""
    subprocess.run([sys.executable, "-c", script, CLIENT_ID, CALLBACK],
        env={**os.environ, GOOGLE_CLIENT_SECRET_FILE: str(path)}, check=True, timeout=5)


@pytest.mark.parametrize("change", [
    None, {"issuer": "https://different.example"}, {"resource_parameter": True},
    {"authorization_endpoint": GOOGLE_AUTHORIZATION_ENDPOINT + "/other"},
])
def test_workspace_requires_its_specific_host_registration(change):
    resource = "https://gmailmcp.googleapis.com/mcp/v1"
    original = {"server_urls": [resource], "issuer": GOOGLE_ISSUER, "resource_parameter": False,
                "authorization_endpoint": GOOGLE_AUTHORIZATION_ENDPOINT, "client_id": CLIENT_ID}
    identity = {"registered_clients": [] if change is None else [original | change],
                "client_document": {"redirect_uris": [CALLBACK]}}
    with pytest.raises(GrantRejected, match="Configure the host registration"):
        OAuthRuntime._google_client(resource, identity)


@pytest.mark.parametrize("change", [None, "registration", "client_id", "redirect_uri", "scopes"])
def test_saved_google_grant_matches_only_its_original_registration(change):
    resource = "https://gmailmcp.googleapis.com/mcp/v1"
    registration = {"server_urls": [resource], "issuer": GOOGLE_ISSUER, "resource_parameter": False,
                    "authorization_endpoint": GOOGLE_AUTHORIZATION_ENDPOINT, "client_id": CLIENT_ID}
    redirect = CALLBACK
    scopes = frozenset({"https://www.googleapis.com/auth/gmail.labels.readonly"})
    if change == "client_id":
        registration["client_id"] = "other-fixture.apps.googleusercontent.com"
    elif change == "redirect_uri":
        redirect = "https://new-console.example/oauth/mcp/callback"
    elif change == "scopes":
        scopes = frozenset({"https://www.googleapis.com/auth/gmail.modify"})
    identity = {"registered_clients": [] if change == "registration" else [registration],
                "client_document": {"redirect_uris": [redirect]}}
    binding = OAuthGrantBinding(OWNER, PRINCIPAL, CONNECTION, resource, resource, GOOGLE_ISSUER,
        CLIENT_ID, CALLBACK, scopes, "https://gmailmcp.googleapis.com/.well-known/oauth-protected-resource/mcp/v1",
        GOOGLE_ISSUER + "/.well-known/oauth-authorization-server")
    if change == "registration":
        with pytest.raises(GrantRejected, match="Configure the host registration"):
            OAuthRuntime._identity_matches(binding, identity)
    else:
        assert OAuthRuntime._identity_matches(binding, identity) is (change is None)


def test_one_google_secret_cannot_authenticate_two_registered_clients():
    gmail = "https://gmailmcp.googleapis.com/mcp/v1"
    drive = "https://drivemcp.googleapis.com/mcp/v1"
    first = {"server_urls": [gmail], "issuer": GOOGLE_ISSUER, "resource_parameter": False,
             "authorization_endpoint": GOOGLE_AUTHORIZATION_ENDPOINT, "client_id": CLIENT_ID}
    second = first | {"server_urls": [drive], "client_id": "different.apps.googleusercontent.com"}
    with pytest.raises(GrantRejected, match="share one registered client"):
        OAuthRuntime._google_registration(gmail, {"registered_clients": [first, second]})


def test_registered_non_workspace_resource_cannot_use_the_google_client():
    url = "https://other.example/mcp"
    registration = {"server_urls": [url], "issuer": GOOGLE_ISSUER, "resource_parameter": False,
                    "authorization_endpoint": GOOGLE_AUTHORIZATION_ENDPOINT, "client_id": CLIENT_ID}
    with pytest.raises(GrantRejected, match="Registered OAuth is supported only for Google Workspace"):
        OAuthRuntime._google_client(url, {"registered_clients": [registration]})


async def owned_console(owners, create_agent, path, key, url, *, registered=True):
    database = SQLiteBackend(str(path))
    await database.connect()
    agent = await create_agent(did=OWNER, connected_backend=database)
    store = FeatureEnablementStore(database, owns_backend=False)
    await store.initialize()
    agent._feature_enablement_store = store
    owners.push_async_callback(store.close)
    feature = MCPAgent(agent)
    await agent._register_feature(feature)
    owners.push_async_callback(agent._unregister_feature_runtime, feature, unload=True)
    await feature.set_config({"oauth": {"enabled": True}})
    app = apps_application(agent)
    app.state.mcp_oauth_policy = MCPOAuthHostPolicy(console_origin="https://console.example",
        registered_clients=[{
            "client_id": CLIENT_ID, "issuer": GOOGLE_ISSUER,
            "authorization_endpoint": GOOGLE_AUTHORIZATION_ENDPOINT,
            "server_urls": [url], "resource_parameter": False,
        }] if registered else [])
    client = await owners.enter_async_context(httpx2.AsyncClient(
        transport=httpx2.ASGITransport(app=app), base_url="https://console.example",
        headers={"X-API-Key": key}))
    return agent, feature, client


async def check_task_refresh_without_secret(feature, name, recorded, monkeypatch):
    host = feature._oauth_host
    runtime = feature._oauth_runtime
    policy = host._policy
    store = OAuthGrantStore(host.database, OWNER, max_token_bytes=policy.max_token_bytes)
    [principal] = await host.database.fetch_one("SELECT principal_id FROM mcp_oauth_credential_slots")
    grant = await store.read_slot(principal, name)
    expires_at = (await store.read_tokens(grant)).tokens.expires_at
    await asyncio.sleep(max(0, expires_at - time.time()) + 0.02)
    contract = capture_tool_contract(types.Tool(name="read", inputSchema={"type": "object"}),
        connection_name=name, url=grant.binding.server_url, protocol="2026-07-28")
    paced = asyncio.Event()

    async def pace():
        paced.set()

    lease = SimpleNamespace(policy=policy, contract=contract.canonical_json, authorization=SimpleNamespace(
        principal_digest=principal, connection_name=name, slot_id=grant.binding.slot_id, owner=remote_owner(name)),
        authorization_id=grant.authorization_identity, remaining_seconds=lambda: 120, pace=pace)
    exchanges = list(recorded)
    with monkeypatch.context() as disabled:
        disabled.delenv(GOOGLE_CLIENT_SECRET_FILE)
        with pytest.raises(TaskObservationBlocked) as refused:
            await runtime.task_grant_binding(lease, lambda: None, pace=True)
    assert refused.value.reason == "credential_unavailable"
    assert paced.is_set() and recorded == exchanges
    assert await store.read_slot(principal, name) == grant
    lease.policy = policy.model_copy(update={"registered_clients": ()})
    with pytest.raises(TaskObservationBlocked, match="registration is unavailable") as refused:
        await runtime.task_grant_binding(lease, lambda: None, pace=True)
    assert refused.value.reason == "credential_unavailable"
    assert recorded == exchanges and await store.read_slot(principal, name) == grant


def pin_owned_peers(peers, bundle, set_attribute, set_environment):
    original_dial = httpcore2.AnyIOBackend.connect_tcp
    addresses = {host: address for host, [address, _port] in peers.items()}
    ports = {address: port for address, port in peers.values()}

    def resolve(host, port, *, type, proto):
        assert port == 443 and host in addresses
        return [(socket.AF_INET, type, proto, "", (addresses[host], port))]

    async def dial(backend, host, port, **kwargs):
        assert port == 443 and host in ports
        return await original_dial(backend, "127.0.0.1", ports[host], **kwargs)

    set_attribute(socket, "getaddrinfo", resolve)
    set_attribute(httpcore2.AnyIOBackend, "connect_tcp", dial)
    set_environment("SSL_CERT_FILE", str(bundle))


async def refresh_child(config):
    pin_owned_peers(config["peers"], config["certificate"], setattr, os.environ.__setitem__)
    database = SQLiteBackend(config["database"])
    await database.connect()
    async with AsyncExitStack() as owners:
        owners.push_async_callback(database.close)
        store = OAuthGrantStore(database, OWNER, max_token_bytes=4096)
        original = await store.read_slot(PRINCIPAL, CONNECTION)
        opened = await store.read_tokens(original)
        assert opened.tokens.is_expired(time.time())
        google = GoogleWorkspaceClient.from_registration(CLIENT_ID, CALLBACK)
        refresher = OAuthRefresher(store, BUDGET, close_seconds=4, google=google)
        owners.push_async_callback(refresher.retire)
        expected_state = config["refresh_error_state"]
        if expected_state is not None:
            with pytest.raises(GrantRejected, match=config["refresh_error_message"]):
                await refresher.run(original, lambda: None)
            await refresher.retire()
            restored = await store.read_slot(PRINCIPAL, CONNECTION)
            assert restored.state == expected_state
            if expected_state == "active":
                assert restored.authorization_identity == original.authorization_identity
                assert (await store.read_tokens(restored)).tokens == opened.tokens
            if expected_state == "revoked":
                assert restored.reason == "refresh_rejected"
            return
        fresh = await refresher.run(original, lambda: None)
        payload = await store.read_tokens(fresh)
        assert payload.tokens.access_token == "owned-fresh-access"
        assert payload.tokens.refresh_token == "owned-offline-grant"
        assert payload.tokens.scopes == opened.tokens.scopes
        assert not payload.tokens.is_expired(time.time())
        assert fresh.authorization_identity == original.authorization_identity


@pytest.mark.parametrize(("product", "mutation"), [
    ("gmail", None), ("drive", None), ("docs", None), ("slides", None), ("sheets", None),
    ("gmail", "token_endpoint"), ("gmail", "authorization_endpoint"),
    ("gmail", "issuer"), ("gmail", "no_refresh_grant"), ("gmail", "omitted_grant_types"),
    ("gmail", "wrong_auth_method"), ("gmail", "wrong_resource"), ("gmail", "wrong_resource_issuer"),
    ("drive", "over_scope"),
    ("drive", "no_refresh"), ("drive", "no_initial_expiry"), ("drive", "no_refresh_expiry"),
    ("drive", "invalid_client"),
    ("drive", "invalid_grant"), ("drive", "ambiguous_refresh"),
    ("gmail", "native_console"), ("drive", "native_console"), ("docs", "native_console"),
    ("slides", "native_console"), ("sheets", "native_console"),
    ("gmail", "challenge"), ("gmail", "scope_challenge"),
])
async def test_registered_google_code_and_refresh(product, mutation, owned_oauth_key, tmp_path, monkeypatch,
                                                  native_tool_effect_agent):
    url = f"https://{product}mcp.googleapis.com/mcp/v1"
    scope = ("https://www.googleapis.com/auth/drive.readonly"
             if product == "docs" and mutation == "native_console" else sorted(WORKSPACE_SCOPES[url])[0])
    path = tmp_path / "credential"
    path.write_text(SECRET + "\n")
    path.chmod(0o600)
    monkeypatch.setenv(GOOGLE_CLIENT_SECRET_FILE, str(path))
    monkeypatch.delenv("SSL_CERT_DIR", raising=False)
    chosen = GoogleWorkspaceClient.from_registration(CLIENT_ID, CALLBACK)
    recorded = []
    codes = {}
    refresh_error = {
        "invalid_client": (401, "invalid_client", "active"),
        "invalid_grant": (400, "invalid_grant", "revoked"),
        "ambiguous_refresh": (401, "invalid_request", "refreshing"),
    }.get(mutation)

    async def discover(request):
        envelope = await request.json()
        bearer = request.headers.get("authorization")
        if bearer is not None:
            assert mutation == "native_console"
            assert bearer == "Bearer owned-fresh-access"
        if envelope["method"] == "tools/list":
            assert bearer is not None
            recorded.append("tools/list")
            return JSONResponse({"jsonrpc": "2.0", "id": envelope["id"], "result": {
                "tools": [{"name": "read", "inputSchema": {"type": "object"}}],
                "resultType": "complete", "cacheScope": "private", "ttlMs": 0,
            }})
        assert envelope["method"] == "server/discover"
        recorded.append("discover")
        if mutation in {"challenge", "scope_challenge"}:
            metadata_url = urlsplit(url)._replace(path="/.well-known/oauth-protected-resource/mcp/v1").geturl()
            challenge = f'Bearer resource_metadata="{metadata_url}"'
            if mutation == "scope_challenge":
                challenge += ', scope="https://www.googleapis.com/auth/gmail.modify"'
            return JSONResponse({}, status_code=401, headers={
                "WWW-Authenticate": challenge,
            })
        return JSONResponse({"jsonrpc": "2.0", "id": envelope["id"], "result": {
            "resultType": "complete", "supportedVersions": ["2026-07-28"], "capabilities": {},
        }})

    async def protected(request):
        assert not request.headers.get("authorization")
        recorded.append("prm")
        resource_url = url.removesuffix("/v1") if mutation == "wrong_resource" else url
        issuer_url = "https://other.example" if mutation == "wrong_resource_issuer" else GOOGLE_ISSUER + "/"
        return JSONResponse({"resource": resource_url, "authorization_servers": [issuer_url]})

    async def metadata(request):
        assert not request.headers.get("authorization")
        recorded.append("issuer")
        value = {
            "issuer": GOOGLE_ISSUER + ("/" if mutation == "issuer" else ""),
            "authorization_endpoint": (GOOGLE_AUTHORIZATION_ENDPOINT + "/elsewhere"
                                       if mutation == "authorization_endpoint" else GOOGLE_AUTHORIZATION_ENDPOINT),
            "token_endpoint": GOOGLE_TOKEN_ENDPOINT + ("/elsewhere" if mutation == "token_endpoint" else ""),
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code"] if mutation == "no_refresh_grant"
                else ["authorization_code", "refresh_token"],
            "token_endpoint_auth_methods_supported": ["none" if mutation == "wrong_auth_method"
                                                       else "client_secret_post"],
            "code_challenge_methods_supported": ["S256"],
            "authorization_response_iss_parameter_supported": True,
        }
        if mutation == "omitted_grant_types":
            value.pop("grant_types_supported")
        return JSONResponse(value)

    async def authorize(request):
        assert not request.headers.get("authorization")
        query = dict(request.query_params)
        assert query["client_id"] == CLIENT_ID and query["redirect_uri"] == CALLBACK
        assert {k: query[k] for k in ("scope", "access_type", "prompt")} == {
            "scope": scope, "access_type": "offline", "prompt": "consent",
        }
        assert "client_secret" not in query and "resource" not in query
        codes["owned-code"] = query["code_challenge"]
        return RedirectResponse(CALLBACK + "?" + urlencode({
            "code": "owned-code", "state": query["state"], "iss": GOOGLE_ISSUER,
        }))

    async def token(request):
        assert not request.headers.get("authorization")
        fields = parse_qs((await request.body()).decode("ascii"), strict_parsing=True)
        assert fields["client_id"] == [CLIENT_ID] and fields["client_secret"] == [SECRET]
        assert "resource" not in fields
        [kind] = fields["grant_type"]
        recorded.append(kind)
        if kind == "authorization_code":
            assert fields["redirect_uri"] == [CALLBACK]
            sha = hashlib.sha256(fields["code_verifier"][0].encode()).digest()
            assert codes.pop(fields["code"][0]) == base64.urlsafe_b64encode(sha).decode().rstrip("=")
            result = {"access_token": "owned-short-access", "expires_in": 1, "scope": scope,
                      "token_type": "Bearer"}
            if mutation != "no_refresh":
                result["refresh_token"] = "owned-offline-grant"
            if mutation == "over_scope":
                result["scope"] += " https://www.googleapis.com/auth/drive"
            if mutation == "no_initial_expiry":
                del result["expires_in"]
        else:
            assert kind == "refresh_token" and fields["refresh_token"] == ["owned-offline-grant"]
            if refresh_error is not None:
                status, error, _ = refresh_error
                return JSONResponse({"error": error}, status_code=status)
            result = {"access_token": "owned-fresh-access", "expires_in": 3600, "token_type": "Bearer"}
            if mutation == "no_refresh_expiry":
                del result["expires_in"]
        return JSONResponse(result)

    resource = Starlette(routes=[
        Route("/mcp/v1", discover, methods=["POST"]),
        Route("/.well-known/oauth-protected-resource/mcp/v1", protected),
    ])
    issuer = Starlette(routes=[
        Route("/.well-known/oauth-authorization-server", metadata),
        Route("/o/oauth2/v2/auth", authorize),
    ])
    exchange = Starlette(routes=[Route("/token", token, methods=["POST"])])
    async with AsyncExitStack() as owners:
        peers = {}
        certificates = []
        for (endpoint, app), address in zip(((url, resource), (GOOGLE_ISSUER, issuer),
                (GOOGLE_TOKEN_ENDPOINT, exchange)), ("8.8.8.8", "1.1.1.1", "9.9.9.9"), strict=True):
            host = urlsplit(endpoint).hostname
            peer = await owners.enter_async_context(serve_http(app, tmp_path / host, certificate_host=host))
            peers[host] = [address, urlsplit(peer.url).port]
            certificates.append(Path(peer.certificate_file).read_bytes())
        bundle = tmp_path / "bundle.pem"
        bundle.write_bytes(b"".join(certificates))
        pin_owned_peers(peers, bundle, monkeypatch.setattr, monkeypatch.setenv)
        database_path = tmp_path / "grants.db"
        if mutation == "native_console":
            key = "owned-workspace-console-api-key"
            monkeypatch.setenv("KESTREL_API_KEY", key)
            monkeypatch.setenv("KESTREL_HOME", str(tmp_path))
            monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")
            async with AsyncExitStack() as console:
                _agent, feature, client = await owned_console(console, native_tool_effect_agent,
                                                               database_path, key, url)
                root = "/api/mcp/oauth"
                wrong_scope = await client.post(root + "/authorizations", json={
                    "server_url": url, "scopes": ["https://www.googleapis.com/auth/drive"]})
                assert wrong_scope.status_code == 400 and not recorded
                response = await client.post(root + "/authorizations",
                                             json={"server_url": url, "scopes": [scope]})
                assert response.status_code == 200
                started = response.json()
                assert started["resource"] == url
                pinned = await assert_safe_url(started["authorization_url"], allowed_schemes=("https",))
                async with httpx2.AsyncClient(transport=pinned_httpx2_async_transport(pinned),
                                             follow_redirects=False, trust_env=False) as browser:
                    returned = await browser.get(started["authorization_url"])
                payload = {key: values[0] for key, values in
                           parse_qs(urlsplit(returned.headers["location"]).query).items()}
                response = await client.post(root + "/authorizations/" + started["operation_id"] + "/callback",
                                             json=payload)
                assert response.status_code == 200 and response.json()["state"] == "authorized"
                connection = response.json()["connection_id"]
                if product == "gmail":
                    await check_task_refresh_without_secret(feature, connection, recorded, monkeypatch)
            if product == "gmail":
                async with AsyncExitStack() as invalid:
                    _, feature, client = await owned_console(invalid, native_tool_effect_agent,
                        database_path, key, url, registered=False)
                    row = (await client.get(root + "/connections")).raise_for_status().json()["connections"][0]
                    assert row["state"] == "authorized" and not row["connected"]
                    requests = list(recorded)
                    refused = await client.post(root + "/connections/" + connection + "/connect",
                                                json={"refresh": True})
                    assert refused.status_code == 503 and recorded == requests
                    assert not feature._remote_connections
            async with AsyncExitStack() as restarted:
                _agent, feature, client = await owned_console(restarted, native_tool_effect_agent,
                                                              database_path, key, url)
                saved = await client.get(root + "/connections")
                assert saved.json()["connections"][0]["state"] == "authorized"
                response = await client.post(root + "/connections/" + connection + "/connect",
                                             json={"refresh": True})
                assert response.status_code == 200, (response.json(), tuple(recorded))
                assert response.json()["state"] == "connected"
                assert feature._remote_connections[connection].connection.is_connected
                assert recorded.count("authorization_code") == recorded.count("refresh_token") == 1
                assert recorded.count("tools/list") == 1
            return
        database = SQLiteBackend(str(database_path))
        await database.connect()
        owners.push_async_callback(database.close)
        store = OAuthGrantStore(database, OWNER, max_token_bytes=4096)
        await store.initialize()
        attempt = AuthorizationOperation(object(), store, agent_did=OWNER, principal_id=PRINCIPAL,
            connection_id=CONNECTION, server_url=url, scopes=frozenset({scope}), identity=chosen,
            budgets=BUDGET, check=lambda: None, expected=None, acknowledge_unknown=False, close_seconds=4)
        owners.push_async_callback(attempt.retire)
        discovery_error = {
            "issuer": "changed the selected issuer",
            "token_endpoint": "endpoints changed their registered binding",
            "authorization_endpoint": "endpoints changed their registered binding",
            "no_refresh_grant": "requires authorization code and refresh grants",
            "omitted_grant_types": "requires authorization code and refresh grants",
            "wrong_auth_method": "does not advertise registered-client token authentication",
            "wrong_resource": "requires its exact Workspace resource",
            "wrong_resource_issuer": "requires its exact Workspace resource",
        }.get(mutation)
        if discovery_error is not None:
            with pytest.raises(GrantRejected, match=discovery_error):
                await attempt.start()
            expected_requests = ["discover", "prm"]
            if mutation not in {"wrong_resource", "wrong_resource_issuer"}:
                expected_requests.append("issuer")
            assert recorded == expected_requests
            assert await store.read_slot(PRINCIPAL, CONNECTION) is None
            return
        start = await attempt.start()
        assert start["issuer"] == GOOGLE_ISSUER and start["resource"] == url
        assert SECRET not in start["authorization_url"]
        pinned = await assert_safe_url(start["authorization_url"], allowed_schemes=("https",))
        async with httpx2.AsyncClient(transport=pinned_httpx2_async_transport(pinned),
                                     follow_redirects=False, trust_env=False) as browser:
            response = await browser.get(start["authorization_url"])
        returned = {key: values[0] for key, values in
                    parse_qs(urlsplit(response.headers["location"]).query).items()}
        receipt_error = {
            "over_scope": "changed its original approved grant",
            "no_refresh": "did not issue a refreshable offline grant",
            "no_initial_expiry": "did not issue a refreshable offline grant",
        }.get(mutation)
        if receipt_error is not None:
            with pytest.raises(GrantRejected, match=receipt_error):
                await attempt.complete(returned, lambda: None)
            await attempt.retire()
            assert (await store.read_slot(PRINCIPAL, CONNECTION)).state == "exchanging"
            return
        result = await attempt.complete(returned, lambda: None)
        payload = await store.read_tokens(result)
        assert payload.tokens.refresh_token == "owned-offline-grant"
        assert result.binding.resource == url and result.binding.scopes == frozenset({scope})
        await attempt.retire()
        for stored in tmp_path.glob("grants.db*"):
            assert b"owned-offline-grant" not in stored.read_bytes()
            assert SECRET.encode() not in stored.read_bytes()
        if product in {"gmail", "drive"}:
            await asyncio.sleep(max(0, payload.tokens.expires_at - time.time()) + 0.02)
            refresh_error_state = refresh_error[2] if refresh_error is not None else None
            refresh_error_message = "token request failed"
            if mutation == "no_refresh_expiry":
                refresh_error_state = "refreshing"
                refresh_error_message = "refresh changed its original approved grant"
            child = await asyncio.create_subprocess_exec(sys.executable, "-m", "tests.unit.test_google_workspace_oauth",
                stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
            try:
                _, stderr = await asyncio.wait_for(child.communicate(json.dumps({
                    "peers": peers, "certificate": str(bundle), "database": str(database_path),
                    "refresh_error_state": refresh_error_state,
                    "refresh_error_message": refresh_error_message,
                }).encode()), 15)
            finally:
                if child.returncode is None:
                    child.kill()
                    await child.wait()
            assert child.returncode == 0, stderr.decode()
            assert recorded[-3:] == ["prm", "issuer", "refresh_token"]


if __name__ == "__main__":
    asyncio.run(refresh_child(json.load(sys.stdin)))
