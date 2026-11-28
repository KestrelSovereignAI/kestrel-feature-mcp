"""Google's registered-client contract across independently owned TLS peers."""

import asyncio
import base64
from contextlib import AsyncExitStack
import hashlib
import json
import os
from pathlib import Path
import socket
import sys
import time
from urllib.parse import parse_qs, urlencode, urlsplit

import httpcore2
import httpx2
import pytest
from kestrel_sdk.security.outbound import assert_safe_url, pinned_httpx2_async_transport
from starlette.applications import Starlette
from starlette.responses import JSONResponse, RedirectResponse
from starlette.routing import Route

from kestrel_feature_mcp.google_workspace import (
    GOOGLE_AUTHORIZATION_ENDPOINT, GOOGLE_CLIENT_SECRET_FILE, GOOGLE_ISSUER, GOOGLE_TOKEN_ENDPOINT,
    WORKSPACE_SCOPES, GoogleWorkspaceClient,
)
from kestrel_feature_mcp.oauth_acquisition import AuthorizationOperation
from kestrel_feature_mcp.oauth_grants import OAuthGrantStore
from kestrel_feature_mcp.oauth_policy import GrantRejected
from kestrel_feature_mcp.oauth_refresh import OAuthRefresher
from kestrel_sovereign.storage.db.sqlite import SQLiteBackend
from tests.http_peers import serve_http


CLIENT_ID = "owned-fixture.apps.googleusercontent.com"
CALLBACK = "https://console.example/oauth/mcp/callback"
SECRET = "owned-test-client-secret"
OWNER = "did:test:workspace"
PRINCIPAL = "workspace-operator"
CONNECTION = "owned-workspace-resource"
BUDGET = {"network_seconds": 4, "response_max_bytes": 65536}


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
        fresh = await refresher.run(original, lambda: None)
        payload = await store.read_tokens(fresh)
        assert payload.tokens.access_token == "owned-fresh-access"
        assert payload.tokens.refresh_token == "owned-offline-grant"
        assert payload.tokens.scopes == opened.tokens.scopes
        assert not payload.tokens.is_expired(time.time())
        assert fresh.authorization_identity == original.authorization_identity


@pytest.mark.parametrize(("product", "mutation"), [
    ("gmail", None), ("drive", None), ("docs", None), ("slides", None), ("sheets", None),
    ("gmail", "token_endpoint"), ("gmail", "issuer"), ("drive", "over_scope"),
    ("drive", "no_refresh"),
])
async def test_registered_google_code_and_refresh(product, mutation, owned_oauth_key, tmp_path, monkeypatch):
    url = f"https://{product}mcp.googleapis.com/mcp/v1"
    scope = sorted(WORKSPACE_SCOPES[url])[0]
    path = tmp_path / "credential"
    path.write_text(SECRET + "\n")
    path.chmod(0o600)
    monkeypatch.setenv(GOOGLE_CLIENT_SECRET_FILE, str(path))
    monkeypatch.delenv("SSL_CERT_DIR", raising=False)
    chosen = GoogleWorkspaceClient.from_registration(CLIENT_ID, CALLBACK)
    recorded = []
    codes = {}

    async def discover(request):
        assert not request.headers.get("authorization")
        envelope = await request.json()
        assert envelope["method"] == "server/discover"
        recorded.append("discover")
        return JSONResponse({"jsonrpc": "2.0", "id": envelope["id"], "result": {
            "resultType": "complete", "supportedVersions": ["2026-07-28"], "capabilities": {},
        }})

    async def protected(request):
        assert not request.headers.get("authorization")
        recorded.append("prm")
        return JSONResponse({"resource": url, "authorization_servers": [GOOGLE_ISSUER + "/"]})

    async def metadata(request):
        assert not request.headers.get("authorization")
        recorded.append("issuer")
        return JSONResponse({
            "issuer": GOOGLE_ISSUER + ("/" if mutation == "issuer" else ""),
            "authorization_endpoint": GOOGLE_AUTHORIZATION_ENDPOINT,
            "token_endpoint": GOOGLE_TOKEN_ENDPOINT + ("/elsewhere" if mutation == "token_endpoint" else ""),
            "response_types_supported": ["code"],
            "token_endpoint_auth_methods_supported": ["client_secret_post"],
            "code_challenge_methods_supported": ["S256"],
            "authorization_response_iss_parameter_supported": True,
        })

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
        else:
            assert kind == "refresh_token" and fields["refresh_token"] == ["owned-offline-grant"]
            result = {"access_token": "owned-fresh-access", "expires_in": 3600, "token_type": "Bearer"}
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
        database = SQLiteBackend(str(database_path))
        await database.connect()
        owners.push_async_callback(database.close)
        store = OAuthGrantStore(database, OWNER, max_token_bytes=4096)
        await store.initialize()
        attempt = AuthorizationOperation(object(), store, agent_did=OWNER, principal_id=PRINCIPAL,
            connection_id=CONNECTION, server_url=url, scopes=frozenset({scope}), identity=chosen,
            budgets=BUDGET, check=lambda: None, expected=None, acknowledge_unknown=False, close_seconds=4)
        owners.push_async_callback(attempt.retire)
        if mutation in {"issuer", "token_endpoint"}:
            with pytest.raises(GrantRejected):
                await attempt.start()
            assert recorded == ["discover", "prm", "issuer"]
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
        if mutation is not None:
            with pytest.raises(GrantRejected):
                await attempt.complete(returned, lambda: None)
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
            child = await asyncio.create_subprocess_exec(sys.executable, "-m", "tests.unit.test_google_workspace_oauth",
                stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
            try:
                _, stderr = await asyncio.wait_for(child.communicate(json.dumps({
                    "peers": peers, "certificate": str(bundle), "database": str(database_path),
                }).encode()), 15)
            finally:
                if child.returncode is None:
                    child.kill()
                    await child.wait()
            assert child.returncode == 0, stderr.decode()
            assert recorded[-3:] == ["prm", "issuer", "refresh_token"]


if __name__ == "__main__":
    asyncio.run(refresh_child(json.load(sys.stdin)))
