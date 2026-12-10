"""One OAuth grant, real App calls and a retained Task across two host processes."""

import asyncio
from datetime import UTC, datetime
import json
import os
from pathlib import Path
import sys
from urllib.parse import urlsplit

from fastapi import FastAPI
from kestrel_sovereign.endpoints.mcp_oauth import router as public_oauth_router
from kestrel_sovereign.mcp_oauth import MCPOAuthHostPolicy
import pytest

from tests.browser.conftest import app_resource_html as app_resource_html, require_browser_container as require_browser_container
from tests.http_peers import serve_http
from tests.unit.conftest import mcp_http_server as mcp_http_server, owned_oauth_key as owned_oauth_key
from tests.unit.test_oauth_acceptance_http import oauth_peers as oauth_peers
from tests.unit.test_tasks_native_peer import NativeTasksPeer


pytestmark = [pytest.mark.apps_browser, pytest.mark.asyncio, pytest.mark.timeout(120),
    pytest.mark.parametrize('mcp_http_server', [{
        'tls': True, 'oauth': {}, 'extensions': [NativeTasksPeer()], 'apps_tools': True,
        'apps_execution_tools': True, 'app_mutate_visibility': ['model', 'app'],
        'advertised_tool_contracts': {'echo': {'meta': {'ui': {'visibility': ['model']}}}},
    }], indirect=True),
    pytest.mark.parametrize('oauth_peers', [{'web_identity': True, 'refresh': True,
        'no_cimd': True, 'dynamic_registration': True, 'refresh_rotate': True}], indirect=True)]


async def boot(config, complete_task=None):
    child = await asyncio.create_subprocess_exec(sys.executable, '-B', '-m',
        'tests.oauth_acceptance.release_round_trip_child', stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    try:
        child.stdin.write((json.dumps(config) + '\n').encode())
        await child.stdin.drain()
        if complete_task is not None:
            checkpoint = await asyncio.wait_for(child.stdout.readline(), 20)
            if not checkpoint:
                _, stderr = await child.communicate()
                pytest.fail(stderr.decode()[-8000:])
            assert json.loads(checkpoint) == {'refreshed': True}
            complete_task()
            child.stdin.write(b'continue\n')
            await child.stdin.drain()
        stdout, stderr = await asyncio.wait_for(child.communicate(), 40)
        assert child.returncode == 0, stderr.decode()[-8000:]
        return child.pid, json.loads(stdout)
    finally:
        if child.returncode is None:
            child.stdin.close()
            try:
                await asyncio.wait_for(child.communicate(), 5)
            except TimeoutError:
                child.terminate()
                await asyncio.wait_for(child.communicate(), 5)


async def test_release_round_trip(oauth_peers, tmp_path, owned_oauth_key):
    peers = oauth_peers
    task = peers.resource.settings['extensions'][0]
    task.created_at = task.last_updated_at = datetime.now(UTC).isoformat()
    task.ttl_ms = 120_000
    identity = FastAPI()
    identity.include_router(public_oauth_router)
    async with serve_http(identity, tmp_path / 'identity', certificate_host='console.example') as peer:
        origin = f'https://console.example:{urlsplit(peer.url).port}'
        identity.state.mcp_oauth_policy = policy = MCPOAuthHostPolicy(console_origin=origin)
        certificate = tmp_path / 'authorities.pem'
        certificate.write_bytes(Path(os.environ['SSL_CERT_FILE']).read_bytes()
            + Path(peer.certificate_file).read_bytes())
        await exercise(peers, task, tmp_path, policy, certificate)


async def exercise(peers, task, tmp_path, policy, certificate):
    resource = peers.resource
    issuer = peers.wire.state
    issuer.redirect_uri = policy.redirect_uri
    config = {'root': str(tmp_path), 'certificate': str(certificate),
        'identity_origin': policy.console_origin, 'selection': {
            'server_url': peers.selection.server_url, 'issuer': peers.selection.issuer,
            'redirect_uri': issuer.redirect_uri,
        },
    }

    first_pid, saved = await boot(config)
    app_effects = ['owned-effect', 'browser-app-once', 'browser-app-once']
    assert resource.witness == app_effects
    assert task.calls.count('started') == 1 and task.status == 'working'
    assert peers.requests.count(('GET', '/authorize')) == peers.requests.count(('POST', '/token')) == 1

    async def rotate_access_token():
        issuer.access_token = 'owned-release-refreshed-access'
        resource.settings['oauth']['access_token'] = issuer.access_token

    peers.options['before_token'] = rotate_access_token

    def complete_task():
        assert peers.requests.count(('POST', '/token')) == 2, 'Restart did not refresh the saved grant'
        task.status = 'completed'
        task.last_updated_at = datetime.now(UTC).isoformat()

    next_pid, result = await boot(config | {'previous': saved}, complete_task)
    assert first_pid != next_pid
    assert result == {'app_tool_called': True, 'retained_task_delivered': True}
    assert resource.witness == app_effects * 2
    assert task.calls.count('started') == 1 and 'get' in task.calls
    assert peers.requests.count(('GET', '/authorize')) == 1
    assert peers.requests.count(('POST', '/token')) == 2
    assert peers.requests.count(('POST', '/register')) == 1
