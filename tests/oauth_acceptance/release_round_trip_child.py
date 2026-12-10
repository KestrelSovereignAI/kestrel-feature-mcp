"""One installed host process in the release round trip. All peers are owned."""

import asyncio
from contextlib import aclosing
import json
import logging
import os
from pathlib import Path
import sys
from types import SimpleNamespace

from fastapi.responses import HTMLResponse, Response
from fastapi.staticfiles import StaticFiles
import kestrel_sovereign
from kestrel_sovereign import server
from kestrel_sovereign.endpoints.mcp_oauth import router as public_oauth_router
from kestrel_sovereign.features.security.permissions import PermissionLevel
from kestrel_sovereign.mcp_oauth import MCPOAuthHostPolicy
from kestrel_sovereign.storage.db import SQLiteBackend
from kestrel_sovereign.testing.fixtures import native_tool_effect_agent
import pytest

from kestrel_feature_mcp.remote import remote_owner
from tests.browser.conftest import REPOSITORY, apps_sandbox_url
from tests.http_peers import serve_http
from tests.oauth_acceptance.refresh_child import install_owned_tls
from tests.unit.test_oauth_credentials import credential_boundary
from tests.unit.test_oauth_runtime_http import authorize, connect
from tests.unit.test_task_app_results import wait_for_observation

SESSION = 'credential-chat'
AGENT = 'did:test:mcp-release-round-trip'


def report(value):
    print(json.dumps(value), flush=True)


async def verify_app(b, origin, name):
    owner = remote_owner(name)
    b.handle = next(handle for handle, registered in b.agent._tool_to_feature.items()
                    if registered == owner and handle.endswith('__app_mutate'))
    await b.permissions.set_permission(owner, b.handle, PermissionLevel.ALLOW)
    env = {key: os.environ[key] for key in ('PATH', 'HOME', 'PLAYWRIGHT_BROWSERS_PATH') if key in os.environ}
    child = await asyncio.create_subprocess_exec('node', 'web/test-support/parent-browser-driver.mjs',
        origin, 'allow', 'oauth-release', cwd=REPOSITORY, env=env,
        stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    try:
        child.stdin.write((json.dumps({'key': b.key}) + '\n').encode())
        await child.stdin.drain()
        line = await asyncio.wait_for(child.stdout.readline(), 15)
        if not line:
            _, stderr = await child.communicate()
            raise AssertionError(stderr.decode()[-6000:])
        assert json.loads(line) == {'event': 'initial-rendered'}
        stdout, stderr = await asyncio.wait_for(child.communicate(b'continue\n'), 25)
        assert child.returncode == 0, stderr.decode()[-6000:]
        result = json.loads(stdout)
        assert result['native_app_ready'] and result['governed_call'] and result['opaque_view']
    finally:
        if child.returncode is None:
            child.terminate()
            await asyncio.wait_for(child.communicate(), 5)


async def install_browser_page(b):
    build = await asyncio.create_subprocess_exec('node', 'web/test-support/parent-browser-build.mjs',
        'host', cwd=REPOSITORY, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    entry, errors = await asyncio.wait_for(build.communicate(), 10)
    assert build.returncode == 0, errors.decode()

    @b.app.get('/')
    async def page():
        return HTMLResponse('<!doctype html><body><script type="module" src="/js/release-app.js"></script>')

    @b.app.get('/js/release-app.js')
    async def app_script():
        return Response(entry, media_type='text/javascript')

    static = Path(kestrel_sovereign.__file__).parent / 'static'
    b.app.mount('/js', StaticFiles(directory=static / 'js'))
    b.app.mount('/shared', StaticFiles(directory=static / 'shared'))
    server._mount_feature_ui_assets(b.app)


async def exercise(b, name, origin, previous):
    echo = b.handle
    await verify_app(b, origin, name)
    snapshot = b.runtime._credentials[name].snapshot
    runtime = b.feature._task_runtime
    if previous is None:
        b.handle = echo
        response = await b.client.post('/api/owned-credential-call')
        assert response.status_code == 200, response.text
        part, = [part['data'] for part in response.json()['parts'] if part['type'] == 'mcp_task']
        record = await runtime.host.store.read_handle(part['handle'])
        assert record is not None
        assert record.phase == 'ATTACHED' and record.envelope['native']['ttlMs'] == 120_000
        return {'connection': name, 'authorization': snapshot.authorization_identity,
                'handle': record.handle, 'reference': part['reference']}

    assert snapshot.authorization_identity == previous['authorization']
    record = await wait_for_observation(runtime, previous['handle'], 'completed')
    assert record.phase == 'SETTLED'
    response = await b.client.get('/api/mcp/task-results/' + record.handle, params={'session_id': SESSION},
        headers={'X-Kestrel-Task-Result': previous['reference']})
    assert response.status_code == 200, response.text
    assert response.json()['result']['content'] == [{'type': 'text', 'text': 'actual deferred result'}]
    return {'app_tool_called': True, 'retained_task_delivered': True}


async def main(config):
    root = Path(config['root'])
    selected = SimpleNamespace(**config['selection'])
    previous = config.get('previous')
    install_owned_tls(selected.server_url, selected.issuer, config['certificate'],
        console=config['identity_origin'])
    with pytest.MonkeyPatch.context() as guard:
        guard.setattr(server, 'SERVE_UI', True)
        factory = native_tool_effect_agent.__wrapped__(root, guard)
        async with aclosing(factory):
            create = await anext(factory)

            async def create_owned(**kwargs):
                return await create(**(kwargs | {'did': AGENT}), connected_backend=SQLiteBackend(str(root / 'release.db')))

            peers = SimpleNamespace(selection=selected)
            fixture = credential_boundary.__wrapped__(peers, root, guard, None, create_owned)
            async with aclosing(fixture):
                b = await anext(fixture)
                await b.host.close()
                b.app.state.mcp_oauth_policy = b.agent._mcp_oauth_host_policy = MCPOAuthHostPolicy(
                    console_origin=config['identity_origin'], network_seconds=3.0, operation_seconds=15.0)
                b.app.include_router(public_oauth_router)
                await install_browser_page(b)
                async with serve_http(b.app, root / 'console') as console:
                    sandbox = apps_sandbox_url.__wrapped__(root, console.url)
                    async with aclosing(sandbox):
                        url = await anext(sandbox)
                        await b.feature.set_config({'oauth': {'enabled': True, 'close_seconds': 2.0},
                            'inputs': {'enabled': True}, 'tasks': True,
                            'apps': {'enabled': True, 'host': {'sandbox_url': url, 'host_origin': console.url}}})
                        b.host, b.runtime = b.feature._oauth_host, b.feature._oauth_runtime
                        b.app.include_router(b.feature.get_router())
                        if previous is None:
                            name = await authorize(b)
                            await connect(b, name)
                        else:
                            name = previous['connection']
                            listing = await b.client.get('/api/mcp/oauth/connections')
                            assert listing.status_code == 200, listing.text
                            [saved] = listing.json()['connections']
                            assert saved['connection_id'] == name and saved['state'] == 'authorized'
                            original = await b.feature._task_runtime.host.store.read_handle(previous['handle'])
                            assert original.phase == 'ATTACHED'
                            await connect(b, name, refresh=True)
                            report({'refreshed': True})
                            assert await asyncio.to_thread(sys.stdin.readline) == 'continue\n'
                        return await exercise(b, name, console.url, previous)


if __name__ == '__main__':
    logging.disable(logging.CRITICAL)
    report(asyncio.run(main(json.loads(sys.stdin.readline()))))
