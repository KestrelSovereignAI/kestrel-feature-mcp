"""Original owner and scheduled observation lifecycle across native HTTPS."""
import asyncio
from contextlib import nullcontext
from datetime import UTC, datetime, timedelta
import sqlite3
from threading import Event
from mcp import types
import pytest
from kestrel_feature_mcp._lifecycle import MCPFeatureClosingError
from kestrel_sovereign.execution_custody import ExecutionCommitOutcomeError
from kestrel_sovereign.mcp_task_store import MCPTaskConflict
from kestrel_sovereign.storage.db.interface import DatabaseError
from kestrel_sovereign.storage.db.native_journal_programs import _NativeJournalSQLiteConnection
from kestrel_sovereign.waits.reconciler import _get_reconciler
from tests.unit.test_oauth_credentials import credential_boundary as credential_boundary
from tests.unit.test_oauth_acceptance_http import oauth_peers as oauth_peers
from tests.unit.test_oauth_runtime_http import authorize, oauth_runtime as oauth_runtime
from tests.unit.test_task_observation import start_task
from tests.unit.test_task_runtime import start, pytestmark


needs_task_sdk = pytest.mark.skipif(not hasattr(types.Request, 'normalize_cache_ttl'),
    reason='requires the released Kestrel MCP SDK')


@needs_task_sdk
@pytest.mark.parametrize('capability, message', [
    ('create_mcp_task_host', 'durable Task host and wait provider'),
    ('supports_mcp_task_maintenance_admission', 'withdrawable Task maintenance admission'),
])
async def test_public_task_configuration_requires_core_task_host(oauth_runtime, monkeypatch, capability, message):
    feature = oauth_runtime.feature
    before = await feature.get_config()
    monkeypatch.setattr(oauth_runtime.agent, capability, None)
    with pytest.raises(TypeError, match=message):
        await feature.set_config({'tasks': True, 'inputs': {'enabled': True}, 'oauth': {'enabled': True}})
    assert await feature.get_config() == before
    assert feature._task_host is None


@needs_task_sdk
async def test_failed_task_maintenance_refuses_connection_and_preserves_cause(oauth_runtime,
        monkeypatch, caplog):
    b = oauth_runtime
    feature = b.feature
    b.agent._mcp_oauth_host_policy = b.app.state.mcp_oauth_policy
    await feature.set_config({'tasks': True, 'inputs': {'enabled': True}, 'oauth': {'enabled': True}})
    host = feature._task_host
    owner = feature._task_maintenance
    failure = DatabaseError('owned Task observation database failure')
    stop = asyncio.Event()

    async def fail_after_authorization(*, observe):
        await stop.wait()
        raise failure

    monkeypatch.setattr(host, 'maintain', fail_after_authorization)
    name = await authorize(b)
    stop.set()
    with pytest.raises(DatabaseError) as stopped:
        await asyncio.wait_for(asyncio.shield(owner), 5)
    assert stopped.value is failure
    assert 'MCP Task maintenance owner failed' in caplog.text

    with pytest.raises(MCPFeatureClosingError) as unavailable:
        await feature.set_config({'tasks': True})
    assert unavailable.value.__cause__ is failure
    response = await b.client.post(f'/api/mcp/oauth/connections/{name}/connect', json={'refresh': False})
    assert response.status_code == 503, response.text
    assert name not in feature._remote_connections

    with pytest.raises(DatabaseError) as first_reopen:
        await feature.initialize()
    assert first_reopen.value is failure
    assert host.retired
    await feature.initialize()
    assert feature._task_host is not host
    assert (await feature.get_config())['tasks'] is True


@needs_task_sdk
async def test_public_task_host_toggle_keeps_original_result_custody(oauth_runtime):
    b = oauth_runtime
    peer = b.peer.resource.settings['extensions'][0]
    peer.created_at = peer.last_updated_at = datetime.now(UTC).isoformat()
    _, original = await start_task(b, configured=True)
    first_host = b.feature._task_host
    await b.feature.shutdown()
    assert first_host.retired
    await b.feature.initialize()
    second_host = b.feature._task_host
    assert second_host is not first_host

    await b.feature.set_config({'tasks': False})
    assert second_host.retired and b.feature._task_host is None
    peer.status = 'completed'
    await b.feature.set_config({'tasks': True})
    renewed = b.feature._task_host
    assert renewed is not second_host
    async with asyncio.timeout(8):
        while True:
            retained = await renewed.store.read_handle(original.handle)
            assert retained.binding == original.binding
            if retained.phase == 'SETTLED':
                break
            await asyncio.sleep(0.05)
    assert retained.observation['status'] == 'completed'
    assert peer.calls.count('started') == 1


@needs_task_sdk
@pytest.mark.parametrize('lost_ack', [False, True], ids=['acknowledged', 'lost'])
async def test_task_shutdown_joins_the_original_observation_commit(oauth_runtime, monkeypatch, lost_ack):
    b = oauth_runtime
    feature = b.feature
    peer = b.peer.resource.settings['extensions'][0]
    peer.created_at = peer.last_updated_at = datetime.now(UTC).isoformat()
    _, task = await start_task(b, configured=True)
    host, maintenance = feature._task_host, feature._task_maintenance
    runtime = feature._task_runtime
    original_native = host.store.backend._connection._conn
    peer.status = 'completed'
    committing_observation, release_ack = Event(), Event()
    committed = asyncio.Event()
    loop = asyncio.get_running_loop()
    original_observe, original_commit = host.store.observe, _NativeJournalSQLiteConnection.commit

    async def observe(*args, **kwargs):
        assert asyncio.current_task() is maintenance
        committing_observation.set()
        try:
            return await original_observe(*args, **kwargs)
        finally:
            committing_observation.clear()

    def commit(native):
        original = native is original_native and committing_observation.is_set()
        result = original_commit(native)
        if original:
            loop.call_soon_threadsafe(committed.set)
            assert release_ack.wait(10), 'Test did not release the original SQLite worker'
            if lost_ack:
                raise sqlite3.OperationalError('Owned SQLite commit acknowledgement was lost')
        return result

    monkeypatch.setattr(host.store, 'observe', observe)
    monkeypatch.setattr(_NativeJournalSQLiteConnection, 'commit', commit)
    shutdown = None
    try:
        await asyncio.wait_for(committed.wait(), 10)
        shutdown = asyncio.create_task(feature.shutdown())
        async with asyncio.timeout(5):
            while not feature._closing:
                await asyncio.sleep(0)
        assert not shutdown.done() and not maintenance.done() and not host.retired
        release_ack.set()
        expected = (pytest.raises(ExecutionCommitOutcomeError, match='transaction outcome is unknown')
            if lost_ack else nullcontext())
        with expected:
            await asyncio.wait_for(asyncio.shield(shutdown), 5)
    finally:
        release_ack.set()
        if shutdown is not None:
            await asyncio.gather(shutdown, return_exceptions=True)

    assert host.retired and maintenance.done()
    assert not runtime.has_observation_owners
    assert feature._task_host is None and feature._input_host is None
    await feature.initialize()
    restored = await feature._task_host.store.read_handle(task.handle)
    assert restored.binding == task.binding and restored.phase == 'SETTLED'
    assert restored.observation['status'] == 'completed'
    assert peer.calls.count('started') == 1


@needs_task_sdk
async def test_shutdown_retires_held_task_http_before_waiting_for_feature_gate(oauth_runtime):
    b = oauth_runtime
    feature = b.feature
    b.app.state.mcp_oauth_policy = b.app.state.mcp_oauth_policy.model_copy(
        update={'network_seconds': 15.0, 'operation_seconds': 30.0})
    peer = b.peer.resource.settings['extensions'][0]
    peer.created_at = peer.last_updated_at = datetime.now(UTC).isoformat()
    started, release = asyncio.Event(), asyncio.Event()

    async def hold_observation(result):
        if 'status' in result:
            started.set()
            await release.wait()
        return result

    peer.before_response = hold_observation
    _, task = await start_task(b, configured=True)
    host, maintenance = feature._task_host, feature._task_maintenance
    runtime = feature._task_runtime
    shutdown = None
    try:
        await asyncio.wait_for(started.wait(), 8)
        original_connection = runtime._observations[task.handle]
        async with feature._lifecycle_transition:
            shutdown = asyncio.create_task(feature.shutdown())
            await asyncio.wait_for(asyncio.shield(maintenance), 5)
            assert not release.is_set()
            assert not original_connection.owns_transport
            assert not runtime.has_observation_owners
            assert not shutdown.done()
    finally:
        release.set()
        if shutdown is not None:
            await asyncio.gather(shutdown, return_exceptions=True)
    await shutdown
    assert host.retired
    assert feature._task_host is None and feature._input_host is None
    assert peer.calls.count('started') == peer.calls.count('get') == 1
    assert 'cancel' not in peer.calls


@needs_task_sdk
async def test_task_shutdown_joins_a_watch_waiting_for_reconcile(oauth_runtime):
    b = oauth_runtime
    feature = b.feature
    peer = b.peer.resource.settings['extensions'][0]
    peer.created_at = peer.last_updated_at = datetime.now(UTC).isoformat()
    _, task = await start_task(b, configured=True)
    host, maintenance = feature._task_host, feature._task_maintenance
    reconciler = _get_reconciler(b.agent)
    lock = reconciler._reconcile_lock
    shutdown = None
    try:
        async with lock:
            async with asyncio.timeout(5):
                while not lock._waiters:
                    await asyncio.sleep(0)
            shutdown = asyncio.create_task(feature.shutdown())
            await asyncio.wait_for(asyncio.shield(shutdown), 3)
            assert lock.locked() and await reconciler._store.get('mcp', task.handle) is None
    finally:
        if shutdown is not None:
            await asyncio.gather(shutdown, return_exceptions=True)
    assert host.retired and maintenance.done()
    assert feature._input_host is None and peer.calls == ['started']


@pytest.mark.parametrize('ordinary', [False, True])
async def test_postcommit_registration_retirement_cannot_be_a_known_tool_failure(
        credential_boundary, mcp_http_server, monkeypatch, ordinary):
    b = credential_boundary
    peer = mcp_http_server.settings['extensions'][0]
    peer.return_ordinary = ordinary
    host = await start(b)
    name = 'settle_initial' if ordinary else 'attach_task'
    original = getattr(host.store, name)
    async def retired_after_real_commit(*args, **kwargs):
        result = await original(*args, **kwargs)
        b.feature._unmount_tools('mcp:credential')
        return result
    monkeypatch.setattr(host.store, name, retired_after_real_commit)
    response = await b.client.post('/api/owned-credential-call')
    row, = await host.store.list_retained()
    assert row.phase == ('SETTLED' if ordinary else 'ATTACHED') and peer.calls == ['started']
    assert response.status_code != 200, 'A real post-commit authority loss was returned as a known tool error'


async def test_maintenance_cannot_release_a_still_running_reservation(
        credential_boundary, monkeypatch):
    b = credential_boundary
    host = await start(b)
    entered, release = asyncio.Event(), asyncio.Event()
    reserve = host.store.reserve
    async def pending(*args, **kwargs):
        entered.set()
        await release.wait()
        return await reserve(*args, **kwargs)
    monkeypatch.setattr(host.store, 'reserve', pending)
    operation = asyncio.create_task(b.client.post('/api/owned-credential-call'))
    try:
        await asyncio.wait_for(entered.wait(), 5)
        assert await host.store.database.fetchone('SELECT COUNT(*) FROM mcp_task_records') == (0,)
        await host.maintain()
        retained_during_admission = len(b.agent._explored_features['mcp:credential'].task_holds)
        release.set()
        result = await asyncio.wait_for(operation, 5)
        assert result.status_code == 200, result.text
        assert retained_during_admission == 1, 'Maintenance released an in-flight pre-record owner hold'
        assert len(b.agent._explored_features['mcp:credential'].task_holds) == 1
    finally:
        release.set()
        await asyncio.gather(operation, return_exceptions=True)


async def test_terminal_sweep_cannot_release_a_commit_before_its_publication_lease_transfer(
        credential_boundary, mcp_http_server, monkeypatch):
    b = credential_boundary
    mcp_http_server.settings['extensions'][0].return_ordinary = True
    host = await start(b)
    settle = host.store.settle_initial
    retained = []
    async def maintenance_after_real_commit(*args, **kwargs):
        actual = await settle(*args, **kwargs)
        await host.maintain()
        retained.append(len(b.agent._explored_features['mcp:credential'].task_holds))
        return actual
    monkeypatch.setattr(host.store, 'settle_initial', maintenance_after_real_commit)
    response = await b.client.post('/api/owned-credential-call')
    assert response.status_code == 200, response.text
    assert retained == [1], 'Terminal sweep released an active commit before its actual engine lease transfer'
    assert not b.agent._explored_features['mcp:credential'].task_holds


async def test_an_admitted_response_winning_expiry_does_not_withdraw_the_native_host(
        credential_boundary, mcp_http_server, monkeypatch):
    b = credential_boundary
    peer = mcp_http_server.settings['extensions'][0]
    peer.require_input = True
    await b.feature.set_config({'inputs': {'enabled': True, 'host': {'retention_seconds': 1.0}}})
    await b.feature._start_tasks({'maintenance_seconds': 0.1})
    b.app.include_router(b.feature.get_router())
    host = b.feature._task_host
    clock = [host.input_host.authority.clock()]
    host.input_host.authority.clock = lambda: clock[0]
    assert (await b.client.post('/api/owned-credential-connect')).status_code == 200
    assert (await b.client.post('/api/owned-credential-call')).status_code == 200
    pending = await b.client.get('/api/mcp/inputs', params={'session_id': 'credential-chat'})
    row, = pending.json()['inputs']
    resumed, let_resume = asyncio.Event(), asyncio.Event()
    expiring, let_expire, cycle = asyncio.Event(), asyncio.Event(), asyncio.Event()
    original_resume, original_expire, original_maintain = host.joint.resume, host.joint.close_expired, host.maintain
    async def held_resume(*args, **kwargs):
        resumed.set()
        await let_resume.wait()
        return await original_resume(*args, **kwargs)
    async def held_expire(*args, **kwargs):
        expiring.set()
        await let_expire.wait()
        return await original_expire(*args, **kwargs)
    async def observed_maintain(*, observe):
        try:
            return await original_maintain(observe=observe)
        finally:
            if expiring.is_set():
                cycle.set()
    monkeypatch.setattr(host.joint, 'resume', held_resume)
    monkeypatch.setattr(host.joint, 'close_expired', held_expire)
    monkeypatch.setattr(host, 'maintain', observed_maintain)
    operation = asyncio.create_task(b.client.post('/api/mcp/inputs/' + row['request_id'] + '/responses',
        params={'session_id': 'credential-chat'}, json={'revision': row['revision'],
            'operation_id': 'owned-before-expiry-response',
            'responses': {'form': {'action': 'accept', 'content': {'label': 'native input'}}}}))
    maintenance = b.feature._task_maintenance
    try:
        await asyncio.wait_for(resumed.wait(), 5)
        clock[0] += timedelta(seconds=2)
        await asyncio.wait_for(expiring.wait(), 5)
        let_resume.set()
        result = await asyncio.wait_for(operation, 5)
        assert result.status_code == 200 and result.json()['state'] == 'RESOLVED', result.text
        let_expire.set()
        await asyncio.wait_for(cycle.wait(), 5)
        assert not maintenance.done(), 'A benign committed response/expiry race terminated the native Task host'
        host.require_current()
    finally:
        let_resume.set()
        let_expire.set()
        await asyncio.gather(operation, return_exceptions=True)
        failure = maintenance.exception() if maintenance.done() and not maintenance.cancelled() else None
        try:
            await b.feature._close_tasks()
        except MCPTaskConflict as error:
            # Observe precisely this reproduction's original worker error;
            # it must not become a second teardown error masking the oracle.
            assert error is failure
