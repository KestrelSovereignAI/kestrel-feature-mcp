"""MCP server enablement persistence (#1979 PR4): enable/disable persist
mcp_server deltas via the host foundation, and on_agent_ready
auto-restores them on restart. No Docker required — the host API + gateway are
recorded; the registry uses Core and the tests verify persist/forget/restore wiring."""

from __future__ import annotations

from contextlib import asynccontextmanager
from unittest.mock import AsyncMock, MagicMock
from types import SimpleNamespace

import pytest

import kestrel_feature_mcp.feature as feat_mod
from kestrel_feature_mcp.feature import MCPAgent
from kestrel_sdk.tools.result import ToolResult
from tests.unit.test_mcp_core_registry import CoreRegistryHost


@asynccontextmanager
async def core_enablement_agent(tmp_path, monkeypatch, did):
    from kestrel_sovereign.a2a.stores.unified.feature_enablement_store import FeatureEnablementStore
    from kestrel_sovereign.kestrel_agent import KestrelAgent
    from kestrel_sovereign.llm.service import LLMService
    from kestrel_sovereign.storage.db.sqlite import SQLiteBackend

    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")
    store_path = str(tmp_path / "enablement.db")
    agent = KestrelAgent(did=did, storage_path=str(tmp_path / "agent.db"),
        allowed_features=set(), sync_enabled=False, llm_service=LLMService(agent_data_dir=tmp_path))
    backend = SQLiteBackend(store_path)
    try:
        await backend.connect()
        store = FeatureEnablementStore(backend)
        await store.initialize()
        agent._feature_enablement_store = store
        yield agent, backend
    finally:
        await backend.close()
        await agent.llm_service.close()


@pytest.mark.parametrize("mode", ["container", "gateway", "remote"])
async def test_saved_only_mcp_connection_can_be_listed_and_removed(tmp_path, monkeypatch, mode):
    from kestrel_sovereign.a2a.stores.unified.feature_enablement_store import FeatureEnablementStore
    from kestrel_sovereign.storage.db.sqlite import SQLiteBackend

    name = "mcp-remote-obsolete" if mode == "remote" else "obsolete-connector"
    async with core_enablement_agent(tmp_path, monkeypatch, "did:test:saved-only") as (agent, _backend):
        await agent.persist_feature_enablement("mcp_server", name, "enabled", metadata={
            "mode": mode, "old_configuration": "must-not-appear-in-inventory",
        })
        feature = MCPAgent(agent)
        inventory = await feature.list_tools()
        assert name in inventory.confirmation
        assert "must-not-appear-in-inventory" not in str(inventory.to_dict())
        [entry] = inventory.data["saved"]
        assert entry["status"] == {
            "container": "unavailable: Saved container configuration is missing a valid image reference",
            "gateway": "saved but unavailable",
            "remote": "unavailable: Unsupported saved remote authentication or configuration",
        }[mode]
        removed = await feature.unload_tool(name)
        assert removed.status.name == "OK", removed.to_dict()
        assert removed.data["configuration_removed"] is True
        assert not removed.data["stopped"]
        assert (await feature.unload_tool(name)).status.name == "ERROR"

    reopened = SQLiteBackend(str(tmp_path / "enablement.db"))
    try:
        await reopened.connect()
        assert await FeatureEnablementStore(reopened).get_deltas(agent.did, "mcp_server") == []
    finally:
        await reopened.close()


async def test_saved_oauth_grant_requires_the_authenticated_panel(tmp_path, monkeypatch):
    async with core_enablement_agent(tmp_path, monkeypatch, "did:test:private-saved-oauth") as (agent, _backend):
        name = "mcp-remote-saved-oauth"
        await agent.persist_feature_enablement("mcp_server", name, "enabled", metadata={
            "mode": "remote", "auth": "oauth", "url": "https://owned.test/mcp", "grant": "0" * 64,
        })
        feature = MCPAgent(agent)
        inventory = await feature.list_tools()
        assert inventory.data["saved"] == []
        assert name not in inventory.confirmation
        result = await feature.unload_tool(name)
        assert result.status.name == "ERROR" and "authenticated MCP connection panel" in result.error
        assert await feature._read_server_delta(name) is not None


@pytest.mark.parametrize("gateway_stop", [False, True])
async def test_saved_only_unload_reports_no_owned_runtime_when_the_store_retains_the_row(tmp_path, monkeypatch, gateway_stop):
    async with core_enablement_agent(tmp_path, monkeypatch, "did:test:saved-only-failure") as (agent, backend):
        await agent.persist_feature_enablement("mcp_server", "time", "enabled", metadata={"mode": "gateway"})
        await backend.execute_script('''
            CREATE TRIGGER refuse_saved_gateway_delete BEFORE DELETE ON feature_enablement
            BEGIN SELECT RAISE(IGNORE); END;
        ''')
        feature = MCPAgent(agent)
        result = await feature.gateway_stop() if gateway_stop else await feature.unload_tool("time")
        assert result.status.name == "ERROR", result.to_dict()
        assert "No owned runtime to retire" in result.error
        assert not result.data["configuration_removed"] and not result.data["stopped"]
        assert await feature._read_server_delta("time") is not None


def _host(*, with_persistence=True):
    host = CoreRegistryHost()
    host.did = host.agent_id = "did:test:manager"
    if with_persistence:
        host.persist_feature_enablement = AsyncMock()
        host.clear_feature_enablement = AsyncMock()
        host.get_enablement_deltas = AsyncMock(return_value=[])
    return host


def _feature(host=None, *, manager=None, gateway=None) -> MCPAgent:
    feat = MCPAgent(host if host is not None else _host())
    feat.manager = manager
    feat.gateway_manager = gateway
    return feat


class TestPersistHelpers:
    @pytest.mark.asyncio
    async def test_persist_server_writes_delta(self):
        from tests.unit.test_remote_mcp import RegistryHost
        host = RegistryHost()
        host.persist_feature_enablement = AsyncMock(wraps=host.persist_feature_enablement)
        feat = _feature(host)
        assert await feat._persist_server("fetch", "enabled", metadata={"mode": "gateway"})
        assert host.saved["fetch"]["metadata"] == {"mode": "gateway"}
        host.persist_feature_enablement.assert_awaited_once()
        args, kwargs = host.persist_feature_enablement.await_args
        assert args[0] == "mcp_server" and args[1] == "fetch" and args[2] == "enabled"
        assert kwargs["metadata"] == {"mode": "gateway"}

    @pytest.mark.asyncio
    async def test_forget_server_clears_delta(self):
        from tests.unit.test_remote_mcp import RegistryHost

        host = RegistryHost()
        await host.persist_feature_enablement("mcp_server", "fetch", "enabled", actor="test", metadata=None)
        feat = _feature(host)
        assert await feat._forget_server("fetch")
        assert not await feat._forget_server("fetch")

    @pytest.mark.asyncio
    async def test_no_persistence_support_is_noop(self):
        feat = _feature(_host(with_persistence=False))
        assert feat._supports_enablement_persistence() is False
        # must not raise
        await feat._persist_server("fetch", "enabled")
        assert (await feat.gateway_stop()).status.name == "OK"


class TestGatewayDesiredPersistence:
    @pytest.mark.asyncio
    async def test_reconcile_forgets_replaced_servers(self):
        # Prior gateway had fetch+old; new gateway_start is just [time] -> persist
        # 'time', forget fetch+old (so a restart restores only the current set).
        from tests.unit.test_remote_mcp import RegistryHost
        host = RegistryHost()
        host.saved = {
            row["name"]: row for row in [
                {"name": "fetch", "state": "enabled", "metadata": {"mode": "gateway"}},
                {"name": "old", "state": "enabled", "metadata": {"mode": "gateway"}},
                {"name": "keepc", "state": "enabled", "metadata": {"mode": "container"}},
            ]
        }
        host.persist_feature_enablement = AsyncMock(wraps=host.persist_feature_enablement)
        host.clear_feature_enablement = AsyncMock(wraps=host.clear_feature_enablement)
        feat = _feature(host)
        assert await feat._reconcile_gateway_persistence(["time"])
        assert set(host.saved) == {"time", "keepc"}
        forgot = {c.args[1] for c in host.clear_feature_enablement.await_args_list}
        assert forgot == {"fetch", "old"}  # container 'keepc' untouched
        persisted = {c.args[1] for c in host.persist_feature_enablement.await_args_list}
        assert persisted == {"time"}


class TestRestoreOnStartup:
    @pytest.mark.asyncio
    async def test_restore_gateway_servers(self, monkeypatch):
        monkeypatch.setattr(feat_mod, "check_docker_mcp_available", lambda: True)
        host = _host()
        host.get_enablement_deltas = AsyncMock(return_value=[
            {"name": "fetch", "state": "enabled", "metadata": {"mode": "gateway"}},
            {"name": "time", "state": "enabled", "metadata": {"mode": "gateway"}},
            {"name": "old", "state": "disabled", "metadata": {"mode": "gateway"}},
        ])
        feat = _feature(host)
        feat.gateway_start = AsyncMock(return_value=ToolResult.ok("Gateway started"))
        await feat.on_agent_ready(host)
        feat.gateway_start.assert_awaited_once()
        # only the enabled gateway servers, comma-joined
        assert set(feat.gateway_start.await_args[0][0].split(",")) == {"fetch", "time"}

    @pytest.mark.asyncio
    async def test_restore_container_servers(self, monkeypatch):
        from kestrel_feature_mcp.manager import container_name_for_image

        monkeypatch.setattr(feat_mod, "check_docker_mcp_available", lambda: False)
        host = _host()
        host.get_enablement_deltas = AsyncMock(return_value=[
            {"name": container_name_for_image("org/img:1", host.agent_id), "state": "enabled",
             "metadata": {"mode": "container", "image": "org/img:1", "args": None}},
        ])
        feat = _feature(host, manager=SimpleNamespace(owner_did=host.agent_id))
        feat._load_via_container = AsyncMock(return_value=ToolResult.ok("Container loaded"))
        await feat.on_agent_ready(host)
        feat._load_via_container.assert_awaited_once_with("org/img:1", None)

    @pytest.mark.asyncio
    @pytest.mark.parametrize("saved_name", ["mcp-org-img-1", "another-agents-resource"])
    async def test_restore_refuses_an_identifier_outside_the_agents_namespace(self, saved_name, caplog):
        host = _host()
        host.get_enablement_deltas.return_value = [
            {"name": saved_name, "state": "enabled", "metadata": {"mode": "container", "image": "org/img:1"}},
        ]
        feat = _feature(host, manager=SimpleNamespace(owner_did=host.agent_id))
        feat._load_via_container = AsyncMock(return_value=ToolResult.ok("Container loaded"))
        await feat.on_agent_ready(host)
        feat._load_via_container.assert_not_awaited()
        host.persist_feature_enablement.assert_not_awaited()
        assert "connection identifier does not match this agent" in caplog.text

    @pytest.mark.asyncio
    async def test_restore_uses_the_initialized_managers_identity(self):
        from kestrel_feature_mcp.manager import container_name_for_image

        host = _host()
        manager = SimpleNamespace(owner_did="did:test:bound-manager")
        host.get_enablement_deltas.return_value = [{
            "name": container_name_for_image("org/img:1", manager.owner_did),
            "state": "enabled", "metadata": {"mode": "container", "image": "org/img:1"},
        }]
        feature = _feature(host, manager=manager)
        feature._load_via_container = AsyncMock(return_value=ToolResult.ok("Container loaded"))
        await feature.on_agent_ready(host)
        feature._load_via_container.assert_awaited_once_with("org/img:1", None)

    @pytest.mark.asyncio
    async def test_restore_reports_an_unavailable_container_manager(self, caplog):
        host = _host()
        host.get_enablement_deltas.return_value = [{
            "name": "saved-container", "state": "enabled",
            "metadata": {"mode": "container", "image": "org/img:1"},
        }]
        feature = _feature(host)
        feature._ensure_container_manager = AsyncMock(return_value=False)
        feature._load_via_container = AsyncMock(return_value=ToolResult.ok("Container loaded"))
        await feature.on_agent_ready(host)
        feature._ensure_container_manager.assert_awaited_once()
        feature._load_via_container.assert_not_awaited()
        assert "agent-bound container manager is unavailable" in caplog.text

    @pytest.mark.asyncio
    async def test_restore_noop_when_no_deltas(self):
        host = _host()
        host.get_enablement_deltas = AsyncMock(return_value=[])
        feat = _feature(host)
        feat.gateway_start = AsyncMock(return_value=ToolResult.ok("Gateway started"))
        feat._load_via_container = AsyncMock(return_value=ToolResult.ok("Container loaded"))
        await feat.on_agent_ready(host)
        feat.gateway_start.assert_not_awaited()
        feat._load_via_container.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_restore_noop_without_persistence(self):
        feat = _feature(_host(with_persistence=False))
        # must not raise even though there's no store
        await feat.on_agent_ready(feat.agent)


class TestGatewayStopDisables:
    @pytest.mark.asyncio
    async def test_stop_clears_gateway_persistence(self):
        # stop = explicit disable: forget gateway-mode servers, leave containers.
        from tests.unit.test_remote_mcp import RegistryHost

        host = RegistryHost()
        for name, mode in [("fetch", "gateway"), ("time", "gateway"), ("c1", "container")]:
            await host.persist_feature_enablement("mcp_server", name, "enabled", actor="test", metadata={"mode": mode})
        gw = MagicMock()
        gw.is_connected = True
        gw.stop = AsyncMock()
        feat = _feature(host, gateway=gw)
        res = await feat.gateway_stop()
        assert res.status.name == "OK"
        assert set(res.data["removed_saved_connections"]) == {"fetch", "time"}
        assert set(host.saved) == {"c1"}

    @pytest.mark.asyncio
    async def test_stop_clears_even_when_not_connected(self):
        # The off switch must work when the gateway isn't currently connected
        # (Docker absent, crash, or stale deltas) — else auto-restore is stuck on.
        from tests.unit.test_remote_mcp import RegistryHost

        host = RegistryHost()
        await host.persist_feature_enablement("mcp_server", "fetch", "enabled", actor="test", metadata={"mode": "gateway"})
        feat = _feature(host, gateway=None)  # not connected
        res = await feat.gateway_stop()
        assert res.status.name == "OK" and res.data["configuration_removed"] and not res.data["stopped"]
        assert not host.saved


class TestUnloadForgets:
    @pytest.mark.asyncio
    async def test_unload_clears_persistence(self):
        from tests.unit.test_remote_mcp import RegistryHost

        host = RegistryHost()
        await host.persist_feature_enablement("mcp_server", "mcp_fetch_abc", "enabled", actor="test", metadata=None)
        feat = _feature(host)
        assert (await feat.unload_tool("mcp_fetch_abc")).data["configuration_removed"]
        assert not host.saved


@pytest.mark.asyncio
async def test_gateway_reports_requests_and_observed_tools_without_invented_readiness(monkeypatch):
    from tests.unit.test_remote_mcp import RegistryHost

    monkeypatch.setattr(feat_mod, "check_docker_mcp_available", lambda: True)
    gateway = MagicMock()
    gateway.is_connected = True
    gateway.start = AsyncMock(return_value=[SimpleNamespace(name="fetch")])
    gateway.gateway = SimpleNamespace(requested_servers={"fetch", "sqlite"})
    monkeypatch.setattr("kestrel_feature_mcp.manager.MCPGatewayManager", lambda *, connection_factory: gateway)
    host = RegistryHost()
    feature = _feature(host)
    feature._reject_unknown_servers = AsyncMock(return_value=None)
    feature._mount_gateway_tools = MagicMock(return_value=1)
    result = await feature.gateway_start("fetch,sqlite")
    assert result.data["requested"] == ["fetch", "sqlite"]
    assert result.data["tools"] == ["fetch"]
    assert "enabled" not in result.data and "not_enabled" not in result.data
    assert "Gateway enabled" not in result.confirmation
    inventory = await feature.list_tools()
    assert inventory.data["saved"] == [
        {"connection": name, "mode": "gateway", "status": "requested by the connected gateway"}
        for name in ("fetch", "sqlite")
    ]


@pytest.mark.asyncio
async def test_explicit_stop_retires_a_disconnected_gateway_owner():
    gateway = SimpleNamespace(is_connected=False, stop=AsyncMock())
    feature = _feature(manager=MagicMock(), gateway=gateway)
    feature._unmount_tools = MagicMock()
    await feature.gateway_stop()
    gateway.stop.assert_awaited_once()
    assert feature.gateway_manager is None


async def test_gateway_reconcile_read_failure_preserves_rows_and_refuses_writes():
    from kestrel_sdk.storage.database import DatabaseError
    from tests.unit.test_remote_mcp import RegistryHost

    host = RegistryHost()
    host.saved["fetch"] = {"name": "fetch", "state": "enabled", "metadata": {"mode": "gateway"}}
    original = dict(host.saved)
    failure = DatabaseError("cannot read saved gateway configuration")
    host.get_enablement_deltas = AsyncMock(side_effect=failure)
    host.persist_feature_enablement = AsyncMock(wraps=host.persist_feature_enablement)
    host.clear_feature_enablement = AsyncMock(wraps=host.clear_feature_enablement)
    feature = _feature(host)
    with pytest.raises(DatabaseError) as raised:
        await feature._reconcile_gateway_persistence(["time"])
    assert raised.value is failure
    host.persist_feature_enablement.assert_not_awaited()
    host.clear_feature_enablement.assert_not_awaited()
    assert host.saved == original


async def test_gateway_reconcile_requires_the_complete_saved_server_set():
    from kestrel_feature_mcp.remote import RemoteMCPError
    from tests.unit.test_remote_mcp import RegistryHost

    host = RegistryHost()
    host.saved["old"] = {"name": "old", "state": "enabled", "metadata": {"mode": "gateway"}}
    host.clear_feature_enablement = AsyncMock()
    feature = _feature(host)
    with pytest.raises(RemoteMCPError, match="did not remove saved MCP enablement"):
        await feature._reconcile_gateway_persistence(["time"])
    assert set(host.saved) == {"old"}


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["gateway", "container"])
async def test_restore_rejects_unsupported_host_before_docker_acquisition(mode, monkeypatch, caplog):
    from copy import deepcopy
    from tests.unit.test_remote_mcp import RegistryHost

    host = RegistryHost()
    host.supports_unconfirmed_tool_outcomes = False
    host.saved["saved-server"] = {
        "name": "saved-server", "state": "enabled",
        "metadata": {"mode": mode, "image": "org/img:1"},
    }
    saved = deepcopy(host.saved)
    feature = MCPAgent(host)

    def unexpected_docker_probe():
        raise AssertionError("Unsupported host reached Docker availability probe")

    async def unexpected_container_manager():
        raise AssertionError("Unsupported host reached container manager acquisition")

    monkeypatch.setattr(feat_mod, "check_docker_mcp_available", unexpected_docker_probe)
    feature._ensure_container_manager = unexpected_container_manager
    await feature.on_agent_ready()
    assert "Cannot restore MCP Docker servers" in caplog.text
    assert "unconfirmed tool outcomes (Core 0.62.2 or newer)" in caplog.text
    assert host.saved == saved and not host.registered
    assert feature.manager is None and feature.gateway_manager is None


@pytest.mark.parametrize(("result", "level", "message"), [
    (ToolResult.ok("all handles registered"), "INFO", "Restored"),
    (ToolResult.partial("one handle registered", "registry capacity exceeded"), "WARNING", "Partially restored"),
    (ToolResult.failed("catalog rejected"), "ERROR", "Failed to restore"),
])
def test_restore_result_reporting_preserves_loader_outcome(result, level, message, caplog):
    import logging

    caplog.set_level(logging.INFO, logger="kestrel_feature_mcp.feature")
    feat_mod._report_restore_result("MCP container from image org/img:1", result)
    record, = caplog.records
    assert record.levelname == level
    assert record.getMessage().startswith(message + " MCP container from image org/img:1")
    assert result.confirmation is None or result.confirmation not in record.getMessage()
    if result.error:
        assert result.error in record.getMessage()


@pytest.mark.parametrize("result", [
    ToolResult.ok("catalog-name\nFORGED-LOG-ENTRY" * 1000),
    ToolResult.partial("catalog-name\nFORGED-LOG-ENTRY" * 1000, "registry capacity exceeded"),
])
def test_restore_logging_does_not_echo_untrusted_catalog_confirmation(result, caplog):
    import logging

    caplog.set_level(logging.INFO, logger="kestrel_feature_mcp.feature")
    feat_mod._report_restore_result("remote MCP owned-opaque-connection", result)
    record, = caplog.records
    message = record.getMessage()
    assert result.confirmation not in message
    assert "\n" not in message
    assert len(message) < 256
    if result.error:
        assert result.error in message
