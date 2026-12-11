"""Routing tests for the unified mcp_load_server (#12).

`_gateway_target` decides whether a load goes through the gateway (stdio /
catalog servers) or the per-container path (native-HTTP images), and the
load/unload verbs delegate accordingly. No Docker here — we drive the pure
routing + the gateway delegation against a fake gateway manager.
"""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from kestrel_sdk.tools.result import ToolResultStatus
from kestrel_feature_mcp.feature import MCPAgent, _GATEWAY_OWNER
from tests.unit.test_remote_mcp import RegistryHost


class _FakeHost:
    supports_unconfirmed_tool_outcomes = True
    supports_durable_tool_effects = True

    def __init__(self):
        self.registered: dict = {}

    def register_dynamic_tools(self, owner, tools, *, pin=False, on_registered=None):
        self.registered[owner] = list(tools)
        return len(self.registered[owner])

    def unregister_dynamic_tools(self, owner):
        return len(self.registered.pop(owner, []))


def _feature(*, manager=None, gateway=None, host=None) -> MCPAgent:
    feat = MCPAgent(host if host is not None else _FakeHost())
    feat.manager = manager
    feat.gateway_manager = gateway
    return feat


@pytest.mark.parametrize("producer", ["load_tool", "_load_via_container", "_load_via_gateway", "gateway_enable", "gateway_start"])
async def test_unsupported_execution_host_is_rejected_before_catalog_or_docker(producer, monkeypatch):
    host = _FakeHost()
    host.unregister_dynamic_tools = None
    feature = _feature(host=host, gateway=SimpleNamespace(is_connected=True))

    def reject_io(*args, **kwargs):
        pytest.fail("Unsupported host reached connector acquisition")

    monkeypatch.setattr(feature, "_resolve_load_route", reject_io)
    monkeypatch.setattr(feature, "_ensure_container_manager", reject_io)
    monkeypatch.setattr(feature, "_reject_unknown_servers", reject_io)
    monkeypatch.setattr("kestrel_feature_mcp.feature.check_docker_mcp_available", reject_io)
    result = await getattr(feature, producer)("time")
    assert result.status is ToolResultStatus.ERROR
    assert "governed dynamic tool registry" in result.error


# --- pure routing -----------------------------------------------------------

@pytest.mark.asyncio
async def test_stdio_catalog_name_routes_to_gateway():
    feat = _feature()
    assert await feat._resolve_load_route("time") == ("gateway", "time")
    assert await feat._resolve_load_route("sequentialthinking") == ("gateway", "sequentialthinking")


@pytest.mark.asyncio
async def test_native_sse_catalog_name_routes_to_container_image():
    # test-server is the catalog's only native-SSE image; a name load must run
    # its REAL image, not the bare name (codex P2).
    feat = _feature()
    route, target = await feat._resolve_load_route("test-server")
    assert route == "container"
    assert target == "kestrel-mcp-test-server:latest"


@pytest.mark.asyncio
async def test_image_ref_matching_stdio_entry_routes_to_gateway():
    feat = _feature()
    assert await feat._resolve_load_route("mcp/time:latest") == ("gateway", "time")


@pytest.mark.asyncio
async def test_untagged_stdio_image_ref_still_matches_gateway():
    # `mcp/time` (no :latest) must match the catalog's `mcp/time:latest` (codex P2).
    feat = _feature()
    assert await feat._resolve_load_route("mcp/time") == ("gateway", "time")


@pytest.mark.asyncio
async def test_unknown_image_ref_routes_to_container_as_given():
    feat = _feature()
    assert await feat._resolve_load_route("acme/private-thing:v3") == ("container", "acme/private-thing:v3")


@pytest.mark.asyncio
async def test_bare_name_known_to_catalog_routes_to_gateway():
    feat = _feature()
    feat._known_catalog_servers = AsyncMock(return_value={"postgres", "redis"})
    assert await feat._resolve_load_route("postgres") == ("gateway", "postgres")


@pytest.mark.asyncio
async def test_bare_name_unknown_to_catalog_routes_to_container():
    # Back-compat: a bare local/custom image the catalog doesn't know must NOT
    # be misrouted to the gateway (codex P2).
    feat = _feature()
    feat._known_catalog_servers = AsyncMock(return_value={"postgres"})
    assert await feat._resolve_load_route("my-native-mcp") == ("container", "my-native-mcp:latest")


@pytest.mark.asyncio
async def test_bare_name_unverifiable_catalog_defaults_to_container():
    feat = _feature()
    feat._known_catalog_servers = AsyncMock(return_value=None)  # offline / unverifiable
    assert await feat._resolve_load_route("anything") == ("container", "anything:latest")


# --- load delegation --------------------------------------------------------

@pytest.mark.asyncio
async def test_load_stdio_server_delegates_to_gateway(monkeypatch):
    monkeypatch.setattr("kestrel_feature_mcp.feature.check_docker_mcp_available", lambda: True)
    feat = _feature(manager=MagicMock())
    # No gateway yet -> start() path; bypass catalog validation (offline).
    feat._reject_unknown_servers = AsyncMock(return_value=None)

    started = {}

    class _FakeGatewayMgr:
        def __init__(self, *, connection_factory):
            assert connection_factory == feat._new_mcp_connection
            self.is_connected = False
            self.tools = {}
            self.gateway = SimpleNamespace(requested_servers={"time"})

        async def start(self, servers):
            started["servers"] = servers
            self.is_connected = True
            return [SimpleNamespace(name="get_current_time"), SimpleNamespace(name="convert_time")]

        def get_all_tools(self):
            return [
                {"name": "get_current_time", "description": "d", "inputSchema": {"type": "object"}},
                {"name": "convert_time", "description": "d", "inputSchema": {"type": "object"}},
            ]

        def tool_caller(self):
            async def unexpected_call(*args):
                raise AssertionError("The routing fixture must not execute remote tools")
            return unexpected_call

    monkeypatch.setattr("kestrel_feature_mcp.manager.MCPGatewayManager", _FakeGatewayMgr)

    res = await feat.load_tool("time")
    assert res.status is ToolResultStatus.OK
    assert started["servers"] == ["time"]
    assert "via" in res.data and res.data["via"] == "gateway"
    assert sorted(res.data["new_tools"]) == ["convert_time", "get_current_time"]
    # Aggregate gateway owner is mounted.
    assert _GATEWAY_OWNER in feat.agent.registered


@pytest.mark.asyncio
async def test_load_native_image_uses_container_path(monkeypatch):
    feat = _feature(manager=MagicMock())
    feat._load_via_container = AsyncMock()
    feat._load_via_gateway = AsyncMock()
    await feat.load_tool("acme/native-http-image:latest")
    feat._load_via_container.assert_awaited_once()
    feat._load_via_gateway.assert_not_awaited()


# --- unload symmetry --------------------------------------------------------

@pytest.mark.asyncio
async def test_unload_routes_gateway_server_to_gateway_disable():
    gw = MagicMock()
    gw.is_connected = True
    gw.gateway = SimpleNamespace(requested_servers={"time", "fetch"})
    gw.disable_server = AsyncMock()
    host = RegistryHost()
    await host.persist_feature_enablement("mcp_server", "time", "enabled", actor="test", metadata={"mode": "gateway"})
    feat = _feature(manager=MagicMock(), gateway=gw, host=host)
    feat._mount_gateway_tools = MagicMock(return_value=3)
    feat._reject_unknown_servers = AsyncMock(return_value=None)

    res = await feat.unload_tool("time")
    assert res.status is ToolResultStatus.OK
    feat._reject_unknown_servers.assert_awaited_once_with(["fetch"])
    gw.disable_server.assert_awaited_once_with("time")
    assert res.data["configuration_removed"]
    assert not host.saved


@pytest.mark.asyncio
async def test_unload_accepts_image_alias_for_gateway_server():
    # Loaded as `mcp/time` (-> catalog `time`); unloading by the same image
    # alias must hit the gateway server, not fall through to container unload.
    gw = MagicMock()
    gw.is_connected = True
    gw.gateway = SimpleNamespace(requested_servers={"time", "fetch"})
    gw.disable_server = AsyncMock()
    host = RegistryHost()
    await host.persist_feature_enablement("mcp_server", "time", "enabled", actor="test", metadata={"mode": "gateway"})
    feat = _feature(manager=MagicMock(), gateway=gw, host=host)
    feat._mount_gateway_tools = MagicMock(return_value=2)
    feat._reject_unknown_servers = AsyncMock(return_value=None)

    res = await feat.unload_tool("mcp/time")
    assert res.status is ToolResultStatus.OK
    feat._reject_unknown_servers.assert_awaited_once_with(["fetch"])
    gw.disable_server.assert_awaited_once_with("time")
    assert res.data["configuration_removed"]
    assert not host.saved


@pytest.mark.asyncio
async def test_unload_last_gateway_server_stops_gateway():
    gw = MagicMock()
    gw.is_connected = True
    gw.gateway = SimpleNamespace(requested_servers={"time"})
    gw.stop = AsyncMock()
    feat = _feature(manager=MagicMock(), gateway=gw)
    feat._forget_server = AsyncMock()

    res = await feat.unload_tool("time")
    assert res.status is ToolResultStatus.OK
    gw.stop.assert_awaited_once()
    assert feat.gateway_manager is None
