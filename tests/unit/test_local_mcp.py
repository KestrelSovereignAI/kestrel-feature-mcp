"""Exercise local MCP profiles against an actual SDK subprocess."""

import json
import sys

import pytest
from kestrel_sdk.resources import ResourceOutcomeUnknown
from kestrel_sdk.tools.result import ToolResultStatus

from kestrel_feature_mcp.feature import MCPAgent
from kestrel_feature_mcp.local import LOCAL_PROFILES_FILE
from tests.unit.test_remote_mcp import RegistryHost


PEER = """
import os
from pathlib import Path
from mcp.server.mcpserver import MCPServer

server = MCPServer("local-test")
Path("started").touch()

@server.tool()
def record(value: str) -> str:
    Path("witness").write_text(value)
    return os.environ["K_TEST_PROFILE_VALUE"]

@server.tool()
def exit_while_recording(value: str) -> str:
    with Path("witness").open("a") as witness:
        witness.write(value)
    os._exit(23)

@server.tool()
def unlisted() -> str:
    raise AssertionError("Unlisted tool was invoked")

server.run()
"""


UNSUPPORTED_PEER = """
import json
import sys

for line in sys.stdin:
    request = json.loads(line)
    if "id" not in request:
        continue
    if request["method"] == "initialize":
        response = {"result": {"protocolVersion": "1900-01-01",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "unsupported-peer", "version": "1"}}}
    else:
        response = {"error": {"code": -32601, "message": "Method not found"}}
    print(json.dumps({"jsonrpc": "2.0", "id": request["id"], **response}), flush=True)
"""


@pytest.fixture
def local_profile(tmp_path, monkeypatch):
    path = tmp_path / "profiles.json"
    peer = tmp_path / "peer.py"
    peer.write_text(PEER, encoding="utf-8")
    monkeypatch.setenv(LOCAL_PROFILES_FILE, str(path))
    monkeypatch.setenv("K_TEST_PROFILE_VALUE", "profile value")

    def configure(**overrides):
        profile = {"command": sys.executable, "cwd": str(tmp_path), "args": [str(peer)],
                   "pass_env": ["K_TEST_PROFILE_VALUE"], "tools": ["record", "exit_while_recording"]}
        path.write_text(json.dumps({"did:test:local": {"fixture": {**profile, **overrides}}}), encoding="utf-8")
        return tmp_path

    return configure


async def test_unsupported_protocol_is_a_local_load_failure(local_profile):
    directory = local_profile()
    (directory / "peer.py").write_text(UNSUPPORTED_PEER, encoding="utf-8")
    host = RegistryHost("did:test:local")
    feature = MCPAgent(host)
    try:
        result = await feature.load_tool("local:fixture")
        assert result.status is ToolResultStatus.ERROR, result.to_dict()
        assert "unsupported protocol revision" in result.error
        assert not host.registered and not feature._local_connections
    finally:
        await feature.shutdown()


async def test_local_profile_mounts_only_approved_tools_and_unloads(local_profile):
    directory = local_profile()
    host = RegistryHost("did:test:local")
    feature = MCPAgent(host)
    await feature.initialize()
    try:
        result = await feature.load_tool("local:fixture")
        assert result.status is ToolResultStatus.OK, result.to_dict()
        assert result.data["connection"] == "local:fixture"
        assert result.data["mounted"] == 2
        assert not host.saved
        [wrappers] = host.registered.values()
        assert {tool._real_name for tool in wrappers} == {"record", "exit_while_recording"}
        record = next(tool for tool in wrappers if tool._real_name == "record")
        reply = await record.execute(value="one edit")
        assert reply["status"] == "ok", reply
        assert "profile value" in str(reply)
        assert (directory / "witness").read_text() == "one edit"
        with pytest.raises(ValueError, match="Unknown tool"):
            await record.bound_caller("unlisted")
        listed = await feature.list_tools()
        assert listed.data["local"][0]["connection"] == "local:fixture"
        assert listed.data["local"][0]["tool_count"] == 2
        connection = record.bound_caller.connection
        assert (await feature.unload_tool("local:fixture")).status is ToolResultStatus.OK
        assert not connection.owns_transport
        assert not host.registered
        with pytest.raises(ValueError, match="changed"):
            await record.bound_caller("record", {"value": "unexpected replay"})
    finally:
        await feature.shutdown()


@pytest.mark.parametrize("case", ["other agent", "arguments", "relative command", "missing executable",
                                   "missing catalog tool", "missing environment"])
async def test_local_profile_refusal_keeps_no_handles(local_profile, case):
    profile_options = {
        "relative command": {"command": "python"},
        "missing executable": {"command": "/no-such-mcp-test-server"},
        "missing catalog tool": {"tools": ["absent"]},
        "missing environment": {"pass_env": ["K_TEST_PROFILE_VALUE_MISSING"]},
    }.get(case, {})
    directory = local_profile(**profile_options)
    host = RegistryHost("did:test:other" if case == "other agent" else "did:test:local")
    feature = MCPAgent(host)
    try:
        outcome = await feature.load_tool("local:fixture", args=["--other"] if case == "arguments" else None)
        assert outcome.status is ToolResultStatus.ERROR, outcome.to_dict()
        assert not host.registered and not host.saved
        assert not feature._local_connections
        assert (directory / "started").exists() == (case == "missing catalog tool")
    finally:
        await feature.shutdown()


async def test_local_process_exit_leaves_tool_outcome_unknown(local_profile):
    directory = local_profile()
    host = RegistryHost("did:test:local")
    feature = MCPAgent(host)
    try:
        result = await feature.load_tool("local:fixture")
        assert result.status is ToolResultStatus.OK, result.to_dict()
        [wrappers] = host.registered.values()
        tool = next(tool for tool in wrappers if tool._real_name == "exit_while_recording")
        with pytest.raises(ResourceOutcomeUnknown):
            await tool.bound_caller("exit_while_recording", {"value": "one attempt"})
        assert not tool.bound_caller.is_current
        with pytest.raises(ValueError, match="changed"):
            await tool.bound_caller("exit_while_recording", {"value": "unsafe replay"})
        await host.persist_feature_enablement(
            "mcp_server", "old", "disabled", actor="operator", metadata={"mode": "gateway"}
        )
        listed = await feature.list_tools()
        assert listed.status is ToolResultStatus.PARTIAL
        assert listed.data["saved"] == [
            {"connection": "old", "mode": "gateway", "status": "disabled"}
        ]
        assert listed.data["local"][0]["connected"] is False
        assert (directory / "witness").read_text() == "one attempt"
    finally:
        await feature.shutdown()
    assert not host.registered and not feature._local_connections
