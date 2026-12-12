"""
Integration tests for MCP Tool Manager.

Tests the dynamic loading and execution of MCP tools via Docker.
Uses REAL Docker containers and REAL MCP SDK connections.
"""

import pytest
import pytest_asyncio
import asyncio
import os
import tempfile
import shutil
from pathlib import Path
from threading import Event
import logging
from contextlib import AsyncExitStack, asynccontextmanager, closing
import uuid

from kestrel_feature_mcp.manager import MCPToolManager

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Test image
TEST_IMAGE = "kestrel-mcp-test-server"

@pytest.fixture
def check_docker():
    """Skip test if Docker is not available."""
    import docker

    try:
        with closing(docker.from_env()) as client:
            client.ping()
    except docker.errors.DockerException as e:
        if os.environ.get("CI") == "true":
            pytest.fail(f"Docker is required for the selected connector tests: {e}")
        pytest.skip(f"Docker not available: {e}")

@pytest_asyncio.fixture
async def build_test_image(check_docker):
    """Build the test MCP server image."""
    import docker

    tag = f"{TEST_IMAGE}:test-{uuid.uuid4().hex}"
    context = Path(__file__).parent / "mcp_test_server"
    with closing(docker.from_env()) as client:
        await asyncio.to_thread(client.images.build, path=str(context), tag=tag, rm=True)
        try:
            yield tag
        finally:
            await asyncio.to_thread(client.images.remove, tag)

@pytest_asyncio.fixture
async def mcp_manager(check_docker):
    """MCPToolManager instance for testing."""
    async with _owned_manager("did:test:manager") as manager:
        yield manager


@asynccontextmanager
async def _owned_manager(owner_did):
    manager = await MCPToolManager.create(owner_did=owner_did)
    try:
        yield manager
    finally:
        async with AsyncExitStack() as cleanup:
            cleanup.push_async_callback(manager.aclose)
            for name in manager.owned_containers:
                cleanup.push_async_callback(manager.stop_tool, name)


@pytest.mark.asyncio
@pytest.mark.docker
@pytest.mark.timeout(60)
async def test_agents_with_the_same_image_keep_independent_processes_through_reload_and_failure(build_test_image):
    from kestrel_feature_mcp.manager import ContainerOwnershipError

    identity = uuid.uuid4().hex
    async with (_owned_manager(f"did:test:first-{identity}") as first,
                _owned_manager(f"did:test:second-{identity}") as second):
        first_name = await first.start_tool_container(build_test_image)
        second_name = await second.start_tool_container(build_test_image)
        await first.connect_to_tool(first_name)
        await second.connect_to_tool(second_name)
        first_container = first.owned_containers[first_name]["container"]
        second_container = second.owned_containers[second_name]["container"]
        assert first_name != second_name
        assert first_container.id != second_container.id
        for container in (first_container, second_container):
            assert {binding["HostIp"] for binding in container.ports["8000/tcp"]} == {"127.0.0.1"}

        with pytest.raises(ContainerOwnershipError):
            await second.start_tool_container(build_test_image, container_name=first_name)
        with pytest.raises(ContainerOwnershipError):
            await second.connect_to_tool(first_name)
        assert (await first.call_tool(first_name, "echo", {"text": "ownership intact"})).content[0].text == "Echo: ownership intact"

        await first.start_tool_container(build_test_image)
        await first.connect_to_tool(first_name)
        assert (await second.call_tool(second_name, "echo", {"text": "after peer reload"})).content[0].text == "Echo: after peer reload"

        changed = await asyncio.to_thread(first_container.exec_run, [
            "python", "-c",
            "from pathlib import Path; Path('/app/server.py').write_text('raise SystemExit(23)\\n')",
        ])
        assert changed.exit_code == 0, changed.output
        with pytest.raises(RuntimeError, match="exited unexpectedly"):
            await first.start_tool_container(build_test_image)
        assert await first.stop_tool(first_name)
        await asyncio.to_thread(second_container.reload)
        assert second_container.status == "running"
        assert (await second.call_tool(second_name, "echo", {"text": "after peer unload"})).content[0].text == "Echo: after peer unload"


@pytest.mark.asyncio
@pytest.mark.docker
@pytest.mark.timeout(60)
async def test_new_manager_restores_its_existing_labeled_container(build_test_image):
    owner = f"did:test:restore-{uuid.uuid4().hex}"
    async with _owned_manager(owner) as earlier, _owned_manager(owner) as restored:
        name = await earlier.start_tool_container(build_test_image)
        container_id = earlier.owned_containers[name]["container"].id
        assert await restored.start_tool_container(build_test_image) == name
        assert restored.owned_containers[name]["container"].id == container_id
        await restored.connect_to_tool(name)
        assert (await restored.call_tool(name, "echo", {"text": "restored"})).content[0].text == "Echo: restored"


@pytest.mark.asyncio
@pytest.mark.docker
@pytest.mark.timeout(60)
async def test_running_container_rejects_changed_launch_settings(build_test_image, tmp_path):
    owner = f"did:test:launch-settings-{uuid.uuid4().hex}"
    environment = {"KESTREL_TEST_VALUE": "launch-one"}
    volumes = {str(tmp_path): {"bind": "/fixture", "mode": "ro"}}
    async with _owned_manager(owner) as manager:
        name = await manager.start_tool_container(build_test_image, environment=environment, volumes=volumes)
        assert await manager.start_tool_container(
            build_test_image, command=["python", "server.py"], environment=environment, volumes=volumes,
        ) == name
        await manager.connect_to_tool(name)
        container = manager.owned_containers[name]["container"]
        started = container.attrs["State"]["StartedAt"]
        settings = {"environment": environment, "volumes": volumes}
        for changes in (
            {"command": ["/kestrel-test-missing-command"]},
            {"environment": {}},
            {"environment": {"KESTREL_TEST_VALUE": "launch-two"}},
            {"volumes": {}},
            {"volumes": {str(tmp_path): {"bind": "/fixture", "mode": "rw"}}},
        ):
            with pytest.raises(RuntimeError, match="different launch settings"):
                await manager.start_tool_container(build_test_image, **(settings | changes))
            await asyncio.to_thread(container.reload)
            assert container.attrs["State"]["StartedAt"] == started
        assert environment == {"KESTREL_TEST_VALUE": "launch-one"}
        assert (await manager.call_tool(name, "echo", {"text": "still original"})).content[0].text == "Echo: still original"


@pytest.mark.docker
@pytest.mark.timeout(60)
@pytest.mark.parametrize("store_failure,runtime_failure", [(False, False), (True, False), (False, True), (True, True)])
async def test_container_unload_reports_store_and_runtime_outcomes(build_test_image, tmp_path, monkeypatch, store_failure, runtime_failure):
    from docker.errors import NotFound
    from kestrel_feature_mcp.feature import MCPAgent
    from kestrel_sdk.tools.result import ToolResultStatus
    from tests.unit.test_mcp_persistence import core_enablement_agent

    did = f"did:test:unload-{uuid.uuid4().hex}"
    async with core_enablement_agent(tmp_path, monkeypatch, did) as (agent, backend), _owned_manager(did) as manager:
        feature = MCPAgent(agent)
        feature.manager = manager
        first = await feature.load_tool(build_test_image)
        assert first.status is ToolResultStatus.OK, first.to_dict()
        name = first.data["container"]
        original = manager.owned_containers[name]["container"]
        changed = await feature.load_tool(build_test_image, args=["/kestrel-test-missing-command"])
        assert changed.status is ToolResultStatus.ERROR and "different launch settings" in changed.error
        [saved] = await agent.get_enablement_deltas("mcp_server")
        assert saved["metadata"]["args"] is None
        assert manager.owned_containers[name]["connection"].is_connected

        if store_failure:
            await backend.execute_script('''
                CREATE TRIGGER refuse_mcp_delete BEFORE DELETE ON feature_enablement
                BEGIN SELECT RAISE(IGNORE); END;
            ''')

        async def refuse_remove(container_name, container):
            assert container_name == name and container.id == original.id
            raise TimeoutError("test Docker removal deadline")

        with monkeypatch.context() as fault:
            if runtime_failure:
                fault.setattr(manager, "_remove_container", refuse_remove)
            result = await feature.unload_tool(name)
        expected = ToolResultStatus.ERROR if store_failure or runtime_failure else ToolResultStatus.OK
        assert result.status is expected, result.to_dict()
        assert result.data["configuration_removed"] is not store_failure
        assert result.data["stopped"] is not runtime_failure
        assert bool(await agent.get_enablement_deltas("mcp_server")) is store_failure
        assert (name in manager.owned_containers) is runtime_failure
        assert not manager.get_all_tools()
        if store_failure:
            assert "did not remove" in result.error
            await backend.execute("DROP TRIGGER refuse_mcp_delete")
        if runtime_failure:
            assert "test Docker removal deadline" in result.error
            retry = await feature.unload_tool(name)
            assert retry.status is ToolResultStatus.OK, retry.to_dict()
        assert not manager.owned_containers
        with pytest.raises(NotFound):
            await asyncio.to_thread(manager.docker_client.containers.get, original.id)


@pytest.mark.asyncio
@pytest.mark.docker
@pytest.mark.timeout(60)
async def test_cancelled_create_retains_the_original_docker_resource(build_test_image, monkeypatch):
    from docker.errors import NotFound
    from kestrel_feature_mcp.manager import container_name_for_image

    owner = f"did:test:cancel-create-{uuid.uuid4().hex}"
    async with _owned_manager(owner) as manager:
        client = manager.docker_client
        name = container_name_for_image(build_test_image, owner)
        create = client.api.create_container
        created = Event()
        acknowledge = Event()
        original = None

        def delayed_create(*args, **kwargs):
            nonlocal original
            receipt = create(*args, **kwargs)
            original = client.containers.get(receipt["Id"])
            created.set()
            assert acknowledge.wait(timeout=10)
            return receipt

        monkeypatch.setattr(client.api, "create_container", delayed_create)
        loading = asyncio.create_task(manager.start_tool_container(build_test_image))
        try:
            assert await asyncio.to_thread(created.wait, 10)
            loading.cancel()
            await asyncio.sleep(0)
            assert not loading.done(), "caller left before retaining the original Docker resource"
            acknowledge.set()
            with pytest.raises(asyncio.CancelledError):
                await loading
            assert manager.owned_containers[name]["container"].id == original.id
            assert await manager.stop_tool(name)
            with pytest.raises(NotFound):
                await asyncio.to_thread(client.containers.get, original.id)
        finally:
            acknowledge.set()
            await asyncio.gather(loading, return_exceptions=True)
            if original is not None and name not in manager.owned_containers:
                try:
                    await asyncio.to_thread(original.remove, force=True)
                except NotFound:
                    pass


@pytest.mark.asyncio
@pytest.mark.docker
@pytest.mark.timeout(60)
async def test_docker_start_rejection_keeps_the_created_process_owned(build_test_image):
    from docker.errors import APIError, NotFound
    from kestrel_feature_mcp.manager import MCP_OWNER_LABEL, container_name_for_image

    owner = f"did:test:rejected-start-{uuid.uuid4().hex}"
    async with _owned_manager(owner) as manager:
        name = container_name_for_image(build_test_image, owner)
        try:
            with pytest.raises(APIError):
                await manager.start_tool_container(build_test_image, command=["/kestrel-test-missing-command"])
            assert name in manager.owned_containers
            assert manager.owned_containers[name]["connection"] is None
            assert manager.get_all_tools() == []
            assert await manager.stop_tool(name)
            with pytest.raises(NotFound):
                await asyncio.to_thread(manager.docker_client.containers.get, name)
        finally:
            # Intentional regression runs must also reclaim the test's own
            # partial Docker creation when the custody assertion fails.
            try:
                leftover = await asyncio.to_thread(manager.docker_client.containers.get, name)
            except NotFound:
                pass
            else:
                assert leftover.labels[MCP_OWNER_LABEL] == owner
                await asyncio.to_thread(leftover.remove, force=True)


@pytest.mark.asyncio
@pytest.mark.docker
@pytest.mark.timeout(60)
async def test_concurrent_container_lifecycle_changes_are_serialized_for_one_agent(build_test_image):
    from kestrel_feature_mcp.manager import MCP_OWNER_LABEL

    owner = f"did:test:concurrent-{uuid.uuid4().hex}"
    async with _owned_manager(owner) as manager:
        try:
            names = await asyncio.gather(
                manager.start_tool_container(build_test_image),
                manager.start_tool_container(build_test_image),
                return_exceptions=True,
            )
            assert isinstance(names[0], str) and names[0] == names[1], names
            await manager.connect_to_tool(names[0])
            assert (await manager.call_tool(names[0], "echo", {"text": "serialized"})).content[0].text == "Echo: serialized"
            stopped = await asyncio.gather(manager.stop_tool(names[0]), manager.stop_tool(names[0]), return_exceptions=True)
            assert stopped.count(True) == 1 and stopped.count(False) == 1, stopped
            assert manager.owned_containers == {}
        finally:
            # Reap only this test's unique labeled resources if a deliberate
            # concurrency mutation left a process outside the expected record.
            leftovers = await asyncio.to_thread(
                manager.docker_client.containers.list, all=True,
                filters={"label": f"{MCP_OWNER_LABEL}={owner}"},
            )
            for container in leftovers:
                assert container.labels[MCP_OWNER_LABEL] == owner
                await asyncio.to_thread(container.remove, force=True)


@pytest.mark.asyncio
@pytest.mark.docker
@pytest.mark.timeout(60)
async def test_failed_real_container_reload_remains_owned_and_can_be_unloaded(mcp_manager, build_test_image):
    """A process that exits on restart loses its tools but retains cleanup custody."""
    from docker.errors import NotFound

    name = "test-mcp-failed-reload"
    await mcp_manager.start_tool_container(build_test_image, container_name=name)
    await mcp_manager.connect_to_tool(name)
    connection = mcp_manager.owned_containers[name]["connection"]
    result = await mcp_manager.call_tool(name, "echo", {"text": "before reload"})
    assert result.content[0].text == "Echo: before reload"

    container = mcp_manager.owned_containers[name]["container"]
    changed = await asyncio.to_thread(container.exec_run, [
        "python", "-c",
        "from pathlib import Path; Path('/app/server.py').write_text('raise SystemExit(23)\\n')",
    ])
    assert changed.exit_code == 0, changed.output
    with pytest.raises(RuntimeError, match="exited unexpectedly"):
        await mcp_manager.start_tool_container(build_test_image, container_name=name)

    assert not connection.is_connected
    assert mcp_manager.get_all_tools() == []
    assert mcp_manager.owned_containers[name]["container"].id == container.id
    with pytest.raises(ValueError, match="not connected"):
        await mcp_manager.call_tool(name, "echo", {})
    assert await mcp_manager.stop_tool(name)
    assert name not in mcp_manager.owned_containers
    with pytest.raises(NotFound):
        await asyncio.to_thread(mcp_manager.docker_client.containers.get, name)

@pytest.mark.asyncio
async def test_mcp_server_lifecycle(mcp_manager, build_test_image):
    """
    Test the full lifecycle of a custom MCP server:
    1. Start container
    2. Connect via SSE
    3. List tools
    4. Execute tool (echo)
    5. Verify output
    6. Execute tool (add)
    7. Verify output
    8. Stop tool
    """
    container_name = "test-mcp-server"
    
    # 1. Start container
    logger.info(f"Starting {build_test_image}...")
    await mcp_manager.start_tool_container(
        build_test_image,
        container_name=container_name,
        environment={"PORT": "8000"}
    )
    
    # 2. Connect
    logger.info("Connecting to tool...")
    # Retry connection a few times as container startup might take a moment
    for i in range(5):
        try:
            tools = await mcp_manager.connect_to_tool(container_name)
            break
        except Exception as e:
            if i == 4:
                raise
            logger.info(f"Connection attempt {i+1} failed, retrying... ({e})")
            await asyncio.sleep(2)
    
    # 3. List tools
    logger.info(f"Discovered tools: {[t.name for t in tools]}")
    tool_names = [t.name for t in tools]
    assert "echo" in tool_names
    assert "add" in tool_names
    
    # 4. Execute tool (echo)
    test_text = "Hello MCP"
    logger.info(f"Calling echo with '{test_text}'...")
    
    result = await mcp_manager.call_tool(
        container_name, 
        "echo", 
        {"text": test_text}
    )
    
    # 5. Verify output
    logger.info(f"Echo result: {result}")
    # Result is likely a CallToolResult
    assert hasattr(result, "content")
    assert result.content[0].text == f"Echo: {test_text}"
    
    # 6. Execute tool (add)
    logger.info("Calling add with 10 + 20...")
    result = await mcp_manager.call_tool(
        container_name,
        "add",
        {"a": 10, "b": 20}
    )
    
    # 7. Verify output
    logger.info(f"Add result: {result}")
    assert int(result.content[0].text) == 30
    
    # 8. Stop tool
    logger.info("Stopping tool...")
    await mcp_manager.stop_tool(container_name)
    
    # Verify container is gone or stopped
    import docker
    client = docker.from_env()
    try:
        container = client.containers.get(container_name)
        assert container.status != "running"
    except docker.errors.NotFound:
        pass # Container removed, which is also fine
