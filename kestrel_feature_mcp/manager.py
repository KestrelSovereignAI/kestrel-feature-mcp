"""
MCP Tool Manager - Manages MCP tools via Docker.

This module provides two modes of operation:

1. **Gateway Mode (Recommended)**: Uses Docker MCP Gateway for unified access
   to 311+ MCP servers with automatic stdio->Streamable HTTP conversion.

2. **Container Mode**: Direct container management for Streamable HTTP
   servers or custom test servers.

Gateway mode is recommended for production use as it provides access to
all MCP servers regardless of their native transport.
"""

import logging
import asyncio
import time
import inspect
from contextlib import ExitStack
from functools import wraps
from typing import Dict, Any, List, Optional, Awaitable, Callable

import docker
from docker.errors import NotFound
from docker.utils import convert_volume_binds, format_environment, split_command
from requests.exceptions import RequestException

from .connection import (
    MCPConnection, MCP_CONNECTION_ERRORS, ConnectionLifecycleGate,
    bind_tool_caller, connection_lifecycle, describe_tools,
    require_owner_did as _require_owner_did,
)
from .images import container_name_for_image, normalize_image_ref
from ._lifecycle import join_maintenance, run_cleanup_steps

from .constants import (
    SESSION_CONNECT_TIMEOUT_SHORT,
    SESSION_CONNECT_TIMEOUT_DEFAULT,
    CALL_TOOL_TIMEOUT,
    MCP_REMOVAL_ATTEMPTS,
    MCP_REMOVAL_RETRY_DELAY,
    MCP_CONTAINER_BIND_HOST,
)
from .gateway import DockerMCPGateway, DockerMCPGatewayError, DockerMCPNotInstalledError

logger = logging.getLogger(__name__)

# Container healthcheck configuration
HEALTHCHECK_INITIAL_DELAY = 0.5  # Initial delay before first check
HEALTHCHECK_MAX_DELAY = 4.0      # Maximum delay between retries
HEALTHCHECK_TIMEOUT = 30.0       # Total timeout for container to become ready
HEALTHCHECK_BACKOFF_FACTOR = 2.0 # Exponential backoff multiplier

# Explicit socket-read timeout for the Docker client (F397). ``asyncio.wait_for``
# alone only abandons the AWAIT — the worker thread stays blocked in the C-level
# socket read, so a hung daemon would leak executor threads until the pool is
# exhausted. A client-level timeout bounds each blocking read so the thread is
# actually reclaimed. Applies to every docker-py call; it is a per-read (not
# total) timeout, so a healthy streaming pull that keeps delivering bytes is
# unaffected. (docker-py defaults this to 60s implicitly; we set it explicitly
# and a little higher rather than rely on an undocumented default.)
DOCKER_CLIENT_TIMEOUT = 120

# Upper async bound on a single image pull, layered on top of the client-level
# read timeout: a total ceiling for the pull's await even if the daemon keeps
# trickling bytes forever (F397).
IMAGE_PULL_TIMEOUT = 600.0


MCP_OWNER_LABEL = "io.kestrel.mcp.agent-did"
MCP_IMAGE_LABEL = "io.kestrel.mcp.image"


class ContainerLaunchConflict(RuntimeError):
    """A running container cannot be restarted with different settings."""


class ContainerOwnershipError(RuntimeError):
    """An existing Docker process does not belong to this agent/connection."""


class DockerDaemonUnavailableError(RuntimeError):
    """The required Docker SDK cannot connect to the local daemon."""


def _serialize_container_lifecycle(operation):
    """Serialize one resource while unrelated containers and RPCs progress."""
    signature = inspect.signature(operation)

    @wraps(operation)
    async def serialized(self, *args, **kwargs):
        arguments = signature.bind(self, *args, **kwargs).arguments
        name = arguments.get("container_name")
        if not name and "image_name" in arguments:
            name = container_name_for_image(arguments["image_name"], self.owner_did)
        async with self._container_lifecycle(name):
            return await operation(self, *args, **kwargs)
    return serialized


class MCPToolManager:
    """
    Manages MCP tools running in Docker containers.
    Handles container lifecycle and MCP connections.
    """

    def __init__(self, *, owner_did: str, docker_client, connection_factory=None):
        self._owner_did = _require_owner_did(owner_did)
        self.owned_containers: Dict[str, Dict[str, Any]] = {}
        self.docker_client = docker_client
        self._lifecycle_gates: dict[str, ConnectionLifecycleGate] = {}
        self._connection_factory = MCPConnection if connection_factory is None else connection_factory

    @property
    def owner_did(self) -> str:
        return self._owner_did

    @classmethod
    async def create(cls, *, owner_did: str, connection_factory=None) -> "MCPToolManager":
        """Build the manager with its Docker client connected OFF the loop.

        ``docker.from_env()`` and ``ping()`` block on the Docker daemon socket;
        this factory runs them in a worker thread (F397). The constructor
        accepts only an already-open client through dependency injection.
        """
        _require_owner_did(owner_did)

        def _connect():
            with ExitStack() as pending:
                client = docker.from_env(timeout=DOCKER_CLIENT_TIMEOUT)
                pending.callback(client.close)
                client.ping()
                pending.pop_all()
                return client

        try:
            client = await asyncio.to_thread(_connect)
        except (docker.errors.DockerException, RequestException) as e:
            logger.warning(f"Docker connection failed: {e}")
            raise DockerDaemonUnavailableError(f"Docker not available for MCP tools: {e}") from e
        logger.info("MCPToolManager initialized with Docker connection")
        return cls(owner_did=owner_did, docker_client=client, connection_factory=connection_factory)

    def _container_lifecycle(self, name: str):
        return connection_lifecycle(self._lifecycle_gates, name)

    def _assert_container_owner(self, container, *, image_name: str | None = None) -> None:
        labels = container.labels
        if not isinstance(labels, dict) or labels.get(MCP_OWNER_LABEL) != self.owner_did:
            raise ContainerOwnershipError("Refusing an MCP container without this agent's ownership label")
        if image_name is not None and labels.get(MCP_IMAGE_LABEL) != image_name:
            raise ContainerOwnershipError("Refusing an MCP container with a different connection image")

    async def _wait_for_container_ready(
        self,
        container_name: str,
        port: int = 8000,
        timeout: float = HEALTHCHECK_TIMEOUT
    ) -> bool:
        """Wait for a container to be ready using exponential backoff."""
        start_time = time.monotonic()
        delay = HEALTHCHECK_INITIAL_DELAY
        attempt = 0

        while True:
            attempt += 1
            elapsed = time.monotonic() - start_time

            if elapsed >= timeout:
                raise TimeoutError(
                    f"Container {container_name} did not become ready within {timeout}s"
                )

            try:
                container = await asyncio.to_thread(
                    self.docker_client.containers.get, container_name
                )
                await asyncio.to_thread(container.reload)

                if container.status == 'exited':
                    logs_raw = await asyncio.to_thread(container.logs, tail=50)
                    logs = logs_raw.decode('utf-8', errors='replace')
                    raise RuntimeError(
                        f"Container {container_name} exited unexpectedly. Logs:\n{logs}"
                    )

                if container.status != 'running':
                    logger.debug(
                        f"Container {container_name} status: {container.status}, "
                        f"waiting... (attempt {attempt})"
                    )
                    await asyncio.sleep(delay)
                    delay = min(delay * HEALTHCHECK_BACKOFF_FACTOR, HEALTHCHECK_MAX_DELAY)
                    continue

                ports = container.ports
                port_key = f'{port}/tcp'

                if not ports or port_key not in ports or not ports[port_key]:
                    logger.debug(
                        f"Container {container_name} port {port} not mapped yet "
                        f"(attempt {attempt})"
                    )
                    await asyncio.sleep(delay)
                    delay = min(delay * HEALTHCHECK_BACKOFF_FACTOR, HEALTHCHECK_MAX_DELAY)
                    continue

                host_port = int(ports[port_key][0]['HostPort'])

                if await self._check_port_ready(MCP_CONTAINER_BIND_HOST, host_port):
                    if await self._check_mcp_ready(MCP_CONTAINER_BIND_HOST, host_port):
                        logger.info(
                            f"Container {container_name} ready after {attempt} attempts "
                            f"({elapsed:.1f}s)"
                        )
                        return True

                logger.debug(
                    f"Container {container_name} port {host_port} not ready yet "
                    f"(attempt {attempt})"
                )

            except NotFound:
                raise RuntimeError(f"Container {container_name} not found")
            except (TimeoutError, RuntimeError):
                raise
            except docker.errors.DockerException as e:
                logger.debug(f"Health check attempt {attempt} failed (Docker error): {e}")

            await asyncio.sleep(delay)
            delay = min(delay * HEALTHCHECK_BACKOFF_FACTOR, HEALTHCHECK_MAX_DELAY)

    async def _check_port_ready(self, host: str, port: int, timeout: float = 1.0) -> bool:
        """Check if a TCP port is accepting connections."""
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port),
                timeout=timeout
            )
            writer.close()
            await writer.wait_closed()
            return True
        except (OSError, asyncio.TimeoutError, ConnectionRefusedError):
            return False

    async def _check_mcp_ready(self, host: str, port: int, timeout: float = 2.0) -> bool:
        """Check readiness through the same native client used for tool calls."""
        connection = self._connection_factory(
            f"http://{host}:{port}/mcp", connect_timeout=timeout,
            call_timeout=timeout, close_timeout=timeout
        )
        ready = True
        try:
            try:
                await connection.connect()
            finally:
                await connection.close()
        except* MCP_CONNECTION_ERRORS:
            ready = False
        return ready

    async def _require_matching_launch(self, container, command, environment, volumes) -> None:
        # Resolve the defaults of the immutable image that created this
        # container. A mutable tag may now refer to a different image.
        image = await asyncio.to_thread(self.docker_client.images.get, container.attrs["Image"])
        defaults = image.attrs["Config"]
        actual = container.attrs["Config"]
        requested_env = {item.split("=", 1)[0]: item for item in defaults.get("Env") or ()}
        for item in format_environment(environment):
            key, equals, _ = item.partition("=")
            if equals:
                requested_env[key] = item
            else:
                requested_env.pop(key, None)
        if (
            (actual.get("Cmd") or []) != (command or defaults.get("Cmd") or [])
            or sorted(actual.get("Env") or ()) != sorted(requested_env.values())
            or sorted(container.attrs["HostConfig"].get("Binds") or ()) != sorted(convert_volume_binds(volumes))
        ):
            raise ContainerLaunchConflict(
                f"Container {container.name} is running with different launch settings. "
                "Unload it before loading it with new settings."
            )

    @_serialize_container_lifecycle
    async def start_tool_container(self, image_name: str, container_name: str = None, command: List[str] = None, environment: Dict[str, str] = None, volumes: Dict[str, Dict[str, str]] = None, *, withdraw: Callable[[], None] | None = None) -> str:
        """Starts a Docker container for an MCP tool. Returns the container name."""
        image_name = normalize_image_ref(image_name)
        if not container_name:
            container_name = container_name_for_image(image_name, self.owner_did)
        if isinstance(command, str):
            command = split_command(command)
        elif command is not None:
            command = list(command)
        env = {"PORT": "8000", **(environment or {})}
        volumes = volumes or {}

        retirement = [(True, lambda: self._drop_connection(container_name))]
        if withdraw is not None:
            retirement.insert(0, (False, withdraw))
        try:
            try:
                container = await asyncio.to_thread(self.docker_client.containers.get, container_name)
            except NotFound:
                container = None
            if container is not None:
                self._assert_container_owner(container, image_name=image_name)
                self._retain_container(container_name, container)
                if container.status == "running":
                    await self._require_matching_launch(container, command, env, volumes)
        except ContainerLaunchConflict:
            raise
        except BaseException as error:
            # A refused configuration change leaves the proven connection
            # intact. An inspection failure cannot establish that proof.
            await run_cleanup_steps(retirement, failure=error)
            raise

        await run_cleanup_steps(retirement)
        try:
            if container is not None:
                if container.status == 'running':
                    logger.info(f"Container {container_name} exists and running. Restarting for clean state...")
                    await asyncio.to_thread(container.restart)
                    await self._wait_for_container_ready(container_name, port=8000)
                    await asyncio.to_thread(container.reload)
                    return container_name
                else:
                    logger.info(f"Container {container_name} exists but not running (status={container.status}). Removing and recreating...")
                    await self._remove_container(container_name, container)
                    self.owned_containers.pop(container_name, None)
            else:
                self.owned_containers.pop(container_name, None)

            try:
                await asyncio.to_thread(self.docker_client.images.get, image_name)
            except NotFound:
                logger.info(f"Pulling image {image_name}...")
                # Bound the pull: a large image or a hung daemon socket must not
                # tie up a worker thread indefinitely (F397).
                try:
                    await asyncio.wait_for(
                        asyncio.to_thread(
                            self.docker_client.images.pull, image_name
                        ),
                        timeout=IMAGE_PULL_TIMEOUT,
                    )
                except asyncio.TimeoutError as e:
                    raise RuntimeError(
                        f"Timed out pulling image {image_name} after "
                        f"{IMAGE_PULL_TIMEOUT}s"
                    ) from e

            logger.info(f"Starting container {container_name} from {image_name}...")

            async def create_owned_container():
                created = await asyncio.to_thread(
                    self.docker_client.containers.create,
                    image_name,
                    command=command,
                    name=container_name,
                    detach=True,
                    ports={'8000/tcp': (MCP_CONTAINER_BIND_HOST, None)},
                    environment=env,
                    # Only the image and explicitly requested environment
                    # participate in the launch specification.
                    use_config_proxy=False,
                    volumes=volumes,
                    labels={MCP_OWNER_LABEL: self.owner_did, MCP_IMAGE_LABEL: image_name},
                )
                self._retain_container(container_name, created)
                return created

            # Docker can finish creation after the caller is cancelled. Keep
            # the resource lock until that exact result has been retained.
            creation = asyncio.create_task(create_owned_container(), name="mcp-docker-create")
            await join_maintenance(creation, "Docker MCP container creation")
            container = creation.result()
            await asyncio.to_thread(container.start)
            await self._wait_for_container_ready(container_name, port=8000)
            await asyncio.to_thread(container.reload)
            return container_name

        except TimeoutError as e:
            logger.error(f"Container {container_name} startup timeout: {e}")
            try:
                container = await asyncio.to_thread(
                    self.docker_client.containers.get, container_name
                )
                logs_raw = await asyncio.to_thread(container.logs, tail=50)
                logs = logs_raw.decode('utf-8', errors='replace')
                logger.error(f"Container logs:\n{logs}")
            except docker.errors.DockerException as log_err:
                logger.debug(f"Could not retrieve container logs (Docker error): {log_err}")
            except Exception as log_err:
                logger.debug(f"Could not retrieve container logs: {log_err}", exc_info=True)
            raise
        except docker.errors.ImageNotFound as e:
            logger.error(f"Docker image not found: {image_name}")
            raise
        except docker.errors.APIError as e:
            logger.error(f"Docker API error starting container: {e}")
            raise
        except Exception as e:
            logger.error(f"Failed to start tool container {image_name}: {e}", exc_info=True)
            raise

    def _retain_container(self, name: str, container):
        """Keep resource custody independently of transport publication.

        A None catalog is unpublished; an empty list is a discovered server
        with no tools. Both states still own the container and its cleanup.
        """
        record = self.owned_containers.setdefault(
            name, {"container": container, "connection": None, "tools": None},
        )
        record["container"] = container
        return record

    async def _drop_connection(self, container_name: str) -> None:
        """Retire a transport while retaining its container for unload/retry."""
        info = self.owned_containers.get(container_name)
        if info is not None:
            info["tools"] = None
            connection = info["connection"]
            if connection is not None:
                await connection.close()
            info["connection"] = None

    @_serialize_container_lifecycle
    async def connect_to_tool(self, container_name: str):
        """Connect to a running container with native Streamable HTTP."""
        await self._drop_connection(container_name)
        container = await asyncio.to_thread(self.docker_client.containers.get, container_name)
        await asyncio.to_thread(container.reload)
        self._assert_container_owner(container)
        ports = container.ports
        if not ports or not ports.get("8000/tcp"):
            raise ValueError(f"Container {container_name} does not expose port 8000")
        host_port = ports["8000/tcp"][0]["HostPort"]
        record = self._retain_container(container_name, container)
        connection = self._connection_factory(
            f"http://{MCP_CONTAINER_BIND_HOST}:{host_port}/mcp",
            connect_timeout=SESSION_CONNECT_TIMEOUT_SHORT,
            call_timeout=CALL_TOOL_TIMEOUT,
        )
        record["connection"] = connection
        tools = await connection.connect()
        record["tools"] = tools
        logger.info("Connected to %s; found %s tools", container_name, len(tools))
        return tools

    async def _remove_container(self, name: str, container) -> None:
        """Remove a container and require its name to become reusable."""
        try:
            await asyncio.to_thread(container.remove, force=True)
        except NotFound:
            return
        for attempt in range(MCP_REMOVAL_ATTEMPTS):
            try:
                await asyncio.to_thread(self.docker_client.containers.get, name)
            except NotFound:
                return
            if attempt + 1 < MCP_REMOVAL_ATTEMPTS:
                await asyncio.sleep(MCP_REMOVAL_RETRY_DELAY)
        raise TimeoutError(f"MCP container {name!r} is still registered after removal")

    @_serialize_container_lifecycle
    async def stop_tool(self, container_name: str) -> bool:
        """Stops a tool, closes connection, and stops container.

        Returns True when this manager retires an owned container record,
        including one whose connection never finished. Returns False when
        this manager owns no container under that name."""
        if container_name in self.owned_containers:
            tool_info = self.owned_containers[container_name]

            tool_info["tools"] = None
            container = tool_info["container"]
            try:
                connection = tool_info["connection"]
                if connection is not None:
                    await connection.close()
            finally:
                # Reclaim the process even if connection exit failed. Retain
                # bookkeeping on failure so a later unload can rejoin cleanup.
                try:
                    await asyncio.to_thread(container.stop)
                except NotFound:
                    pass
                finally:
                    await self._remove_container(container_name, container)

            del self.owned_containers[container_name]
            logger.info(f"Stopped tool {container_name}")
            return True

        logger.info(f"stop_tool: no active container named {container_name}")
        return False

    def tool_caller(self, container_name: str) -> Callable[..., Awaitable[Any]]:
        """Bind a mounted handle to the connection that advertised its schema."""
        info = self.owned_containers.get(container_name)
        if info is None or info["connection"] is None or info["tools"] is None:
            raise ValueError(f"Tool {container_name} not connected")
        connection = info["connection"]

        return bind_tool_caller(
            connection,
            lambda: (self.owned_containers.get(container_name) is info
                     and info["connection"] is connection and info["tools"] is not None),
            container_name,
        )

    async def call_tool(self, container_name: str, tool_name: str, arguments: dict = None):
        """Call a currently published container connection."""
        return await self.tool_caller(container_name)(tool_name, arguments)

    def get_all_tools(self):
        """Returns a list of all available tools across all containers."""
        all_tools = []
        for c_name, info in self.owned_containers.items():
            if info["tools"] is None:
                continue
            all_tools.extend(describe_tools(info["connection"], info["tools"], container=c_name))
        return all_tools

    def close(self):
        """Close the Docker client to release threads (synchronous).

        Kept synchronous for back-compat with existing direct callers. Event-
        loop callers should prefer :meth:`aclose`, which runs the (blocking)
        client close off the loop (F397).
        """
        if self.docker_client:
            try:
                self.docker_client.close()
            except docker.errors.DockerException as e:
                logger.warning(f"Docker error closing client: {e}")
            except Exception as e:
                logger.warning(f"Error closing Docker client: {e}", exc_info=True)
            self.docker_client = None

    async def aclose(self):
        """Close the Docker client OFF the event loop (F397)."""
        await asyncio.to_thread(self.close)


class MCPGatewayManager:
    """
    Manages MCP tools via Docker MCP Gateway.

    This is the recommended way to access MCP servers as it provides:
    - Access to 311+ servers from Docker's catalog
    - Automatic stdio->Streamable-HTTP conversion
    - Single unified connection point
    - Bearer token authentication
    """

    def __init__(self, port: int = 0, transport: str = DockerMCPGateway.DEFAULT_TRANSPORT,
                 long_lived: bool = True, *, connection_factory=None):
        self.gateway = DockerMCPGateway(port=port, transport=transport, long_lived=long_lived)
        self.connection: MCPConnection | None = None
        self.tools: Dict[str, Any] = {}
        self._connection_factory = MCPConnection if connection_factory is None else connection_factory

    async def start(self, servers: List[str] = None):
        """Start and publish only a gateway with a working native connection."""
        if servers is None:
            servers = ["fetch"]
        await self.gateway.validate_servers(servers)
        try:
            auth_token = await self.gateway.start(servers)
            return await self._connect(auth_token)
        except BaseException as failure:
            # Retain the actual startup/cancellation source if profile or
            # process retirement independently fails during the same attempt.
            await run_cleanup_steps([(True, self.stop)], failure=failure)
            raise AssertionError("Failed MCP gateway startup unexpectedly returned")

    async def _disconnect(self):
        connection = self.connection
        self.tools = {}
        if connection is not None:
            await connection.close()
        self.connection = None

    async def _connect(self, auth_token: str):
        await self._disconnect()
        headers = {"Authorization": f"Bearer {auth_token}"} if auth_token else {}
        connection = self._connection_factory(
            self.gateway.endpoint_url, headers=headers,
            connect_timeout=SESSION_CONNECT_TIMEOUT_DEFAULT,
            call_timeout=CALL_TOOL_TIMEOUT,
        )
        try:
            tools = await connection.connect()
        except TimeoutError as error:
            raise DockerMCPGatewayError("Timeout connecting to gateway or discovering its tools") from error
        self.connection = connection
        self.tools = {tool.name: tool for tool in tools}
        return tools

    async def stop(self):
        """Join the client owner before stopping the gateway process."""
        await run_cleanup_steps([(True, self._disconnect), (True, self.gateway.stop)])

    async def enable_server(self, server_name: str):
        await self.gateway.validate_servers([*self.gateway.requested_servers, server_name])
        await self._disconnect()
        auth_token = await self.gateway.add_server(server_name)
        return await self._connect(auth_token)

    async def disable_server(self, server_name: str):
        remaining = self.gateway.requested_servers - {server_name}
        if remaining:
            await self.gateway.validate_servers(list(remaining))
        await self._disconnect()
        auth_token = await self.gateway.remove_server(server_name)
        return await self._connect(auth_token)

    def tool_caller(self) -> Callable[..., Awaitable[Any]]:
        """Bind a mounted handle to this gateway's advertised connection."""
        if self.connection is None:
            raise RuntimeError("Not connected to gateway")
        connection = self.connection

        return bind_tool_caller(connection, lambda: self.connection is connection,
                                "gateway", tool_names=self.tools)

    async def call_tool(self, tool_name: str, arguments: Dict[str, Any] = None):
        """Call the currently published gateway connection."""
        return await self.tool_caller()(tool_name, arguments)

    def get_all_tools(self) -> List[Dict[str, Any]]:
        """Get all available tools."""
        return describe_tools(self.connection, self.tools.values())

    @property
    def is_connected(self) -> bool:
        """Check if connected to the gateway."""
        return (self.connection is not None
                and self.connection.is_connected and self.gateway.is_running)
