"""
MCP Feature Agent - Manages Model Context Protocol (MCP) tools.

This feature connects to public HTTPS endpoints, approved local processes,
Docker MCP gateways, and custom container servers through the official MCP
client. All discovered tools mount through the host's governed registry.
"""

import asyncio
from contextlib import AsyncExitStack
from functools import wraps
from inspect import signature
import logging
import json
from urllib.parse import urlsplit
from typing import Dict, Any, List, Optional, TYPE_CHECKING
from kestrel_sdk.features.base import Feature, tool
from kestrel_sdk.tools.base import ToolCategory
from kestrel_sdk.tools.result import ToolResult, ToolResultStatus
from kestrel_sdk.security.exceptions import SSRFError
from kestrel_sdk.security.outbound import assert_safe_url
from kestrel_sdk.storage.database import DatabaseError
from .connection import MCPConnection, MCP_CONNECTION_ERRORS, MCPPeerNegotiationError, bind_tool_caller, connection_lifecycle, require_owner_did
from .constants import SESSION_CONNECT_TIMEOUT_DEFAULT
from .remote import RemoteMCPServer, RemoteMCPError, connection_error_message, remote_name_for_url, remote_owner
from .local import LOCAL_PREFIX, LocalMCPError, LocalMCPServer, read_local_profile
from .dynamic_tools import build_wrappers
from .apps_execution import RegisteredAppTool
from .host_configuration import MCPHostFeatureMixin
from ._lifecycle import MCPFeatureClosingError, run_cleanup_steps
from .images import container_name_for_image, normalize_image_ref
from .registry import (
    get_registry,
    MCPRegistry,
    check_docker_mcp_available,
    search_docker_catalog,
    list_docker_catalog_servers,
    DockerCatalogError,
)

# Docker managers are imported only when their mode is requested.
if TYPE_CHECKING:
    from .manager import MCPToolManager, MCPGatewayManager
    from .official_registry import OfficialRegistryClient

logger = logging.getLogger(__name__)

# Dynamic-tool registry owner keys (see ToolRegistryMixin.register_dynamic_tools).
# Gateway-mounted tools share one owner (the gateway aggregates many servers and
# does not attribute tools per-server); each container is its own owner.
_GATEWAY_OWNER = "mcp:gateway"


class MCPHostCapabilityError(RemoteMCPError):
    """The host cannot provide the required governed registration contract."""


_REMOTE_LOAD_ERRORS = MCP_CONNECTION_ERRORS + (
    SSRFError, ValueError, RemoteMCPError, MCPFeatureClosingError, MCPPeerNegotiationError,
)


def _serialize_docker_operation(*, starts: bool):
    """Join Docker mutations before shutdown; cleanup remains usable when closed."""
    def decorate(method):
        @wraps(method)
        async def operation(self, *args, **kwargs):
            generation = self._lifecycle_generation
            try:
                if starts:
                    self._require_open(generation)
                    self._require_governed_host()
                async with self._docker_operations:
                    if starts:
                        self._require_open(generation)
                        self._require_governed_host()
                    return await method(self, *args, **kwargs)
            except (MCPFeatureClosingError, MCPHostCapabilityError) as error:
                return ToolResult.failed(str(error))
        return operation
    return decorate


def _container_owner(container_name: str) -> str:
    return f"mcp:container:{container_name}"


def _selector_failure(selector: str) -> Optional[ToolResult]:
    if not isinstance(selector, str) or not selector or selector != selector.strip():
        return ToolResult.failed("An MCP server selector must be a non-empty string without surrounding whitespace")
    return None


def _is_remote_selector(selector: str) -> bool:
    return "://" in selector or selector.lower().startswith(("http:", "https:"))


def _load_failure_message(message: str, persistent: bool, *, gateway_replaced: bool = False, gateway_unavailable: bool = False) -> str:
    """Report confirmed durable intent separately from connection publication."""
    if persistent:
        message += "; enablement remains saved and will restore after restart. Unload the saved connection to disable it."
        if gateway_replaced:
            message += " The saved gateway server set was replaced."
    if gateway_unavailable:
        message += " Gateway tool handles are unavailable; reload a known-good server set to publish fresh handles."
    return message


def _loaded_tool_result(confirmation: str, *, data: dict) -> ToolResult:
    """Discovery succeeds independently of the host retaining callable handles."""
    if data["mounted"] < len(data["tools"]):
        return ToolResult.partial(
            confirmation,
            f"Host registry retained {data['mounted']} of {len(data['tools'])} discovered MCP tools; "
            "only retained handles can be called. Free registry capacity and reload the server.",
            data=data,
        )
    return ToolResult.ok(confirmation, data=data)


def _report_restore_result(target: str, result: ToolResult) -> None:
    """Report the loader's actual outcome, including partial registration."""
    if result.status is ToolResultStatus.ERROR:
        logger.error("Failed to restore %s: %s", target, result.error)
    elif result.status is ToolResultStatus.PARTIAL:
        logger.warning("Partially restored %s: %s", target, result.error)
    else:
        logger.info("Restored %s", target)


def _official_record_blocks(records: list[dict[str, Any]]) -> list[str]:
    lines = ["Official MCP Registry results:"]
    for record in records:
        server = record["server"]
        status = record.get("_meta", {}).get("io.modelcontextprotocol.registry/official", {}).get("status", "unspecified")
        block = [
            f"- server: {json.dumps(server['name'], ensure_ascii=True)}; "
            f"version: {json.dumps(server['version'], ensure_ascii=True)}; "
            f"status: {json.dumps(status, ensure_ascii=True)}",
            f"  description: {json.dumps(server['description'], ensure_ascii=True)}",
        ]
        for remote in server.get("remotes", []):
            support = " (unsupported transport)" if remote["type"] != "streamable-http" else ""
            block.append(f"  {remote['type']}{support}: {json.dumps(remote['url'], ensure_ascii=True)}")
        for package in server.get("packages", []):
            block.append(
                f"  Package: {json.dumps(package['registryType'], ensure_ascii=True)} / "
                f"{json.dumps(package['identifier'], ensure_ascii=True)}"
            )
        lines.append("\n".join(block))
    if not records:
        lines.append("No conforming server records are available on this page.")
    return lines


class MCPAgent(MCPHostFeatureMixin, Feature):
    """
    A Feature Agent that manages Model Context Protocol (MCP) tools.
    It encapsulates the complexity of Docker container management and tool discovery,
    providing a high-level interface for the main KestrelAgent.
    """

    def __init__(self, agent):
        super().__init__(agent)
        self._official_registry: OfficialRegistryClient | None = None
        self.manager = None
        self.gateway_manager: Optional["MCPGatewayManager"] = None
        self._remote_connections: dict[str, RemoteMCPServer] = {}
        self._remote_lifecycle: dict = {}
        self._local_connections: dict[str, LocalMCPServer] = {}
        self._docker_initialization = asyncio.Lock()
        self._docker_operations = asyncio.Lock()
        self._lifecycle_transition = asyncio.Lock()
        self._lifecycle_generation = 0
        self._owner_did: str | None = None
        self._closing = False
        self._init_hosts()

    @property
    def tool_description(self) -> str:
        return (
            "Discover MCP servers in the official Registry, Docker and local catalogs; "
            "load MCP tools from HTTPS endpoints, approved local profiles, or Docker images, "
            "list available tools, call tools on running servers, and unload servers"
        )

    async def initialize(self):
        owner_did = require_owner_did(self.agent.agent_id)
        async with self._lifecycle_transition:
            if (not self._closing and any(task is not None and task.done()
                    for task in (self._apps_maintenance, self._oauth_maintenance, self._task_maintenance))):
                self._closing = True
                self._lifecycle_generation += 1
            if self._closing:
                # A soft disable retains this instance. Finish failed cleanup
                # before reopening; live initialization retains its resources.
                self._withdraw_tasks()
                await self._shutdown_connections()
                async with self._docker_initialization:
                    self.manager = None
            self._owner_did = owner_did
            self._closing = False
            await self._start_configured_hosts()
        logger.info("MCPAgent initialized; Docker connects only for container operations.")

    def _require_open(self, generation: int | None = None) -> None:
        if self._closing:
            raise MCPFeatureClosingError("MCP feature is shutting down")
        if generation is not None and generation != self._lifecycle_generation:
            raise MCPFeatureClosingError("MCP connection start belongs to an earlier configuration generation")

    def _connection_owner_did(self) -> str:
        return self._owner_did or require_owner_did(self.agent.agent_id)

    async def _ensure_container_manager(self) -> bool:
        async with self._docker_initialization:
            self._require_open()
            if self.manager is None:
                from .manager import MCPToolManager, DockerDaemonUnavailableError

                try:
                    self.manager = await MCPToolManager.create(owner_did=self._connection_owner_did(),
                                                              **self._manager_connection_settings())
                except DockerDaemonUnavailableError as error:
                    logger.warning("Local Docker daemon unavailable; Docker MCP tools are disabled: %s", error)
                    return False
            self._require_open()
            return True

    # =========================================================================
    # Dynamic tool mounting — make a server's tools first-class LLM tools
    # =========================================================================

    def _host_supports_dynamic_tools(self) -> bool:
        """Whether the host exposes the dynamic-tool registry (#1979 PR2).

        MCP execution requires the host's governed dynamic-tool path.
        """
        agent = getattr(self, "agent", None)
        return (
            agent is not None
            and callable(getattr(agent, "register_dynamic_tools", None))
            and callable(getattr(agent, "unregister_dynamic_tools", None))
        )

    def _require_governed_host(self) -> None:
        if not self._host_supports_dynamic_tools():
            raise MCPHostCapabilityError("MCP execution requires the host's governed dynamic tool registry")
        if "on_registered" not in signature(self.agent.register_dynamic_tools).parameters:
            raise MCPHostCapabilityError(
                "MCP execution requires the governed registration API from Core 0.55.0 or newer",
            )
        if getattr(self.agent, "supports_unconfirmed_tool_outcomes", None) is not True:
            raise MCPHostCapabilityError(
                "MCP execution requires host support for unconfirmed tool outcomes (Core 0.62.2 or newer)",
            )
        if getattr(self.agent, "supports_durable_tool_effects", None) is not True:
            raise MCPHostCapabilityError(
                "MCP execution requires the host's durable tool-effect journal and explicit intent binding (Core 0.64.0 or newer)",
            )

    def _mount_tools(self, owner: str, handle_prefix: str, tool_dicts, caller, *,
                     oauth_record: RemoteMCPServer | None = None) -> int:
        """Mount a set of MCP tools into the host registry under ``owner``.

        Idempotent refresh: any previously-mounted tools for ``owner`` are
        replaced only after the complete advertised batch validates. Returns the number
        of tools mounted. A host without a dynamic registry is unsupported.
        """
        self._require_governed_host()
        publications = self._apps_publications
        runtime = getattr(self.agent, "feature_contribution_runtime", None)
        generation = self._lifecycle_generation

        def app_registration_current():
            return (runtime is not None and callable(getattr(runtime, "is_active", None))
                and self.agent.feature_contribution_runtime is runtime
                and runtime.is_active(self) is True
                and self._apps_publications is publications and not self._closing
                and self._lifecycle_generation == generation
                and self.agent.features.get(self.name) is self
                and getattr(self, "enabled", True) is True)

        if publications is not None and app_registration_current() is not True:
            raise MCPHostCapabilityError("MCP Apps require the original active native Core feature registration")
        wrappers = build_wrappers(handle_prefix, tool_dicts, caller,
            app_executor=publications.executor if publications is not None else None,
            input_runtime=self._input_runtime, task_runtime=self._task_runtime)
        self._unmount_tools(owner)
        if (oauth_record is None and publications is None
                and self._input_runtime is None and self._task_runtime is None):
            return self.agent.register_dynamic_tools(owner, wrappers)
        registered = []
        count = self.agent.register_dynamic_tools(owner, wrappers,
            on_registered=lambda tool, binding: registered.append(RegisteredAppTool(tool, binding)))
        if oauth_record is not None:
            oauth_record.bindings = tuple(item.binding for item in registered)
        if publications is not None:
            publications.register(owner, registered, is_current=app_registration_current)
        if self._input_runtime is not None:
            self._input_runtime.register(owner, registered)
        if self._task_runtime is not None:
            self._task_runtime.register(owner, registered)
        return count

    def _unmount_tools(self, owner: str) -> int:
        """Remove all tools mounted under ``owner`` (inverse of _mount_tools)."""
        if self._apps_publications is not None:
            self._apps_publications.retire(owner)
        if self._input_runtime is not None:
            self._input_runtime.unregister(owner)
        if self._task_runtime is not None:
            self._task_runtime.unregister(owner)
        if not self._host_supports_dynamic_tools():
            return 0
        return self.agent.unregister_dynamic_tools(owner)

    # --- catalog validation (honesty: don't "enable" a name that can't exist) -

    async def _known_catalog_servers(self) -> Optional[set]:
        """Known catalog names, or None when Docker metadata is unavailable.

        A missing catalog cannot prove that a requested name is invalid. Only
        readable metadata gates names; local configuration errors still fail.
        """
        docker_names: set = set()
        try:
            catalog = await list_docker_catalog_servers()
            docker_names = {s["name"] for s in catalog if s.get("name")}
        except DockerCatalogError as exc:
            logger.warning("Docker MCP catalog unavailable for validation: %s", exc)
        if not docker_names:
            # Unverifiable — never reject gateway names from the local
            # subset alone.
            return None
        known = set(docker_names)
        known.update(entry.name for entry in get_registry().list_all())
        return known

    async def _reject_unknown_servers(
        self, requested: List[str],
    ) -> Optional[ToolResult]:
        """Use the launch catalog, before withdrawing any working handle."""
        from .gateway import DockerMCPGateway, DockerMCPGatewayError

        try:
            await DockerMCPGateway.validate_servers(requested)
        except (ValueError, DockerMCPGatewayError, DockerCatalogError) as error:
            return ToolResult.failed(str(error), data={"requested": requested})
        return None

    # --- enablement persistence (survives restart via the host DB) ----------

    def _supports_enablement_persistence(self) -> bool:
        """Whether the host exposes the per-agent enablement-delta store.

        Provided by the feature_enablement foundation. Older hosts lack it, so
        enable/disable still works for the session but won't survive a restart.
        """
        agent = getattr(self, "agent", None)
        return agent is not None and hasattr(agent, "persist_feature_enablement")

    async def _persist_server(self, name: str, state: str, *, metadata=None) -> bool:
        """Record desired state; storage errors must not claim persistence."""
        if not self._supports_enablement_persistence():
            return False
        await self.agent.persist_feature_enablement(
            "mcp_server", name, state, actor="agent", metadata=metadata,
        )
        await self._require_saved_configuration(name, state, metadata)
        return True

    async def _forget_server(self, name: str) -> bool:
        """Confirm removal of an existing saved row, including no-op stores."""
        if await self._read_server_delta(name) is None:
            return False
        await self.agent.clear_feature_enablement("mcp_server", name)
        if await self._read_server_delta(name) is not None:
            raise RemoteMCPError("Host did not remove saved MCP enablement; it could restore after restart")
        return True

    async def _remove_configuration_and_runtime(self, names, retire, data: dict, *, withdraw=None) -> ToolResult | None:
        """Report both halves of unload and attempt retirement even if saving fails."""
        removed = []
        runtime = "Runtime retirement unconfirmed."
        data.update(configuration_removed=False, stopped=False)

        async def forget(name):
            if await self._forget_server(name):
                removed.append(name)

        async def forget_all():
            selected = names
            if selected is None:  # Explicitly stopping the whole gateway.
                rows = await self.agent.get_enablement_deltas("mcp_server")
                selected = [row["name"] for row in rows if (row.get("metadata") or {}).get("mode") == "gateway"]
            await run_cleanup_steps([(True, lambda name=name: forget(name)) for name in selected])

        async def stop():
            nonlocal runtime
            data["stopped"] = await retire()
            runtime = "Runtime retirement confirmed." if data["stopped"] else "No owned runtime to retire."

        steps = []
        if withdraw is not None:
            steps.append((False, withdraw))
        if self._supports_enablement_persistence():
            steps.append((True, forget_all))
        steps.append((True, stop))
        error_message = None
        try:
            await run_cleanup_steps(steps)
        except Exception as error:
            error_message = connection_error_message(error)
        data["configuration_removed"] = bool(removed)
        data["removed_saved_connections"] = removed
        if error_message is not None:
            return ToolResult.failed(f"MCP unload did not complete. {error_message}. "
                                     f"{runtime} Removed {len(removed)} saved connection(s).", data=data)
        return None

    async def _reconcile_gateway_persistence(self, server_list) -> bool:
        """Make persisted gateway servers reflect EXACTLY ``server_list``.

        ``gateway_start`` replaces the running gateway, so it is authoritative
        for the gateway's server set: forget any previously-persisted gateway
        server no longer in the list (else a restart would restore servers the
        current gateway dropped), then persist the new set. ``gateway_enable``
        stays additive.
        """
        if not self._supports_enablement_persistence():
            return False
        desired = set(server_list)
        prior = await self.agent.get_enablement_deltas("mcp_server")
        prior_gateway = {
            d["name"] for d in prior
            if (d.get("metadata") or {}).get("mode") == "gateway"
        }
        for stale in prior_gateway - desired:
            await self._forget_server(stale)
        for srv in server_list:
            await self._persist_server(srv, "enabled", metadata={"mode": "gateway"})
        saved = await self.agent.get_enablement_deltas("mcp_server")
        saved_gateway = {
            row["name"] for row in saved
            if (row.get("metadata") or {}).get("mode") == "gateway"
        }
        if saved_gateway != desired:
            raise RemoteMCPError("Host did not retain the requested gateway server set")
        return True

    def _mount_gateway_tools(self) -> int:
        """(Re)mount the connected gateway's full tool set under the gateway owner.

        Used after start/enable — the gateway aggregates servers and reports a
        flat tool list, so we refresh the whole owner each time. The caller
        binds the connection that advertised these schemas; a pending approval
        must not follow a later gateway reconfiguration.
        """
        if self.gateway_manager is None or not self.gateway_manager.is_connected:
            return 0
        tool_dicts = self.gateway_manager.get_all_tools()
        return self._mount_tools(
            _GATEWAY_OWNER, "gateway", tool_dicts,
            self.gateway_manager.tool_caller(),
        )

    async def _resolve_load_route(self, server: str) -> tuple[str, str]:
        """Resolve ``server`` to ``("gateway", catalog_name)`` or
        ``("container", image_ref)``.

        Routing (the #12 unification): stdio servers need the gateway's
        stdio->Streamable-HTTP conversion, so they go through it; native-HTTP
        images (e.g. the test server, custom Kestrel images) keep the direct
        per-container path that serves their own HTTP endpoint.

        - A registry entry (looked up by name, or by tag-normalized image ref)
          routes by its transport: ``requires_wrapper`` (stdio, non-builtin) ->
          gateway by catalog name; otherwise container by the entry's *image*
          (so a catalog name like ``test-server`` runs its real image, not the
          name).
        - An image reference (contains ``/`` or ``:``) not matching a registry
          entry is a native-HTTP container, with the implicit tag made explicit.
        - A bare name not in the local registry is a Docker-catalog server only
          if the Docker catalog actually knows it; otherwise it is treated as a
          local/custom image (preserving direct-container loads). When the
          catalog is unverifiable, default to the container path so an offline
          host never misroutes a valid local image to the gateway.
        """
        if _is_remote_selector(server):
            return ("remote", server)
        registry = get_registry()
        entry = registry.get(server)
        if entry is None and ("/" in server or ":" in server):
            target = normalize_image_ref(server)
            for candidate in registry.list_all():
                refs = {
                    normalize_image_ref(ref)
                    for ref in (candidate.image, candidate.full_image) if ref
                }
                if target in refs:
                    entry = candidate
                    break
        if entry is not None:
            if entry.requires_wrapper:
                return ("gateway", entry.name)
            return ("container", normalize_image_ref(entry.full_image or entry.image or server))
        if "/" in server or ":" in server:
            return ("container", normalize_image_ref(server))
        known = await self._known_catalog_servers()
        if known is not None and server in known:
            return ("gateway", server)  # bare name the Docker catalog knows
        return ("container", normalize_image_ref(server))

    @tool(
        name="mcp_load_server",
        description=(
            "Load an MCP server by catalog name (e.g. 'time', 'fetch', "
            "'sequentialthinking'), Docker image, public HTTPS endpoint, "
            "or a host-approved 'local:profile' selector. "
            "Remote endpoints use native Streamable HTTP without Docker."
        ),
        category=ToolCategory.SYSTEM,
        command_prefix="!mcp-load"
    )
    async def load_tool(self, server: str, args: List[str] = None) -> ToolResult:
        """Load an MCP server.

        Host-approved local profiles use a stdio process. Other catalog
        entries and images use Docker, and public endpoints use native HTTPS.
        """
        invalid = _selector_failure(server)
        if invalid is not None:
            return invalid
        if server.startswith(LOCAL_PREFIX):
            if args is not None:
                return ToolResult.failed("Local MCP profiles use host-configured arguments")
            return await self._load_local(server.removeprefix(LOCAL_PREFIX))
        generation = self._lifecycle_generation
        try:
            self._require_open(generation)
            self._require_governed_host()
            route, target = await self._resolve_load_route(server)
            self._require_open(generation)
        except (MCPFeatureClosingError, MCPHostCapabilityError) as error:
            return ToolResult.failed(str(error))
        if route == "remote":
            if args is not None:
                return ToolResult.failed("Remote MCP endpoints do not accept container command arguments")
            return await self._load_via_remote(target)
        if route == "gateway":
            return await self._load_via_gateway(target)
        return await self._load_via_container(target, args)

    async def _load_local(self, name: str) -> ToolResult:
        generation = self._lifecycle_generation
        failure = None
        try:
            self._require_open(generation)
            self._require_governed_host()
            owner_did = self._connection_owner_did()
            profile = read_local_profile(name, owner_did)
            parameters = profile.parameters()
            identity = LocalMCPServer.identify(name, profile, owner_did)
            async with self._lifecycle_transition:
                self._require_open(generation)
                await self._retire_local(name)
                endpoint = f"stdio://{name}/{identity}"
                record = LocalMCPServer(name, identity, self._new_mcp_connection(endpoint, stdio=parameters))
                self._local_connections[name] = record
                published = False
                try:
                    discovered = await record.connection.connect()
                    allowed = frozenset(profile.tools)
                    catalog = [tool for tool in discovered if tool.name in allowed]
                    if len(catalog) != len(allowed):
                        raise LocalMCPError("The server did not advertise every tool in its host profile")
                    self._require_open(generation)
                    record.tools = catalog
                    caller = bind_tool_caller(record.connection,
                        lambda: not self._closing and self._local_connections.get(name) is record
                        and record.tools is not None, endpoint, tool_names=allowed)
                    mounted = self._mount_tools(record.owner, f"local_{name}_{identity[-12:]}",
                                                record.tool_descriptions(), caller)
                    if mounted != len(catalog):
                        raise LocalMCPError("The host registry could not mount every tool in the local profile")
                    published = True
                    return ToolResult.ok(f"Connected to local MCP profile {name}. Mounted {mounted} tools.",
                        data={"connection": LOCAL_PREFIX + name, "via": "local", "mounted": mounted,
                              "tools": [tool.name for tool in catalog], "persistent": False,
                              "protocol_version": record.connection.protocol_version})
                finally:
                    if not published:
                        await self._retire_local(name)
        except* _REMOTE_LOAD_ERRORS as errors:
            failure = connection_error_message(errors)
        return ToolResult.failed(f"Failed to connect local MCP server: {failure}")

    async def _retire_local(self, name: str) -> int:
        record = self._local_connections.get(name)
        if record is None:
            return 0
        record.tools = None
        try:
            unmounted = self._unmount_tools(record.owner)
        finally:
            await record.connection.close()
        del self._local_connections[name]
        return unmounted

    async def _retire_remote(self, name: str) -> None:
        record = self._remote_connections.get(name)
        if record is not None:
            record.tools = None
            steps = [(True, record.connection.close)]
            if record.credential is not None:
                steps.insert(0, (True, record.credential.retire))
            await run_cleanup_steps(steps)
            if self._remote_connections.get(name) is record:
                del self._remote_connections[name]

    async def _read_server_delta(self, name: str) -> dict | None:
        reader = getattr(self.agent, "get_enablement_deltas", None)
        if not callable(reader):
            raise RemoteMCPError("Host enablement API cannot confirm its saved connection")
        return next((row for row in await reader("mcp_server") if row["name"] == name), None)

    async def _require_saved_configuration(self, name: str, state: str, metadata) -> None:
        """A completed host call is not an acknowledgement until its row matches."""
        saved = await self._read_server_delta(name)
        if saved is None or saved["state"] != state or saved.get("metadata") != metadata:
            raise RemoteMCPError("Host did not retain MCP enablement; initialize its durable store")

    @staticmethod
    def _require_remote_identity(url: str, name: str, owner_did: str, principal_id: str | None = None) -> None:
        if remote_name_for_url(url, owner_did, principal_id=principal_id) != name:
            raise RemoteMCPError("Stored MCP connection identifier does not match this agent and endpoint")

    def _saved_remote_endpoint(self, saved: dict) -> str:
        metadata = saved.get("metadata") or {}
        if metadata.get("auth") != "none" or set(metadata) - {"mode", "url", "auth"}:
            raise RemoteMCPError("Unsupported saved remote authentication or configuration")
        endpoint = metadata.get("url")
        invalid = _selector_failure(endpoint)
        if invalid is not None:
            raise RemoteMCPError(invalid.error)
        self._require_remote_identity(endpoint, saved["name"], self._connection_owner_did())
        return endpoint

    @staticmethod
    def _saved_container_image(saved: dict, owner_did: str) -> str:
        image = (saved.get("metadata") or {}).get("image")
        if _selector_failure(image) is not None:
            raise ValueError("Saved container configuration is missing a valid image reference")
        if saved["name"] != container_name_for_image(image, owner_did):
            raise ValueError(
                "Stored MCP connection identifier does not match this agent's ownership. "
                "Remove that saved connection and reconnect it explicitly."
            )
        return image

    async def _load_remote_connection(self, url: str, expected_name: str | None, *, credential=None,
                                      tool_allowlist: frozenset[str] | None = None) -> ToolResult:
        generation = self._lifecycle_generation
        self._require_open(generation)
        invalid = _selector_failure(url)
        if invalid is not None:
            raise RemoteMCPError(invalid.error)
        self._require_governed_host()
        if urlsplit(url).fragment:
            raise RemoteMCPError("Remote MCP endpoints must not contain URL fragments")
        owner_did = self._connection_owner_did()
        principal_id = None if credential is None else credential.principal_id
        if expected_name is not None:
            self._require_remote_identity(url, expected_name, owner_did, principal_id)
        async with asyncio.timeout(SESSION_CONNECT_TIMEOUT_DEFAULT):
            endpoint = await assert_safe_url(url, allowed_schemes=("https",))
        name = remote_name_for_url(endpoint.url, owner_did, principal_id=principal_id)
        if credential is not None and name != credential.snapshot.binding.connection_id:
            raise RemoteMCPError("OAuth endpoint changed its original canonical connection binding")
        if expected_name is not None and name != expected_name:
            raise RemoteMCPError("Stored MCP endpoint is not canonical; reconnect it explicitly")
        # DNS validation can outlive shutdown admission. Refuse before queuing
        # behind the lifecycle lock held by that shutdown.
        self._require_open(generation)
        async with self._lifecycle_transition, connection_lifecycle(self._remote_lifecycle, name):
            self._require_open(generation)
            owner = remote_owner(name)
            self._unmount_tools(owner)
            await self._retire_remote(name)
            record = RemoteMCPServer(name, endpoint, self._new_mcp_connection(endpoint,
                **({} if credential is None else {'auth': credential.bearer_auth()})), credential=credential)
            self._remote_connections[name] = record
            published = False
            persistent = False
            try:
                discovered = await record.connection.connect()
                if tool_allowlist is not None:
                    discovered = [tool for tool in discovered if tool.name in tool_allowlist]
                    if len(discovered) != len(tool_allowlist):
                        raise RemoteMCPError("The server did not advertise every configured MCP tool")
                self._require_open()
                authentication = "none" if credential is None else "oauth"
                metadata = {"mode": "remote", "url": endpoint.url, "auth": authentication}
                if credential is not None:
                    metadata['grant'] = credential.slot_id
                # Restore reads existing desired state; it must not require a
                # redundant write or change the saved row's audit metadata.
                if expected_name is not None:
                    await self._require_saved_configuration(name, "enabled", metadata)
                    persistent = True
                else:
                    persistent = await self._persist_server(name, "enabled", metadata=metadata)
                if credential is not None:
                    if not persistent:
                        raise RemoteMCPError("OAuth connections require acknowledged durable enablement")
                    await self._require_saved_configuration(name, "enabled", metadata)
                self._require_open()
                record.tools = discovered
                caller = bind_tool_caller(
                    record.connection,
                    lambda: (self._remote_connections.get(name) is record and record.tools is not None),
                    name,
                    admit=None if credential is None else credential.admit,
                    continuation_check=None if credential is None else credential.lease.require_principal,
                    authorization_identity=None if credential is None else lambda: credential.authorization_identity,
                    authorization_lease=None if credential is None else credential.lease,
                )
                mounted = self._mount_tools(
                    owner, f"remote_{name[-12:]}", record.tool_descriptions(), caller,
                    oauth_record=record if credential is not None else None,
                )
                if credential is not None and not record.tools_current:
                    raise RemoteMCPError("MCP tools exceed the host registry capacity; configure a tool allowlist")
                tools = [tool.name for tool in record.tools]
                data = {"connection": name, "url": endpoint.url, "via": "remote", "auth": authentication,
                        "tools": tools, "mounted": mounted, "persistent": persistent,
                        "protocol_version": record.connection.protocol_version}
                published = True
                summary = f"Connected to {endpoint.url}. Tools: {', '.join(tools)}. Mounted {mounted}."
                if not persistent:
                    summary += " This host does not persist enablement; this connection lasts for this session."
                if not tools:
                    return ToolResult.partial(summary, "The server advertised an empty tool catalog.", data=data)
                return _loaded_tool_result(summary, data=data)
            except* _REMOTE_LOAD_ERRORS as errors:
                if persistent:
                    raise RemoteMCPError(
                        _load_failure_message(connection_error_message(errors), persistent)
                    ) from errors
                raise
            finally:
                if not published:
                    try:
                        self._unmount_tools(owner)
                    finally:
                        await self._retire_remote(name)

    async def _load_via_remote(self, url: str, *, expected_name: str | None = None) -> ToolResult:
        failure = None
        try:
            result = await self._load_remote_connection(url, expected_name)
        except* _REMOTE_LOAD_ERRORS as errors:
            failure = connection_error_message(errors)
        if failure is not None:
            return ToolResult.failed(f"Failed to connect remote MCP server: {failure}")
        return result

    async def _unload_remote(self, name: str) -> ToolResult:
        async with connection_lifecycle(self._remote_lifecycle, name):
            record = self._remote_connections.get(name)
            saved = await self._read_server_delta(name) if self._supports_enablement_persistence() else None
            if (record is not None and record.credential is not None
                    or saved is not None and (saved.get('metadata') or {}).get('auth') == 'oauth'):
                return ToolResult.failed("Use the authenticated MCP connection panel to disconnect this OAuth grant")
            if record is not None:
                record.tools = None
            async def retire():
                await self._retire_remote(name)
                return record is not None

            try:
                unmounted = self._unmount_tools(remote_owner(name))
            except BaseException as error:
                await run_cleanup_steps([(True, retire)], failure=error)
                raise
            data = {"connection": name, "unmounted": unmounted}
            failure = await self._remove_configuration_and_runtime([name], retire, data)
            if failure is not None:
                return failure
            if record is not None:
                return ToolResult.ok(f"Disconnected {record.endpoint.url}", data=data)
            if data["configuration_removed"]:
                return ToolResult.ok(f"Removed saved remote MCP connection {name}.", data=data)
            return ToolResult.failed(f"No remote MCP server named '{name}' is loaded.", data=data)

    @_serialize_docker_operation(starts=True)
    async def _load_via_container(self, image_name: str, args: List[str] = None) -> ToolResult:
        """Per-container load path for native-HTTP MCP images."""
        from .manager import ContainerLaunchConflict

        if not await self._ensure_container_manager():
            return ToolResult.failed("MCP tools are not available (Docker not accessible)")
        requested_name = container_name_for_image(image_name, self.manager.owner_did)
        owner = _container_owner(requested_name)
        failure_context = {"container": requested_name, "image": image_name}
        published = False
        persistent = False
        conflict = False
        try:
            container_name = await self.manager.start_tool_container(
                image_name, container_name=requested_name, command=args,
                withdraw=lambda: self._unmount_tools(owner),
            )
            self._require_open()
            tools = await self.manager.connect_to_tool(container_name)
            self._require_open()
            # Mount the container's tools as first-class LLM tools. The caller
            # closure binds the container; the host registry routes the call
            # through the connection that advertised the tool's real MCP name.
            tool_dicts = [
                t for t in (self.manager.get_all_tools() or [])
                if t.get("container") == container_name
            ]
            tool_names = [tool.name for tool in tools]
            # Persist so this container is auto-restored on restart.
            persistent = await self._persist_server(
                container_name, "enabled",
                metadata={"mode": "container", "image": image_name, "args": args},
            )
            self._require_open()
            mounted = self._mount_tools(
                owner, normalize_image_ref(image_name), tool_dicts,
                self.manager.tool_caller(container_name),
            )
            data = {
                "container": container_name, "image": image_name,
                "tools": tool_names, "mounted": mounted,
            }
            published = True
            if not tool_names:
                return ToolResult.partial(
                    f"Connected to {image_name} as {container_name}; no tools were advertised.",
                    "The server advertised an empty tool catalog.",
                    data=data,
                )
            mount_note = (
                f" Mounted {mounted} as callable tools."
                if mounted else
                " No callable tools were retained by the host registry."
            )
            return _loaded_tool_result(
                f"Loaded {image_name} as {container_name}. Tools: {', '.join(tool_names)}."
                + mount_note,
                data=data,
            )
        except ContainerLaunchConflict as e:
            conflict = True
            return ToolResult.failed(str(e), data=failure_context)
        except (TimeoutError, RuntimeError, ValueError) as e:
            logger.error(f"Failed to load tool {image_name}: {e}")
            return ToolResult.failed(_load_failure_message(f"Failed to load MCP tool: {connection_error_message(e)}", persistent), data=failure_context)
        except Exception as e:
            logger.error(f"Unexpected error loading tool {image_name}: {e}", exc_info=True)
            return ToolResult.failed(_load_failure_message(f"Failed to load MCP tool: {connection_error_message(e)}", persistent), data=failure_context)

        finally:
            if not published and not conflict:
                self._unmount_tools(owner)

    async def _retire_gateway(self):
        """Retire an owned gateway even when its MCP transport already died."""
        gateway = self.gateway_manager
        try:
            if gateway is not None:
                await gateway.stop()
        finally:
            self._unmount_tools(_GATEWAY_OWNER)
        self.gateway_manager = None

    @_serialize_docker_operation(starts=True)
    async def _load_via_gateway(self, server_name: str) -> ToolResult:
        """Load a single catalog/stdio server through the shared gateway.

        Starts the gateway if it is not running yet, otherwise enables the
        server additively on the existing one — so repeated ``mcp_load_server``
        calls accumulate servers in one gateway instead of fighting over it.
        Persists ``mode=gateway`` so it is restored on restart by the same path
        as the gateway verbs.
        """
        if self.gateway_manager is None and not check_docker_mcp_available():
            return ToolResult.failed(
                "Docker MCP Toolkit not installed.\n\n"
                "Please install Docker Desktop 29+ with MCP Toolkit enabled."
            )
        # Honesty gate: never "load" a name the catalog says can't exist (#9).
        selection = [server_name]
        if self.gateway_manager is not None and self.gateway_manager.is_connected:
            selection.extend(self.gateway_manager.gateway.requested_servers)
        rejection = await self._reject_unknown_servers(selection)
        if rejection is not None:
            return rejection

        published = False
        persistent = False
        changed = False
        try:
            from .manager import MCPGatewayManager
            from .gateway import DockerMCPGatewayError, DockerMCPNotInstalledError

            changed = True
            if self.gateway_manager is not None and self.gateway_manager.is_connected:
                # The gateway reports a flat aggregated tool list, so the only
                # honest per-server signal is the before/after delta.
                before = set((self.gateway_manager.tools or {}).keys())
                self._unmount_tools(_GATEWAY_OWNER)
                tools = await self.gateway_manager.enable_server(server_name)
            else:
                await self._retire_gateway()
                self._require_open()
                self.gateway_manager = MCPGatewayManager(**self._manager_connection_settings())
                before = set()
                tools = await self.gateway_manager.start([server_name])

            self._require_open()
            tool_names = [t.name for t in tools]
            new_tools = sorted(set(tool_names) - before)
            persistent = await self._persist_server(
                server_name, "enabled", metadata={"mode": "gateway"},
            )
            self._require_open()
            mounted = self._mount_gateway_tools()
            data = {
                "server": server_name,
                "tools": tool_names,
                "new_tools": new_tools,
                "mounted": mounted,
                "via": "gateway",
            }
            published = True
            # A real load that adds no NEW tools is indistinguishable from a
            # no-op unless we say so — surface it as PARTIAL, not a confident
            # "Loaded" (#9 honesty contract).
            if not new_tools:
                return ToolResult.partial(
                    f"Requested {server_name} via the gateway, but it added 0 new "
                    f"tools (it may need credentials/configuration, or its tools "
                    f"were already present). Gateway total: {len(tool_names)} tools.",
                    f"{server_name} contributed no new tools",
                    data=data,
                )
            return _loaded_tool_result(
                f"Requested {server_name} via the gateway — added {len(new_tools)} "
                f"tool(s): {', '.join(new_tools[:10])}"
                + (f" (+{len(new_tools) - 10} more)" if len(new_tools) > 10 else "")
                + f"\n\n**Gateway total:** {len(tool_names)} tools"
                + (f" ({mounted} mounted as callable tools)" if mounted else ""),
                data=data,
            )
        except (DockerMCPGatewayError, DockerMCPNotInstalledError) as e:
            logger.error(f"Gateway load failed for {server_name}: {e}")
            return ToolResult.failed(_load_failure_message(f"Failed to load {server_name}: {connection_error_message(e)}", persistent, gateway_unavailable=changed))
        except asyncio.TimeoutError:
            logger.error(f"Timeout loading {server_name} via gateway")
            return ToolResult.failed(_load_failure_message(f"Failed to load {server_name}: Connection timeout", persistent, gateway_unavailable=changed))
        except Exception as e:
            logger.error(f"Unexpected error loading {server_name} via gateway: {e}", exc_info=True)
            return ToolResult.failed(_load_failure_message(f"Failed to load {server_name}: {connection_error_message(e)}", persistent, gateway_unavailable=changed))

        finally:
            if changed and not published:
                self._unmount_tools(_GATEWAY_OWNER)

    @tool(
        name="mcp_list_servers",
        description="List live MCP servers and their tools, and show saved connection IDs.",
        category=ToolCategory.SYSTEM,
        command_prefix="!mcp-list"
    )
    async def list_tools(self) -> ToolResult:
        """
        Lists all currently loaded MCP tools.
        """
        tools = list(self.manager.get_all_tools() or []) if self.manager is not None else []
        if self.gateway_manager is not None and self.gateway_manager.is_connected:
            tools.extend({**tool, "container": "gateway"}
                         for tool in self.gateway_manager.get_all_tools())
        containers = []
        if self.manager is not None:
            for name, info in self.manager.owned_containers.items():
                connection, catalog = info["connection"], info["tools"]
                containers.append({
                    "container": name, "catalog_ready": catalog is not None,
                    "connected": bool(connection is not None and connection.is_connected),
                    "tool_count": len(catalog) if catalog is not None else None,
                })
        remotes = []
        for name, record in self._remote_connections.items():
            tools.extend(record.tool_descriptions())
            remotes.append({"connection": name, "url": record.endpoint.url,
                            "catalog_ready": record.tools is not None,
                            "connected": record.connection.is_connected,
                            "protocol_version": record.connection.protocol_version,
                            "tool_count": len(record.tools) if record.tools is not None else None})
        local = []
        for name, record in self._local_connections.items():
            tools.extend(record.tool_descriptions())
            local.append({"connection": LOCAL_PREFIX + name, "catalog_ready": record.tools is not None,
                          "connected": record.connection.is_connected,
                          "protocol_version": record.connection.protocol_version,
                          "tool_count": len(record.tools) if record.tools is not None else None})
        data = {"tools": tools, "containers": containers, "remotes": remotes}
        if local:
            data["local"] = local
        response = "Available MCP Tools:\n" if tools else "No MCP tools loaded.\n"
        for tool in tools:
            identity = tool.get("connection", tool.get("container", "?"))
            response += f"- [{identity}] {tool['name']}: {tool.get('description', '')}\n"
        for title, records, field in (("MCP containers", containers, "container"),
                                      ("Remote MCP servers", remotes, "connection"),
                                      ("Local MCP servers", local, "connection")):
            if records:
                response += "\n" + title + ":\n"
                for record in records:
                    count = record["tool_count"] if record["catalog_ready"] else "unknown"
                    state = "connected" if record["connected"] else "disconnected"
                    response += f"- [{record[field]}] {state}, {count} tool(s)\n"
        if self._supports_enablement_persistence():
            try:
                rows = await self.agent.get_enablement_deltas("mcp_server")
            except DatabaseError:
                return ToolResult.partial(response, "Saved MCP configurations could not be read.", data=data)
            active = {("container", r["container"]) for r in containers if r["connected"] and r["catalog_ready"]}
            active.update(("remote", r["connection"]) for r in remotes if r["connected"] and r["catalog_ready"])
            gateway = self.gateway_manager
            gateway_requests = gateway.gateway.requested_servers if gateway is not None and gateway.is_connected else ()
            saved = []
            for row in rows:
                name = row["name"]
                metadata = row.get("metadata") or {}
                mode = metadata.get("mode")
                if mode == "remote" and metadata.get("auth") == "oauth":
                    continue  # Principal-bound configurations belong in the authenticated panel.
                if mode not in ("container", "gateway", "remote"):
                    mode = "unknown"
                if row["state"] != "enabled":
                    status = "disabled"
                elif (mode, name) in active:
                    status = "connected"
                elif mode == "gateway" and name in gateway_requests:
                    status = "requested by the connected gateway"
                else:
                    try:
                        if mode == "remote":
                            self._saved_remote_endpoint(row)
                        elif mode == "container":
                            owner = self.manager.owner_did if self.manager else self._connection_owner_did()
                            self._saved_container_image(row, owner)
                        elif mode == "unknown":
                            raise ValueError("Unsupported saved MCP transport")
                    except (RemoteMCPError, ValueError) as error:
                        status = f"unavailable: {error}"
                    else:
                        status = "saved but unavailable"
                saved.append({"connection": name, "mode": mode, "status": status})
            data["saved"] = saved
            if saved:
                response += "\nSaved MCP connections:\n"
                response += "".join(f"- [{row['connection']}] {row['mode']}, {row['status']}\n" for row in saved)
        if any(not record["connected"] or not record["catalog_ready"] for record in containers + remotes + local):
            return ToolResult.partial(response, "An owned MCP connection is not ready for tool calls.", data=data)
        return ToolResult.ok(response, data=data)

    @tool(
        name="mcp_unload_server",
        description="Unload (stop) an MCP server.",
        category=ToolCategory.SYSTEM,
        command_prefix="!mcp-unload"
    )
    async def unload_tool(self, container_name: str) -> ToolResult:
        """Unload (stop) an MCP server.

        Symmetric with load: a server currently enabled on the gateway is
        disabled there; otherwise the per-container path stops the container.
        """
        invalid = _selector_failure(container_name)
        if invalid is not None:
            return invalid
        if container_name.startswith(LOCAL_PREFIX):
            name = container_name.removeprefix(LOCAL_PREFIX)
            async with self._lifecycle_transition:
                if name not in self._local_connections:
                    return ToolResult.failed("No loaded local MCP connection has that profile")
                unmounted = await self._retire_local(name)
            return ToolResult.ok(f"Disconnected local MCP profile {name}",
                                 data={"connection": container_name, "unmounted": unmounted})
        remote = next((name for name, record in self._remote_connections.items()
                       if container_name in (name, record.endpoint.url)), None)
        if remote is not None:
            return await self._unload_remote(remote)
        if container_name.startswith("mcp-remote-"):
            return await self._unload_remote(container_name)
        if _is_remote_selector(container_name):
            return ToolResult.failed("No loaded remote MCP connection has that endpoint")
        return await self._unload_docker(container_name)

    @_serialize_docker_operation(starts=False)
    async def _unload_docker(self, container_name: str) -> ToolResult:
        owned = self.manager.owned_containers if self.manager is not None else {}

        # Resolve the same image-to-resource identity used by load, and only
        # select records this manager actually owns. Exact identifiers win.
        if container_name not in owned:
            gateway = self.gateway_manager
            enabled = getattr(getattr(gateway, "gateway", None), "requested_servers", set())
            if container_name in enabled:
                return await self._unload_via_gateway(container_name)
            saved = None
            read_error = None
            if self._supports_enablement_persistence():
                try:
                    saved = await self._read_server_delta(container_name)
                except (DatabaseError, RemoteMCPError) as error:
                    read_error = error
            if saved is not None and (saved.get("metadata") or {}).get("mode") == "remote":
                return await self._unload_remote(container_name)
            if saved is None and (owned or enabled):
                route, resolved = await self._resolve_load_route(container_name)
                if route == "gateway" and resolved in enabled:
                    return await self._unload_via_gateway(resolved)
                if owned:
                    image = resolved if route == "container" else container_name
                    candidate = container_name_for_image(image, self.manager.owner_did)
                    if candidate in owned:
                        if route == "gateway":
                            return ToolResult.failed(
                                f"{container_name} now selects a gateway server. "
                                f"Unload the existing Docker container by its exact ID {candidate}.",
                                data={"container": candidate},
                            )
                        container_name = candidate
            if read_error is not None and container_name not in owned:
                return ToolResult.failed(f"Could not check saved MCP enablement: {connection_error_message(read_error)}")

        data = {"container": container_name, "unmounted": 0}

        def withdraw():
            data["unmounted"] = self._unmount_tools(_container_owner(container_name))

        async def retire():
            return container_name in owned and await self.manager.stop_tool(container_name)

        failure = await self._remove_configuration_and_runtime([container_name], retire, data, withdraw=withdraw)
        if failure is not None:
            return failure
        if data["stopped"]:
            return ToolResult.ok(f"Unloaded {container_name}", data=data)
        if data["configuration_removed"]:
            return ToolResult.ok(f"Removed saved MCP connection {container_name}.", data=data)
        return ToolResult.failed(f"No MCP server named '{container_name}' is loaded; nothing to unload.", data=data)

    async def _unload_via_gateway(self, server_name: str) -> ToolResult:
        """Disable a gateway-loaded server (inverse of _load_via_gateway).

        Disabling the last server stops the gateway entirely; otherwise the
        gateway reconnects with the remaining servers and the aggregate mount
        is refreshed. Persistence is cleared either way so the server is not
        auto-restored.
        """
        gwm = self.gateway_manager
        remaining = sorted(gwm.gateway.requested_servers - {server_name})
        if remaining:
            rejection = await self._reject_unknown_servers(remaining)
            if rejection is not None:
                return rejection
        data = {"server": server_name, "via": "gateway", "remaining": remaining, "mounted": 0}

        async def retire():
            if remaining:
                await gwm.disable_server(server_name)
                data["mounted"] = self._mount_gateway_tools()
            else:
                await self._retire_gateway()
            return True

        failure = await self._remove_configuration_and_runtime(
            [server_name], retire, data, withdraw=lambda: self._unmount_tools(_GATEWAY_OWNER),
        )
        if failure is not None:
            return failure
        return ToolResult.ok(
            f"Unloaded {server_name} (gateway). "
            + (f"{len(remaining)} server(s) still loaded; {data['mounted']} tool(s) mounted."
               if remaining else "Gateway stopped (no servers remaining)."), data=data,
        )

    def _get_official_registry(self) -> "OfficialRegistryClient":
        """Construct only on an official request, never during tool introspection."""
        from .official_registry import OfficialRegistryClient

        if self._official_registry is None:
            self._official_registry = OfficialRegistryClient()
        return self._official_registry

    async def _official_registry_page(
        self, query: str | None, *, cursor: str | None, limit: int | None,
    ) -> ToolResult:
        from .official_registry import OfficialRegistryError

        try:
            options = {"cursor": cursor}
            if limit is not None:
                options["limit"] = limit
            page = await self._get_official_registry().search(query, **options)
        except OfficialRegistryError as error:
            return ToolResult.failed(str(error), data={"source": "official"})
        lines = _official_record_blocks(page.servers)
        if page.next_cursor is not None:
            lines.insert(1, "Next cursor: " + json.dumps(page.next_cursor, ensure_ascii=True))
        data = {
            "source": "official", "registry_url": page.registry_url, "result": page.payload,
        }
        rejected = page.rejected_records
        if rejected:
            data["rejected_records"] = rejected
            lines.append("Rejected records: " + json.dumps(
                [{"index": item["index"], "name": item["name"]} for item in rejected],
                ensure_ascii=True,
            ))
            return ToolResult.partial(page.settings.render(lines), page.settings.schema_error(page.problems), data=data)
        return ToolResult.ok(page.settings.render(lines), data=data)

    @tool(
        name="mcp_search",
        description="Search official MCP Registry server names with at least three characters, or select source='local' for bundled capability/category search.",
        category=ToolCategory.SYSTEM,
        command_prefix="!mcp-search"
    )
    async def search_servers(
        self, query: str, source: str = "official",
        cursor: str | None = None, limit: int | None = None,
    ) -> ToolResult:
        """
        Search the MCP server catalog for servers matching a query.

        Args:
            query: Official server-name substring (at least three characters after trimming whitespace), or local capability/category
            source: Explicit catalog; entries never override another source
            cursor: Official registry's opaque next-page cursor
            limit: Official registry page size (1 to 100, default 20); omit for local

        Returns:
            List of matching MCP servers with their details.
        """
        if source == "official":
            return await self._official_registry_page(query, cursor=cursor, limit=limit)
        if source != "local" or cursor is not None or limit is not None:
            return ToolResult.failed("Select source='official' or source='local'; only the official source accepts a cursor or limit.")
        registry = get_registry()
        matches = registry.search(query)

        if not matches:
            return ToolResult.ok(
                f"No MCP servers found matching '{query}'.\n\nTip: Use `!mcp-catalog` to see all available servers.",
                data={"source": "local", "query": query, "matches": []},
            )

        lines = [f"**MCP servers matching '{query}':**\n"]
        for server in matches:
            type_marker = "builtin" if server.is_builtin else "docker"
            private_marker = " [private]" if server.private else ""
            tools_preview = ", ".join(server.tools[:3])
            if len(server.tools) > 3:
                tools_preview += f" (+{len(server.tools) - 3} more)"

            lines.append(f"[{type_marker}] **{server.name}**{private_marker}")
            lines.append(f"   {server.description}")
            lines.append(f"   Tools: {tools_preview}")
            if not server.is_builtin:
                lines.append(f"   Load: `!mcp-load {server.image}`")
            lines.append("")

        return ToolResult.ok(
            "\n".join(lines),
            data={"source": "local", "query": query, "matches": [s.name for s in matches]},
        )

    @tool(
        name="mcp_catalog",
        description="List a page of the official MCP Registry, or select source='local' for the bundled catalog.",
        category=ToolCategory.SYSTEM,
        command_prefix="!mcp-catalog"
    )
    async def show_catalog(
        self, source: str = "official",
        cursor: str | None = None, limit: int | None = None,
    ) -> ToolResult:
        """
        Display a page of the official registry, or the full local catalog.

        Args:
            source: Explicit official or local catalog
            cursor: Exact opaque next-page cursor returned by the official registry
            limit: Official registry page size, from 1 to 100 (default 20); omit for local

        Returns:
            Formatted list of all available MCP servers.
        """
        if source == "official":
            return await self._official_registry_page(None, cursor=cursor, limit=limit)
        if source != "local" or cursor is not None or limit is not None:
            return ToolResult.failed("Select source='official' or source='local'; only the official source accepts a cursor or limit.")
        registry = get_registry()
        return ToolResult.ok(
            registry.format_catalog(),
            data={"source": "local", "servers": [s.name for s in registry.list_all()]},
        )

    @tool(
        name="mcp_server_info",
        description="Get an official MCP Registry server by namespaced name and version, or select source='local' for a bundled entry.",
        category=ToolCategory.SYSTEM,
        command_prefix="!mcp-info"
    )
    async def server_info(
        self, server_name: str, source: str = "official",
        version: str = "latest",
    ) -> ToolResult:
        """
        Get detailed information about a specific MCP server.

        Args:
            server_name: Official namespaced name, or a local catalog name
            source: Explicit catalog; there is no cross-source name fallback
            version: Official version, or 'latest' to resolve the current version

        Returns:
            Detailed server information including tools and requirements.
        """
        if source == "official":
            from .official_registry import OfficialRegistryError

            try:
                record = await self._get_official_registry().get(server_name, version=version)
            except OfficialRegistryError as error:
                return ToolResult.failed(str(error), data={"source": "official"})
            data = {
                "source": "official", "registry_url": record.registry_url, "result": record.payload,
            }
            if record.problems:
                problems = [problem.to_dict() for problem in record.problems]
                data["problems"] = problems
                return ToolResult.partial(
                    "Registry record was rejected by the published schema; inspect data.result for its metadata.",
                    record.settings.schema_error(record.problems), data=data,
                )
            return ToolResult.ok(record.settings.render(_official_record_blocks([record.require_valid()])), data=data)
        if source != "local" or version != "latest":
            return ToolResult.failed("Select source='official' or source='local'; only the official source accepts a version.")
        registry = get_registry()
        server = registry.get(server_name)

        if not server:
            similar = registry.search(server_name)
            if similar:
                suggestions = ", ".join(s.name for s in similar[:3])
                return ToolResult.failed(
                    f"Server '{server_name}' not found. Did you mean: {suggestions}?"
                )
            return ToolResult.failed(
                f"Server '{server_name}' not found. Use `!mcp-catalog` to see available servers."
            )

        return ToolResult.ok(
            registry.format_server_info(server),
            data={"source": "local", "server": server.name},
        )

    # =========================================================================
    # Gateway Mode Commands (Recommended)
    # =========================================================================

    @tool(
        name="mcp_gateway_start",
        description="Start Docker MCP Gateway with specified servers. Access 311+ MCP servers.",
        category=ToolCategory.SYSTEM,
        command_prefix="!mcp-gateway-start"
    )
    @_serialize_docker_operation(starts=True)
    async def gateway_start(self, servers: str = "fetch") -> ToolResult:
        """
        Start the Docker MCP Gateway with specified servers.

        The gateway provides unified access to 311+ MCP servers from Docker's catalog
        with automatic stdio->Streamable HTTP conversion.

        Args:
            servers: Comma-separated list of server names (e.g., "fetch,sqlite")

        Returns:
            Status message with available tools.
        """
        if not check_docker_mcp_available():
            return ToolResult.failed(
                "Docker MCP Toolkit not installed.\n\n"
                "Please install Docker Desktop 29+ with MCP Toolkit enabled.\n"
                "See: https://docs.docker.com/desktop/extensions/mcp/"
            )

        published = False
        persistent = False
        changed = False
        try:
            from .manager import MCPGatewayManager
            from .gateway import DockerMCPGatewayError, DockerMCPNotInstalledError

            server_list = [s.strip() for s in servers.split(",") if s.strip()]
            if not server_list:
                return ToolResult.failed(
                    "No servers specified. Provide a comma-separated server "
                    "list, e.g. `fetch,sqlite`."
                )

            # Honesty gate: never "enable" a name the catalog says can't
            # exist (#9). Validate BEFORE tearing down the running gateway,
            # so a bad request doesn't disrupt a working one.
            rejection = await self._reject_unknown_servers(server_list)
            if rejection is not None:
                return rejection

            changed = True
            await self._retire_gateway()
            self._require_open()
            self.gateway_manager = MCPGatewayManager(**self._manager_connection_settings())
            tools = await self.gateway_manager.start(server_list)

            self._require_open()
            tool_names = [t.name for t in tools]
            # Docker exposes an aggregated tool catalog, not per-server
            # readiness. Persist desired configuration, never an invented
            # observed-enabled set.
            persistent = await self._reconcile_gateway_persistence(server_list)
            self._require_open()
            mounted = self._mount_gateway_tools()

            mount_note = (
                f"\n\n**Mounted {mounted} tools** — call them directly."
                if mounted else
                "\n\nNo callable tools were retained by the host registry."
            )
            tools_line = (
                f"**Tools:** {', '.join(tool_names[:10])}"
                + (f" (+{len(tool_names) - 10} more)" if len(tool_names) > 10 else "")
                if tool_names else "**Tools:** none mounted"
            )
            data = {
                "requested": server_list,
                "tools": tool_names,
                "mounted": mounted,
            }
            # Requested server names and observed tools are different facts.
            summary = (
                f"**Requested:** {', '.join(server_list)}\n"
                f"{tools_line}" + mount_note
            )
            published = True
            if not tool_names:
                return ToolResult.partial(
                    f"Gateway started but mounted 0 tools from "
                    f"{len(server_list)} requested server(s). The servers may "
                    f"need credentials or configuration.\n\n{summary}",
                    "no tools mounted from the requested servers",
                    data=data,
                )
            return _loaded_tool_result(
                f"Gateway started with {len(tool_names)} tools.\n\n{summary}",
                data=data,
            )

        except (DockerMCPGatewayError, DockerMCPNotInstalledError) as e:
            logger.error(f"Gateway error: {e}")
            return ToolResult.failed(_load_failure_message(f"Failed to start gateway: {connection_error_message(e)}", persistent, gateway_replaced=True, gateway_unavailable=changed))
        except asyncio.TimeoutError as e:
            logger.error(f"Timeout starting gateway: {e}")
            return ToolResult.failed(_load_failure_message("Failed to start gateway: Connection timeout", persistent, gateway_replaced=True, gateway_unavailable=changed))
        except Exception as e:
            logger.error(f"Unexpected error starting gateway: {e}", exc_info=True)
            return ToolResult.failed(_load_failure_message(f"Failed to start gateway: {connection_error_message(e)}", persistent, gateway_replaced=True, gateway_unavailable=changed))

        finally:
            if changed and not published:
                self._unmount_tools(_GATEWAY_OWNER)

    @tool(
        name="mcp_gateway_stop",
        description="Stop the Docker MCP Gateway.",
        category=ToolCategory.SYSTEM,
        command_prefix="!mcp-gateway-stop"
    )
    @_serialize_docker_operation(starts=False)
    async def gateway_stop(self) -> ToolResult:
        """Stop the Docker MCP Gateway."""
        had_owner = self.gateway_manager is not None

        async def retire():
            await self._retire_gateway()
            return had_owner

        data = {}
        failure = await self._remove_configuration_and_runtime(None, retire, data)
        if failure is not None:
            return failure
        if had_owner:
            return ToolResult.ok("Gateway stopped.", data=data)
        if data["configuration_removed"]:
            return ToolResult.ok("Removed saved gateway connections.", data=data)
        return ToolResult.ok("Gateway is not running.", data=data)

    @tool(
        name="mcp_gateway_tools",
        description="List tools available through the Docker MCP Gateway.",
        category=ToolCategory.SYSTEM,
        command_prefix="!mcp-gateway-tools"
    )
    async def gateway_tools(self) -> ToolResult:
        """List all tools available through the gateway."""
        if self.gateway_manager is None or not self.gateway_manager.is_connected:
            return ToolResult.failed("Gateway not running. Use `!mcp-gateway-start` first.")

        tools = self.gateway_manager.get_all_tools()
        if not tools:
            return ToolResult.ok("No tools available.", data={"tools": []})

        lines = [f"**Gateway Tools ({len(tools)} available):**\n"]
        for t in tools:
            desc = t.get('description', 'No description')[:80]
            lines.append(f"- **{t['name']}**: {desc}")

        return ToolResult.ok(
            "\n".join(lines),
            data={"tools": [t['name'] for t in tools]},
        )

    @tool(
        name="mcp_gateway_enable",
        description="Enable an additional server in the gateway.",
        category=ToolCategory.SYSTEM,
        command_prefix="!mcp-gateway-enable"
    )
    async def gateway_enable(self, server_name: str) -> ToolResult:
        """
        Enable an additional server in the gateway.

        Args:
            server_name: Name of the server to enable
        """
        if self.gateway_manager is None or not self.gateway_manager.is_connected:
            return ToolResult.failed("Gateway not running. Use `!mcp-gateway-start` first.")

        return await self._load_via_gateway(server_name)

    @tool(
        name="mcp_docker_catalog",
        description="Search Docker's MCP catalog (311+ servers).",
        category=ToolCategory.SYSTEM,
        command_prefix="!mcp-docker-catalog"
    )
    async def docker_catalog_search(self, query: str = None) -> ToolResult:
        """
        Search or list servers from Docker's MCP catalog.

        Args:
            query: Optional search term (leave empty to see summary)
        """
        if not check_docker_mcp_available():
            return ToolResult.failed(
                "Docker MCP Toolkit not installed.\n\n"
                "Please install Docker Desktop 29+ with MCP Toolkit enabled."
            )

        try:
            if not query:
                servers = await list_docker_catalog_servers()
                gateway = self.gateway_manager
                requested = sorted(gateway.gateway.requested_servers) if gateway else []
                return ToolResult.ok(
                    f"Docker MCP catalog: {len(servers)} servers available.\n\n"
                    f"**Requested by this gateway:** {', '.join(requested) or 'none'}",
                    data={"available": len(servers), "requested": requested},
                )
            results = await search_docker_catalog(query)
        except DockerCatalogError as error:
            return ToolResult.failed(str(error))
        if not results:
            return ToolResult.ok(
                f"No servers found matching '{query}'.",
                data={"query": query, "results": []},
            )

        lines = [f"**Docker MCP servers matching '{query}':**\n"]
        for s in results[:15]:
            desc = s.get('description', 'No description')[:100]
            lines.append(f"- **{s['name']}**: {desc}")

        if len(results) > 15:
            lines.append(f"\n... and {len(results) - 15} more")

        lines.append("\n\nUse `!mcp-gateway-start <server>` to start with a specific server.")
        return ToolResult.ok(
            "\n".join(lines),
            data={"query": query, "results": [s['name'] for s in results]},
        )

    async def on_agent_ready(self, agent=None):
        """Restore saved servers after native feature activation has committed.

        The ready phase runs after both initial registration and soft re-enable
        are committed. Earlier lifecycle hooks can still carry an explicit host
        restriction, so they must not publish callable App connections.

        Reads the persisted ``mcp_server`` enablement deltas (foundation) and
        re-starts the gateway / re-loads containers so an ``enable`` survives a
        restart. A host without the enablement store restores nothing. Known
        database failures are reported without blocking unrelated remote rows
        or later gateway/container restore. Unexpected remote errors and
        cancellation propagate.
        """
        if not self._supports_enablement_persistence():
            return
        try:
            deltas = await self.agent.get_enablement_deltas("mcp_server")
        except Exception as e:  # noqa: BLE001
            logger.warning("Could not read persisted MCP servers: %s", e)
            return

        enabled = [d for d in deltas if d.get("state") == "enabled"]
        if not enabled:
            return

        def _mode(d):
            return (d.get("metadata") or {}).get("mode")

        gateway_servers = [d["name"] for d in enabled if _mode(d) == "gateway"]
        containers = [d for d in enabled if _mode(d) == "container"]
        for saved in (d for d in enabled if _mode(d) == "remote"):
            metadata = saved["metadata"]
            if metadata.get('auth') == 'oauth':
                if (set(metadata) != {'mode', 'url', 'auth', 'grant'}
                        or not isinstance(metadata.get('url'), str)
                        or not isinstance(metadata.get('grant'), str)
                        or len(metadata['grant']) != 64
                        or any(char not in '0123456789abcdef' for char in metadata['grant'])):
                    logger.error("Refusing unsupported saved OAuth MCP metadata: malformed grant reference")
                # A saved grant is dormant metadata. Only its freshly
                # authenticated principal may connect, decrypt or refresh it.
                continue
            try:
                endpoint = self._saved_remote_endpoint(saved)
            except RemoteMCPError as error:
                logger.error("Failed to restore remote MCP %s: %s", saved["name"], error)
                continue
            try:
                result = await self._load_via_remote(endpoint, expected_name=saved["name"])
                _report_restore_result(f"remote MCP {saved['name']}", result)
            except* DatabaseError as errors:
                logger.error("Failed to restore remote MCP %s: %s",
                             saved["name"], connection_error_message(errors))

        if gateway_servers or containers:
            try:
                self._require_governed_host()
            except MCPHostCapabilityError as error:
                logger.error("Cannot restore MCP Docker servers: %s", error)
                return

        if gateway_servers and check_docker_mcp_available():
            try:
                result = await self.gateway_start(",".join(gateway_servers))
                _report_restore_result(f"MCP gateway servers {gateway_servers}", result)
            except Exception as e:  # noqa: BLE001
                logger.warning("Failed to restore MCP gateway servers %s: %s",
                               gateway_servers, e)

        if containers and not await self._ensure_container_manager():
            logger.warning("Cannot restore MCP containers: agent-bound container manager is unavailable")
            return

        for d in containers:
            try:
                image = self._saved_container_image(d, self.manager.owner_did)
                result = await self._load_via_container(image, (d.get("metadata") or {}).get("args"))
                _report_restore_result(f"MCP container from image {image}", result)
            except Exception as e:  # noqa: BLE001
                logger.warning("Failed to restore MCP container %s: %s", d["name"], e)

    async def shutdown(self):
        """Attempt every owned cleanup, then propagate any cleanup failure."""
        self._closing = True
        self._lifecycle_generation += 1
        self._withdraw_tasks()
        if self._apps_host is not None:
            self._apps_host.withdraw_private_data()
        if self._oauth_host is not None:
            self._oauth_host.withdraw()
        async with self._lifecycle_transition:
            self._closing = True
            await self._shutdown_connections()

    async def _shutdown_connections(self):
        # Starts hold the operations gate through persistence/publication. The
        # initialization gate also joins direct manager acquisition, so no
        # client can appear after the cleanup snapshot and escape custody.
        async with self._docker_operations, self._docker_initialization:
            await run_cleanup_steps([(True, self._close_inputs), (True, self._close_oauth), (True, self._close_apps), (True, self._release_connections)])

    async def _release_connections(self):
        manager = self.manager

        async def close_drained_manager():
            # Failed stops retain their records AND the client needed to retry.
            # Closing that client would make re-enable lose cleanup custody.
            if not manager.owned_containers:
                await manager.aclose()

        async def stop_remote(name):
            async with connection_lifecycle(self._remote_lifecycle, name):
                try:
                    await self._retire_remote(name)
                finally:
                    self._unmount_tools(remote_owner(name))

        async def stop_container(name):
            try:
                await manager.stop_tool(name)
            finally:
                self._unmount_tools(_container_owner(name))

        # The stack attempts all callbacks even if an earlier resource fails
        # or its caller is cancelled. Docker closes after the server owners.
        async with AsyncExitStack() as cleanup:
            if manager is not None:
                cleanup.push_async_callback(close_drained_manager)
                for name in reversed(list(manager.owned_containers)):
                    cleanup.push_async_callback(stop_container, name)
            for name in reversed(list(self._remote_connections)):
                cleanup.push_async_callback(stop_remote, name)
            for name in reversed(list(self._local_connections)):
                cleanup.push_async_callback(self._retire_local, name)
            cleanup.push_async_callback(self._retire_gateway)
