"""One configuration generation for the feature's Apps and OAuth hosts."""

from __future__ import annotations

import asyncio
import contextvars
import logging
from copy import deepcopy
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

from mcp import types
from packaging.version import Version

from kestrel_sdk.features.contributions import WaitProviderRegistration
from kestrel_sdk.features.ui import UIContributions
from kestrel_sdk.resources import ResourceConflict

from ._lifecycle import MCPFeatureClosingError, join_maintenance, run_cleanup_steps
from .apps_host import AppsSettings, MCPAppsFeatureMixin
from .apps_execution import require_owned_call_host
from .oauth_grants import initialize_grant_schema
from .oauth_runtime import OAuthRuntime, OAuthSettings
from .input_runtime import InputSettings, MCPInputRuntime
from .task_runtime import TaskSettings, MCPTaskRuntime


MCP_OAUTH_CORE_MINIMUM = Version('0.66.19')
MCP_TASK_CORE_MINIMUM = Version('0.66.21')
logger = logging.getLogger(__name__)


class MCPHostFeatureMixin(MCPAppsFeatureMixin):
    def _init_hosts(self):
        self._init_apps()
        self._oauth_settings = OAuthSettings()
        self._oauth_host = self._oauth_runtime = self._oauth_maintenance = None
        self._host_router = None
        self._input_settings = InputSettings()
        self._input_host = self._input_runtime = None
        self._tasks_enabled = False
        self._task_host = self._task_runtime = self._task_maintenance = None
        create_wait_provider = getattr(self.agent, 'create_mcp_task_wait_provider', None)
        self._task_wait = (create_wait_provider(self)
            if callable(create_wait_provider) else None)

    def get_wait_provider_registrations(self):
        if self._task_wait is None:
            return ()
        return (WaitProviderRegistration(self.contribution_owner, self._task_wait.kind, self._task_wait),)

    def _require_tasks_contract(self, inputs, oauth):
        if not inputs.enabled or not oauth.enabled:
            raise ValueError('MCP Tasks require the Inputs and OAuth hosts to be enabled')
        if not hasattr(types.Request, 'normalize_cache_ttl'):
            raise TypeError('MCP Tasks require the Task retention fix in the Kestrel MCP SDK release')
        if self._task_wait is None or not callable(getattr(self.agent, 'create_mcp_task_host', None)):
            raise TypeError("MCP Tasks require Core's durable Task host and wait provider")
        if getattr(self.agent, 'supports_mcp_task_maintenance_admission', None) is not True:
            raise TypeError(f'MCP Tasks require Core {MCP_TASK_CORE_MINIMUM} or newer '
                'with withdrawable Task maintenance admission')

    def _require_tasks_ready(self):
        owner = self._task_maintenance
        if owner is not None and owner.done() and not owner.cancelled():
            raise MCPFeatureClosingError('MCP Task maintenance owner stopped') from owner.exception()
        if owner is None or owner.done() or self._task_host is None or self._task_runtime is None:
            raise MCPFeatureClosingError('MCP Task host is unavailable')
        self._task_host.require_prepared()

    @staticmethod
    def _report_task_maintenance_failure(owner):
        if not owner.cancelled() and (error := owner.exception()) is not None:
            logger.error('MCP Task maintenance owner failed', exc_info=error)

    async def _start_tasks(self, settings):
        """Start the Task owner under the current host configuration generation."""
        settings = TaskSettings.model_validate(settings)
        self._require_inputs_ready()
        if self._task_host is not None:
            raise ResourceConflict('Close the original Task host before replacement')
        generation = self._lifecycle_generation
        def current():
            return (not self._closing and self._lifecycle_generation == generation
                and self._task_host is host
                and (self._task_maintenance is None or not self._task_maintenance.done()))
        host = self.agent.create_mcp_task_host(self, input_host=self._input_host,
            configuration=settings.host, is_current=current)
        self._task_host = host
        try:
            await host.initialize()
            runtime = MCPTaskRuntime(self, host, self._input_runtime)
            self._task_runtime = runtime
            async def maintain():
                try:
                    await runtime.run_maintenance(settings)
                finally:
                    host.withdraw()
            self._task_maintenance = asyncio.create_task(maintain(), context=contextvars.Context(),
                name='mcp-task-local-custody')
            self._task_maintenance.add_done_callback(self._report_task_maintenance_failure)
        except BaseException as error:
            await run_cleanup_steps([(True, self._close_tasks)], failure=error)
            raise

    def _withdraw_tasks(self):
        host = self._task_host
        runtime = self._task_runtime
        if host is not None:
            host.withdraw()
        if runtime is not None:
            runtime.stop_maintenance()

    async def _close_tasks(self):
        host = self._task_host
        if host is None:
            return
        runtime = self._task_runtime
        maintenance = self._task_maintenance
        self._withdraw_tasks()
        try:
            await run_cleanup_steps([(True, lambda: join_maintenance(maintenance, 'MCP Task')),
                (runtime is not None, lambda: runtime.close_observations()),
                (True, host.close)])
        finally:
            if (host.retired and (maintenance is None or maintenance.done())
                    and (runtime is None or not runtime.has_observation_owners)):
                self._task_host = self._task_runtime = self._task_maintenance = None

    @property
    def config_schema(self):
        properties = {
            'apps': AppsSettings.model_json_schema(), 'oauth': OAuthSettings.model_json_schema(),
            'inputs': InputSettings.model_json_schema(),
            'tasks': {'type': 'boolean', 'title': 'MCP Tasks', 'default': False},
        }
        # Each nested Pydantic model generates document-relative references.
        definitions = {}
        for schema in properties.values():
            definitions.update(schema.pop('$defs', {}))
        return {'type': 'object', 'additionalProperties': False, 'properties': properties,
                '$defs': definitions}

    async def get_config(self):
        return {'apps': self._apps_settings.model_dump(mode='json'),
            'oauth': self._oauth_settings.model_dump(mode='json'),
            'inputs': self._input_settings.model_dump(mode='json'), 'tasks': self._tasks_enabled}

    async def set_config(self, config):
        async with self._lifecycle_transition, self._docker_operations, self._docker_initialization:
            self._require_open()
            if not isinstance(config, dict) or set(config) - {'apps', 'oauth', 'inputs', 'tasks'}:
                raise ValueError('MCP configuration accepts Apps, OAuth, Inputs and Tasks settings')
            apps = AppsSettings.model_validate(deepcopy(config.get('apps', self._apps_settings.model_dump())))
            incoming = deepcopy(config.get('oauth', self._oauth_settings.model_dump()))
            if isinstance(incoming, dict) and set(incoming) == {'connector_presets'}:
                incoming = self._oauth_settings.model_dump() | incoming
            oauth = OAuthSettings.model_validate(incoming)
            inputs = InputSettings.model_validate(deepcopy(config.get('inputs', self._input_settings.model_dump())))
            tasks_enabled = config.get('tasks', self._tasks_enabled)
            if not isinstance(tasks_enabled, bool):
                raise TypeError('MCP Tasks setting must be a boolean')
            if tasks_enabled:
                self._require_tasks_contract(inputs, oauth)
            if apps.enabled or oauth.enabled or inputs.enabled:
                self._require_governed_host()
            # Validate the new configuration before retiring its original owners.
            if apps.enabled:
                validate = getattr(self.agent, 'validate_mcp_apps_host_configuration', None)
                if getattr(self.agent, 'supports_mcp_apps_host', None) is not True or not callable(validate):
                    raise TypeError("MCP Apps require Core's authenticated physical View host")
                require_owned_call_host(self.agent)
                apps = apps.model_copy(update={'host': validate(apps.host)})
            if oauth.enabled:
                self._require_oauth_host_contract()
            if inputs.enabled:
                validate = getattr(self.agent, 'validate_mcp_input_host_configuration', None)
                if getattr(self.agent, 'supports_mcp_input_host', None) is not True or not callable(validate):
                    raise TypeError('MCP input requires Core\'s authenticated durable input host')
                inputs = inputs.model_copy(update={'host': validate(inputs.host)})
            # Presets only prefill consent forms. They do not select grants,
            # alter tool policy or require retiring live Views, Tasks or leases.
            if (apps == self._apps_settings and inputs == self._input_settings
                    and tasks_enabled == self._tasks_enabled
                    and oauth == self._oauth_settings.model_copy(
                        update={'connector_presets': oauth.connector_presets})):
                await self._start_configured_hosts()
                if self._oauth_settings != oauth:
                    self._oauth_settings = oauth
                    if self._oauth_runtime is not None:
                        self._oauth_runtime.settings = oauth
                return
            if (self._remote_connections or self._local_connections or self.gateway_manager is not None
                    or self.manager is not None and self.manager.owned_containers
                    or self._oauth_runtime is not None and self._oauth_runtime.has_owners):
                raise ResourceConflict('Unload MCP connections and authorization operations before changing host configuration')
            self._lifecycle_generation += 1
            await run_cleanup_steps([(True, self._close_inputs), (True, self._close_oauth), (True, self._close_apps)])
            self._require_open()
            self._apps_settings, self._oauth_settings = apps, oauth
            self._input_settings = inputs
            self._tasks_enabled = tasks_enabled
            await self._start_configured_hosts()

    async def _start_configured_hosts(self):
        if self._apps_settings.enabled or self._oauth_settings.enabled or self._input_settings.enabled:
            self._require_governed_host()
        if self._oauth_settings.enabled:
            self._require_oauth_host_contract()
        if self._tasks_enabled:
            self._require_tasks_contract(self._input_settings, self._oauth_settings)
            if self._task_host is not None:
                self._require_tasks_ready()
        # Readiness refusal does not consume an existing owner's cleanup
        # failure. Explicit shutdown/re-enable joins that original owner.
        if self._apps_settings.enabled and self._apps_host is not None:
            self._require_apps_ready()
        if self._oauth_settings.enabled and self._oauth_host is not None:
            self._require_oauth_ready()
        try:
            if self._input_settings.enabled:
                if self._input_host is None:
                    await self._start_inputs()
                else:
                    self._require_inputs_ready()
            if self._apps_settings.enabled and self._apps_host is None:
                await self._start_apps()
            if self._oauth_settings.enabled and self._oauth_host is None:
                await self._start_oauth()
            if self._tasks_enabled and self._task_host is None:
                await self._start_tasks({'observe': True})
        except BaseException as error:
            await run_cleanup_steps([(True, self._close_inputs), (True, self._close_oauth), (True, self._close_apps)], failure=error)
            raise

    def _require_inputs_ready(self):
        if self._input_host is None or self._input_host.retired or self._input_runtime is None:
            raise MCPFeatureClosingError('MCP input host is unavailable')
        self._input_host.require_prepared()

    async def _start_inputs(self):
        if not Path(__file__).with_name('apps_sandbox').joinpath('input-entry.js').is_file():
            raise RuntimeError('MCP operator input renderer is missing from the installed package')
        generation = self._lifecycle_generation
        def current():
            return (not self._closing and self._lifecycle_generation == generation
                and self._input_host is host)
        host = self.agent.create_mcp_input_host(self, configuration=self._input_settings.host,
            is_current=current)
        self._input_host = host
        try:
            await host.initialize()
            runtime = MCPInputRuntime(self, host)
            host.attach(runtime)
            self._input_runtime = runtime
        except BaseException as error:
            await run_cleanup_steps([(True, host.close)], failure=error)
            raise

    async def _close_inputs(self):
        async def close_input():
            # A failed Task close can still retire that host. Keep the Input
            # owner only while an original Task owner still depends on it.
            host = self._input_host
            if host is None or self._task_host is not None:
                return
            try:
                await host.close()
            finally:
                if host.retired:
                    self._input_host = self._input_runtime = None

        await run_cleanup_steps([(True, self._close_tasks), (True, close_input)])

    def _require_oauth_host_contract(self):
        if (getattr(self.agent, 'supports_mcp_oauth_host', None) is not True
                or not callable(getattr(self.agent, 'create_mcp_oauth_host', None))):
            raise TypeError("MCP OAuth requires Core's authenticated native OAuth host")
        requirement = f'MCP OAuth requires Core {MCP_OAUTH_CORE_MINIMUM} or newer'
        try:
            installed = Version(version('kestrel-sovereign'))
        except PackageNotFoundError as error:
            raise TypeError(requirement) from error
        if installed < MCP_OAUTH_CORE_MINIMUM:
            raise TypeError(requirement)

    def _require_oauth_ready(self):
        if (self._oauth_host is None or self._oauth_host.retired
                or self._oauth_maintenance is None or self._oauth_maintenance.done()):
            raise MCPFeatureClosingError('MCP OAuth maintenance owner is unavailable')

    def _connector_catalog_host_check(self, request):
        generation = self._lifecycle_generation
        host = self._oauth_host
        settings = self._oauth_settings

        def check():
            self._require_open(generation)
            self._require_oauth_ready()
            if self._oauth_host is not host or self._oauth_settings is not settings:
                raise MCPFeatureClosingError('Original MCP OAuth catalog has been replaced')
            host._require_live(request)

        return check

    async def _start_oauth(self):
        generation = self._lifecycle_generation
        def current():
            return (not self._closing and self._lifecycle_generation == generation
                and self._oauth_host is host
                and (self._oauth_maintenance is None or not self._oauth_maintenance.done()))
        host = self.agent.create_mcp_oauth_host(self, is_current=current)
        settings = self._oauth_settings
        try:
            await initialize_grant_schema(host.database)
            self._require_open(generation)
            runtime = OAuthRuntime(self, host, settings)
            host.attach(runtime)
        except BaseException as error:
            await run_cleanup_steps([(True, host.close)], failure=error)
            raise
        async def maintain():
            try:
                while True:
                    await asyncio.sleep(settings.maintenance_seconds)
                    await runtime.maintain()
            finally:
                host.withdraw()
        maintenance = asyncio.create_task(maintain(), context=contextvars.Context(), name='mcp-oauth-retention')
        self._oauth_host, self._oauth_runtime, self._oauth_maintenance = host, runtime, maintenance

    async def _close_oauth(self):
        host, maintenance = self._oauth_host, self._oauth_maintenance
        if host is None:
            return
        host.withdraw()
        if maintenance is not None and not maintenance.done():
            maintenance.cancel()
        try:
            await run_cleanup_steps([(True, lambda: join_maintenance(maintenance, 'MCP OAuth')),
                (True, host.close)])
        finally:
            if host.retired and (maintenance is None or maintenance.done()):
                self._oauth_host = self._oauth_runtime = self._oauth_maintenance = None

    def get_router(self):
        apps = getattr(self.agent, 'supports_mcp_apps_host', None) is True
        oauth = getattr(self.agent, 'supports_mcp_oauth_host', None) is True
        inputs = getattr(self.agent, 'supports_mcp_input_host', None) is True
        if not apps and not oauth and not inputs:
            return None
        from fastapi import APIRouter

        if self._host_router is None:
            router = APIRouter()
            if apps:
                router.include_router(self.agent.create_mcp_apps_router(self, resolve_host=lambda: self._apps_host))
            if oauth:
                from .connector_catalog import connector_catalog_router

                router.include_router(connector_catalog_router(
                    self._get_official_registry, lambda: self._oauth_settings.connector_presets,
                    self._connector_catalog_host_check,
                ))
                router.include_router(self.agent.create_mcp_oauth_router(self, resolve_host=lambda: self._oauth_host))
            if inputs:
                router.include_router(self.agent.create_mcp_input_router(self, resolve_host=lambda: self._input_host))
            result_router = getattr(self.agent, 'create_mcp_task_result_router', None)
            if callable(result_router):
                router.include_router(result_router(self, resolve_host=lambda: self._task_host))
            self._host_router = router
        return self._host_router

    def get_ui_contributions(self):
        modules = []
        if getattr(self.agent, 'supports_mcp_apps_host', None) is True:
            modules.append('parent-entry.js')
        if getattr(self.agent, 'supports_mcp_oauth_host', None) is True:
            modules.append('oauth-panel.js')
        if getattr(self.agent, 'supports_mcp_input_host', None) is True:
            modules.append('input-entry.js')
        if not modules:
            return None
        css = (['oauth-panel.css'] if 'oauth-panel.js' in modules else [])
        if 'input-entry.js' in modules:
            css.append('input-entry.css')
        return UIContributions(static_dir=str(Path(__file__).with_name('apps_sandbox')), modules=modules, css=css)
