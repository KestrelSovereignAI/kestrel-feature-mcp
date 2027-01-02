"""Durable intent for the explicit native MCP OAuth consent operation."""

from __future__ import annotations

from dataclasses import replace
from functools import partial
import time

from mcp.client.auth.exceptions import OAuthRegistrationError
from mcp.client.auth.utils import (
    create_client_info_from_metadata_url, create_oauth_metadata_request, handle_registration_response,
)

from .oauth_grants import OAuthGrantBinding, OAuthGrantTokens
from .oauth_policy import (
    DISCOVERY_PROBE_BODY, DISCOVERY_PROBE_HEADERS, GrantRejected, ResourceGrantRejected,
    _read_metadata_response, positive_seconds,
)
from ._lifecycle import run_cleanup_steps


class IntentTokenStorage:
    """Never give the interactive provider a saved or refreshable credential.

    Core's current phase checker is supplied explicitly, including by the
    fresh callback request. The original operation owns these claim secrets;
    another task cannot reconstruct them from durable slot metadata.
    """

    def __init__(self, policy, store, *, agent_did, principal_id, connection_id, check):
        self.policy, self.store = policy, store
        self.agent_did, self.principal_id, self.connection_id = agent_did, principal_id, connection_id
        self.check = check
        self.claim = None
        self.snapshot = None
        self._abandoned = False

    async def get_client_info(self):
        identity = self.policy.identity
        return create_client_info_from_metadata_url(identity.client_id, [identity.redirect_uri])

    async def set_client_info(self, client):
        selected = self.policy.selection
        if (client.client_id != selected.client_id or client.issuer != selected.issuer
                or client.client_secret is not None or client.token_endpoint_auth_method != 'none'
                or [str(uri) for uri in client.redirect_uris or []] != [selected.redirect_uri]):
            raise GrantRejected('The SDK attempted to replace the approved public client identity')

    async def get_tokens(self):
        return None

    async def authorize(self, *, expected, acknowledge_unknown=False):
        selected = self.policy.selection
        requested = self.policy.requested_scopes
        if requested is None or self.claim is not None:
            raise GrantRejected('Authorization intent requires one original approved redirect')
        binding = OAuthGrantBinding(self.agent_did, self.principal_id, self.connection_id,
            selected.server_url, selected.resource, selected.issuer, selected.client_id,
            selected.redirect_uri, requested, selected.protected_metadata, selected.authorization_metadata,
            registered_with=selected.registered_with)
        self.check()
        self.claim = await self.store.begin_authorization(binding, expected=expected,
            acknowledge_unknown=acknowledge_unknown)
        self.check()
        return self.claim.binding

    async def begin_exchange(self):
        if self.claim is None:
            raise GrantRejected('OAuth exchange has no original durable authorization intent')
        self.check()
        self.claim = await self.store.begin_exchange(self.claim)
        self.check()

    async def reject_exchange(self):
        if self.claim is None or self.claim.state != 'exchanging':
            raise GrantRejected('OAuth rejection requires its original exchange intent')
        self.check()
        await self.store.reject_exchange(self.claim)
        self.check()

    async def set_tokens(self, tokens):
        requested = self.policy.requested_scopes
        granted = requested if tokens.scope is None else frozenset(tokens.scope.split())
        if (self.claim is None or self.claim.state != 'exchanging' or requested is None
                or not granted or not granted <= requested or tokens.token_type != 'Bearer'
                or (tokens.expires_in is not None
                    and (type(tokens.expires_in) is not int or tokens.expires_in < 0))):
            raise GrantRejected('OAuth token receipt changed its original approved grant')
        if self.policy.registered_client is not None and (not tokens.refresh_token or not tokens.expires_in):
            raise GrantRejected('The provider did not issue a refreshable offline grant')
        expires_at = None if tokens.expires_in is None else time.time() + tokens.expires_in
        receipt = OAuthGrantTokens(tokens.access_token, tokens.refresh_token, expires_at, granted)
        self.check()
        snapshot = await self.store.complete_authorization(self.claim, receipt)
        # Retain the acknowledged disposition even when the request loses
        # authority immediately after commit. Metadata cannot authorize use.
        self.snapshot = replace(snapshot, tokens=None)
        self.check()
        self.policy.grant_ready = True

    async def abandon(self, check):
        if self.claim is None or self.claim.state != 'authorizing' or self._abandoned:
            return
        check()
        current = await self.store.read(self.claim.binding)
        check()
        if (current is not None and current.state == 'authorizing'
                and current.revision == self.claim.revision):
            await self.store.abandon_authorization(self.claim)
            check()
        # A replacement revision no longer belongs to this original worker.
        # A failed commit acknowledgement leaves this cleanup retryable.
        self._abandoned = True


class AuthorizationOperation:
    """One retained consent task, with fresh authority per host phase."""

    def __init__(self, handle, store, *, agent_did, principal_id, connection_id,
                 server_url, scopes, identity, budgets, check, expected,
                 acknowledge_unknown, close_seconds, issuer_redirect_uri=None):
        import asyncio
        from .oauth_policy import BootstrapPolicy

        self.handle, self.identity, self.budgets = handle, identity, dict(budgets)
        self.server_url = server_url
        self.expected, self.acknowledge_unknown = expected, acknowledge_unknown
        self.close_seconds = positive_seconds(close_seconds)
        self._phase_check = check
        self._withdrawn = False
        self._cancel_requested = False
        self._task = None
        self._transport = None
        self._identity_transport = None
        self._ready = asyncio.get_running_loop().create_future()
        self._callback = asyncio.get_running_loop().create_future()
        self.policy = BootstrapPolicy(server_url, identity, scopes,
            on_exchange=self._begin_exchange, on_rejection=self.storage_rejection,
            response_max_bytes=budgets['response_max_bytes'],
            allow_registration=budgets.get('supports_dynamic_registration') is True,
            issuer_redirect_uri=issuer_redirect_uri)
        self.storage = IntentTokenStorage(self.policy, store, agent_did=agent_did,
            principal_id=principal_id, connection_id=connection_id, check=self._check)

    def _check(self):
        if self._withdrawn:
            raise GrantRejected('The original OAuth authorization was withdrawn')
        self._phase_check()

    async def storage_rejection(self, _code, _definite):
        await self.storage.reject_exchange()

    async def _begin_exchange(self):
        await self.storage.begin_exchange()

    async def _redirect(self, url):
        state = self.policy.redirect(url)
        binding = await self.storage.authorize(expected=self.expected,
            acknowledge_unknown=self.acknowledge_unknown)
        self._check()
        result = {'handle': self.handle, 'authorization_url': url,
            'state': state, 'issuer': binding.issuer, 'resource': binding.resource,
            'scopes': sorted(binding.scopes)}
        if binding.registered_with is not None:
            result['dynamic_registration'] = {
                'client_id': binding.client_id, 'endpoint': self.policy.registration_endpoint,
            }
            if self.policy.selection.issuer_redirect:
                result['dynamic_registration']['issuer_redirect'] = True
        self._ready.set_result(result)

    async def _receive_callback(self):
        result = await self._callback
        self._check()
        return result

    async def _find_metadata(self, client, urls):
        for url in dict.fromkeys(urls):
            self._check()
            response = await client.send(create_oauth_metadata_request(url), auth=None, stream=True)
            await response.aclose()
            self._check()
            if response.status_code == 200:
                return
        raise GrantRejected('Published OAuth metadata was not found')

    async def _register_public_client(self, client, metadata, scope):
        self._check()
        self.storage.store.require_authorization_admission(self.expected,
            acknowledge_unknown=self.acknowledge_unknown)
        request = self.policy.registration_request(metadata, scope)
        response = await client.send(request, auth=None, stream=True)
        try:
            if response.status_code not in {200, 201}:
                raise GrantRejected('OAuth client registration failed')
            await _read_metadata_response(response, self.budgets['response_max_bytes'])
            try:
                registered = await handle_registration_response(response)
            except OAuthRegistrationError:
                raise GrantRejected('The OAuth client registration receipt is invalid') from None
            self._check()
            return self.policy.accept_registration(registered, scope)
        finally:
            await response.aclose()

    async def _acquire_from_metadata(self, metadata, http_options):
        from hmac import compare_digest
        from authlib.common.security import generate_token
        from authlib.integrations.httpx_client import AsyncOAuth2Client
        from mcp.shared.auth import OAuthToken
        from pydantic import ValidationError

        registered_client = self.policy.registered_client
        client_auth = ({'token_endpoint_auth_method': 'none'} if registered_client is None
                       else registered_client.token_auth_parameters())
        async with AsyncOAuth2Client(client_id=self.identity.client_id,
                redirect_uri=self.identity.redirect_uri, **client_auth,
                code_challenge_method='S256', **http_options,
                event_hooks={'request': [self.policy.request], 'response': [self.policy.response]}) as client:
            if self.policy.registration_endpoint is None:
                await self._find_metadata(client, self.policy.resource_metadata_urls)
                await self._find_metadata(client, self.policy.authorization_metadata_urls)
            grant_types = None if metadata is None else metadata.grant_types
            authorization_endpoint, token_endpoint, scope = self.policy.metadata_consent(grant_types)
            if self.policy.registration_endpoint is not None:
                scope = await self._register_public_client(client, metadata, scope)
                client.client_id = self.policy.selection.client_id
                client.redirect_uri = self.policy.selection.redirect_uri
            client.scope = scope
            verifier = generate_token(64)
            resource = self.policy.selection.resource_parameters()
            options = {'prompt': 'consent'} if 'offline_access' in scope.split() else {}
            if registered_client is not None:
                options = dict(registered_client.authorization_parameters)
            url, state = client.create_authorization_url(authorization_endpoint,
                code_verifier=verifier, **resource, **options)
            await self._redirect(url)
            callback = await self._receive_callback()
            if (not callback.code or not callback.state or not callback.state.isascii()
                    or not compare_digest(callback.state, state)):
                raise GrantRejected('The OAuth callback does not match the original consent')
            token = await client.fetch_token(token_endpoint, grant_type='authorization_code',
                code=callback.code, code_verifier=verifier, **resource)
            try:
                receipt = OAuthToken.model_validate(token)
            except ValidationError:
                raise GrantRejected('The OAuth token receipt is invalid') from None
            await self.storage.set_tokens(receipt)

    async def _run(self):
        import httpx2
        from mcp.client.auth import OAuthClientProvider
        from mcp.shared.auth import OAuthClientMetadata
        from .http_limits import IDENTITY_ACCEPT_ENCODING
        from .oauth_http import (
            BudgetedTransport, GuardedAuth, OriginPinnedTransport, fetch_client_document, stateless_oauth_cookies,
        )

        from .oauth_policy import _origin
        self._check()
        metadata = auth = None
        if self.policy.registered_client is None:
            origin = _origin(self.identity.client_id)
            self._identity_transport = BudgetedTransport(OriginPinnedTransport(lambda: {origin}),
                self.budgets['response_max_bytes'], self.budgets['network_seconds'])
            document = await fetch_client_document(self.identity, self.budgets['client_document'],
                transport=self._identity_transport, timeout=self.budgets['network_seconds'])
            self._check()
            metadata = OAuthClientMetadata(**{key: value for key, value in document.items() if key != 'client_id'})
            provider = OAuthClientProvider(server_url=self.server_url, client_metadata=metadata,
                storage=self.storage, redirect_handler=self._redirect,
                callback_handler=self._receive_callback, client_metadata_url=self.identity.client_id)
            # Use the same guarded consent path as public discovery after an
            # issuer selects registration. The SDK supplies the RFC 7591 request.
            auth = GuardedAuth(provider, self.policy,
                stop_after_response=lambda: self.policy.registration_endpoint is not None)
        self._transport = BudgetedTransport(OriginPinnedTransport(lambda: self.policy.approved_origins),
            self.budgets['response_max_bytes'], self.budgets['network_seconds'])
        http_options = {'transport': self._transport, 'headers': {'Accept-Encoding': IDENTITY_ACCEPT_ENCODING},
            'trust_env': False, 'follow_redirects': False, 'timeout': self.budgets['network_seconds'],
            'cookies': stateless_oauth_cookies()}
        discovery_hooks = {} if auth is not None else {'request': [self.policy.request],
                                                       'response': [self.policy.response]}
        async with httpx2.AsyncClient(auth=auth, event_hooks=discovery_hooks, **http_options) as client:
            async with client.stream('POST', self.server_url, content=DISCOVERY_PROBE_BODY,
                                     headers=DISCOVERY_PROBE_HEADERS) as response:
                # Acquisition ends at headers. A later connection performs
                # its own native MCP negotiation and tool discovery.
                if auth is not None and response.status_code in {401, 403}:
                    raise ResourceGrantRejected('The resource rejected the completed OAuth authorization')
            if metadata is None or self.policy.public_discovery or self.policy.registration_endpoint is not None:
                await self._acquire_from_metadata(metadata, http_options)
        self._check()
        if self.storage.snapshot is None:
            raise GrantRejected('The native OAuth exchange did not commit a grant')
        return self.storage.snapshot

    async def start(self):
        import asyncio
        import contextvars

        if self._task is not None:
            raise GrantRejected('The original OAuth operation was already started')
        self._check()
        self._task = asyncio.create_task(self._run(), context=contextvars.Context())
        done, _ = await asyncio.wait({self._ready, self._task}, return_when=asyncio.FIRST_COMPLETED)
        if self._task in done:
            self._check_worker_withdrawal()
            self._task.result()
            raise GrantRejected('OAuth acquisition ended without a consent request')
        self._check()
        return self._ready.result()

    async def complete(self, callback, check):
        import asyncio
        from mcp.client.auth.oauth2 import AuthorizationCodeResult

        check()
        if self._task is None or self._callback.done() or self._withdrawn:
            raise GrantRejected('The original OAuth operation cannot accept another callback')
        self.policy.validate_callback(callback.get('iss'), callback.get('issuer_callback_path'))
        if callback.get('error') is not None:
            await self.cancel(check)
            raise GrantRejected('The authorization server denied this OAuth request')
        self._phase_check = check
        self._callback.set_result(AuthorizationCodeResult(code=callback.get('code'),
            state=callback.get('state'), iss=callback.get('iss')))
        try:
            result = await asyncio.shield(self._task)
        except asyncio.CancelledError:
            self._check_worker_withdrawal()
            raise
        self._check()
        return result

    async def cancel(self, check):
        """Abandon only inside the original live request, then join all owners."""
        check()
        self.withdraw()
        await run_cleanup_steps([(True, partial(self.storage.abandon, check)), (True, self.retire)])
        check()

    def _check_worker_withdrawal(self):
        import asyncio

        task = asyncio.current_task()
        if self._task.cancelled() and task is not None and task.cancelling() == 0:
            raise GrantRejected('The original OAuth authorization was withdrawn')

    def withdraw(self):
        self._withdrawn = True
        if self._task is not None and not self._task.done() and not self._cancel_requested:
            self._cancel_requested = True
            self._task.cancel()

    async def retire(self):
        import asyncio

        self.withdraw()
        if self._task is not None:
            done, _ = await asyncio.wait({self._task}, timeout=self.close_seconds)
            if not done:
                raise TimeoutError('The original OAuth acquisition worker has not physically closed')
            if not self._task.cancelled():
                self._task.exception()  # Observe failure; closure is acknowledged below.
        # Every independent original owner is attempted even if another close
        # fails. Failed acknowledgements retain their owners for reentry.
        # Physical retirement (including timer/shutdown) never writes custody.
        steps = []
        if self._identity_transport is not None:
            steps.append((True, self._identity_transport.aclose))
        if self._transport is not None:
            steps.append((True, self._transport.aclose))
        await run_cleanup_steps(steps)
