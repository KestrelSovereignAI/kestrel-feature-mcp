"""Shared safe refusals and budgets for native OAuth roles."""

from __future__ import annotations

from contextlib import aclosing
from dataclasses import dataclass, field, replace
from hmac import compare_digest
import json
import math
import sys
import re
from urllib.parse import parse_qs, urlsplit
from urllib.request import parse_http_list

import httpx2
from mcp.client.session import DEFAULT_CLIENT_INFO
from mcp.client.auth.utils import (
    build_oauth_authorization_server_metadata_discovery_urls,
    build_protected_resource_metadata_discovery_urls,
    extract_field_from_www_auth,
    get_client_metadata_scopes,
)
from mcp.shared.auth import OAuthMetadata, OAuthToken, ProtectedResourceMetadata
from mcp_types import (
    CLIENT_CAPABILITIES_META_KEY,
    CLIENT_INFO_META_KEY,
    PROTOCOL_VERSION_META_KEY,
    ClientCapabilities,
    DiscoverRequest,
    DiscoverResult,
    JSONRPCError,
    JSONRPCMessage,
    JSONRPCNotification,
    JSONRPCRequest,
    JSONRPCResponse,
    RequestParams,
    client_notification_adapter,
    jsonrpc_message_adapter,
)
from mcp_types.version import HANDSHAKE_PROTOCOL_VERSIONS, LATEST_MODERN_VERSION, MODERN_PROTOCOL_VERSIONS
from mcp.shared.auth_utils import check_resource_allowed, resource_url_from_server_url
from pydantic import ValidationError

from .google_workspace import (
    GOOGLE_AUTHORIZATION_ENDPOINT, GOOGLE_ISSUER, GOOGLE_TOKEN_AUTH_METHOD,
    GOOGLE_TOKEN_ENDPOINT, WORKSPACE_SCOPES, GoogleWorkspaceClient,
)

DEFAULT_RESPONSE_MAX_BYTES = 65536
_DISCOVERY = DiscoverRequest(params=RequestParams(_meta={
    PROTOCOL_VERSION_META_KEY: LATEST_MODERN_VERSION,
    CLIENT_INFO_META_KEY: DEFAULT_CLIENT_INFO.model_dump(
        mode="json", by_alias=True, exclude_none=True,
    ),
    CLIENT_CAPABILITIES_META_KEY: ClientCapabilities().model_dump(mode="json", by_alias=True, exclude_none=True),
}))
_DISCOVERY_REQUEST = JSONRPCRequest(
    jsonrpc="2.0", id=0, **_DISCOVERY.model_dump(mode="json", by_alias=True, exclude_none=True),
)
DISCOVERY_PROBE_BODY = _DISCOVERY_REQUEST.model_dump_json(by_alias=True, exclude_none=True).encode()
DISCOVERY_PROBE_METHOD = _DISCOVERY.method
DISCOVERY_PROBE_HEADERS = (
    ("Accept", "application/json, text/event-stream"),
    ("Content-Type", "application/json"),
    ("MCP-Method", DISCOVERY_PROBE_METHOD),
    ("MCP-Protocol-Version", LATEST_MODERN_VERSION),
)
_TOKEN_ERRORS = frozenset({
    'invalid_request', 'invalid_client', 'invalid_grant', 'unauthorized_client',
    'unsupported_grant_type', 'invalid_scope',
})
_AUTH_PARAMETER_NAME = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")


def _public_bearer_hints(response):
    """Read parameters from the first Bearer challenge in a public response."""
    hints = {}
    bearer = False
    for item in parse_http_list(response.headers.get('WWW-Authenticate', '')):
        if not item:
            continue
        name, equals, _ = item.partition('=')
        if not equals or not _AUTH_PARAMETER_NAME.fullmatch(name.strip()):
            scheme, *parameters = item.split(None, 1)
            if bearer:
                break
            bearer = scheme.lower() == 'bearer'
            if not bearer or not parameters:
                continue
            item = parameters[0]
        if bearer:
            name, equals, value = item.partition('=')
            field = name.strip().lower()
            if equals and field in {'resource_metadata', 'scope'}:
                if field in hints:
                    raise GrantRejected('The public MCP resource advertised ambiguous OAuth hints')
                value = value.strip()
                if _AUTH_PARAMETER_NAME.fullmatch(value):
                    hints[field] = value
                elif len(value) > 2 and value[0] == value[-1] == '"' and '"' not in value[1:-1]:
                    hints[field] = value[1:-1]
                else:
                    raise GrantRejected('The public MCP resource advertised an invalid OAuth hint')
    return hints


def _public_metadata_urls(server_url, advertised):
    resource = urlsplit(server_url)
    well_known = '/.well-known/oauth-protected-resource'
    # RFC 9728 inserts the well-known suffix before the complete path and query.
    resource_path = resource.path.removesuffix('/')
    urls = [resource._replace(path=well_known + resource_path).geturl(),
            resource._replace(path=well_known, query='').geturl()]
    return [advertised, *urls] if advertised else urls


class GrantRejected(ValueError):
    """Safe diagnostic; never interpolate a token, callback or response body."""


class AdditionalScopeApprovalRequired(GrantRejected):
    """A valid OAuth authorization request exceeded the original approval."""


class ResourceGrantRejected(GrantRejected):
    """The resource refused a grant already committed by its authorization server."""


class TaskObservationBlocked(GrantRejected):
    """A local grant disposition that leaves the remote Task outcome open."""

    def __init__(self, reason: str, message: str):
        super().__init__(message)
        self.reason = reason


def _valid_scope_tokens(scopes: frozenset[str]) -> bool:
    return bool(scopes) and all(isinstance(scope, str) and scope
        and all(33 <= ord(char) <= 126 and char not in {'"', '\\'} for char in scope)
        for scope in scopes)


def _require_approved_consent_scopes(value: str, approved: frozenset[str]) -> frozenset[str]:
    scopes = frozenset(value.split(' '))
    if not _valid_scope_tokens(scopes):
        raise GrantRejected('OAuth consent requires well-formed scope tokens')
    if not scopes <= approved:
        raise AdditionalScopeApprovalRequired('OAuth consent requested scopes outside the approved grant')
    return scopes


def response_budget(value: int) -> int:
    if type(value) is not int or value < 1:
        raise GrantRejected("OAuth response budget must be a positive integer")
    return value


def positive_seconds(value):
    if (type(value) not in (int, float) or value <= 0
            or value > sys.float_info.max or not math.isfinite(value)):
        raise GrantRejected("OAuth timeout must be finite and positive")
    return value


def metadata_document(body: bytes) -> dict:
    try:
        document = json.loads(body, object_pairs_hook=_unique_json_fields)
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise GrantRejected("OAuth metadata is not valid JSON") from None
    if not isinstance(document, dict):
        raise GrantRejected("OAuth metadata must be an object")
    return document


def validate_metadata(model, document):
    try:
        return model.model_validate(document)
    except ValidationError:
        raise GrantRejected("OAuth metadata does not match its protocol schema") from None


async def _read_metadata_response(response, limit):
    mime = response.headers.get('Content-Type', '').partition(';')[0].strip().lower()
    if mime != 'application/json':
        raise GrantRejected('OAuth metadata must be application/json')
    body = await response.aread()
    if len(body) > limit:
        raise GrantRejected('OAuth metadata exceeded its response budget')
    return metadata_document(body)


def _reject_json_constant(_value):
    raise GrantRejected('MCP messages require finite JSON numbers')


def _jsonrpc_envelope(payload):
    try:
        message = json.loads(payload, object_pairs_hook=_unique_json_fields, parse_constant=_reject_json_constant)
        envelope = jsonrpc_message_adapter.validate_python(message)
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError, ValidationError):
        raise GrantRejected('MCP messages require a valid JSON-RPC envelope') from None
    if set(message) - type(envelope).model_fields.keys():
        raise GrantRejected('MCP envelope contains fields outside its protocol shape')
    return message, envelope


async def _public_discovery_result(response, limit):
    mime = response.headers.get('Content-Type', '').partition(';')[0].strip().lower()
    if mime == 'application/json':
        body = await response.aread()
        if len(body) > limit:
            raise GrantRejected('MCP discovery exceeded its response budget')
        _, message = _jsonrpc_envelope(body)
    elif mime == 'text/event-stream':
        message = None
        events = httpx2.EventSource(response, max_event_size=limit)
        try:
            async with aclosing(aiter(events)) as stream:
                async for event in stream:
                    if event.event == 'message' and event.data:
                        _, candidate = _jsonrpc_envelope(event.data)
                        if isinstance(candidate, (JSONRPCResponse, JSONRPCError)):
                            message = candidate
                            break
        except httpx2.SSEError:
            raise GrantRejected('The public MCP discovery event stream is invalid') from None
    else:
        raise GrantRejected('The public MCP discovery response must be JSON or an event stream')
    if not isinstance(message, JSONRPCResponse) or message.id != _DISCOVERY_REQUEST.id:
        raise GrantRejected('The public MCP discovery response does not match the request')
    result = message.result
    ttl = result.get('ttlMs')
    if (type(ttl) is int or (type(ttl) is float and math.isfinite(ttl))) and ttl < 0:
        # A negative discovery cache lifetime is equivalent to immediately stale.
        result = result | {'ttlMs': 0}
    try:
        return DiscoverResult.model_validate(result, by_alias=True, by_name=False)
    except ValidationError:
        raise GrantRejected('The public MCP discovery result is invalid') from None


async def validate_token_request(request, selected, *, grant_type):
    if request.method != "POST" or request.headers.get("Authorization"):
        raise GrantRejected("Token exchange requires the approved client attempt")
    try:
        body = (await request.aread()).decode("ascii")
    except UnicodeDecodeError:
        raise GrantRejected("Malformed OAuth request parameters") from None
    fields = _fields(body, limit=8)
    required = {"client_id": [selected.client_id], "grant_type": [grant_type]}
    if selected.google is None:
        required["resource"] = [selected.resource]
    else:
        candidate = fields.get("client_secret", [""])[0]
        if not candidate.isascii() or not compare_digest(candidate, selected.google.secret.get_secret_value()):
            raise GrantRejected("Token request did not authenticate the registered client")
    if (any(fields.get(key) != value for key, value in required.items())
            or any(len(value) != 1 for value in fields.values())):
        raise GrantRejected("Native token request changed its approved binding")
    allowed = set(required) | {"scope"}
    if selected.google is not None:
        allowed.add("client_secret")
    if grant_type == "authorization_code":
        allowed |= {"code", "code_verifier", "redirect_uri"}
        if (fields.get("redirect_uri") != [selected.redirect_uri]
                or not fields.get("code", [""])[0] or not fields.get("code_verifier", [""])[0]):
            raise GrantRejected("Native authorization-code exchange is incomplete")
    elif grant_type == "refresh_token":
        allowed.add("refresh_token")
        if not fields.get("refresh_token", [""])[0]:
            raise GrantRejected("Native refresh exchange is missing its grant")
    else:
        raise GrantRejected("Unsupported OAuth token role")
    if set(fields) - allowed:
        raise GrantRejected("Native token request contains fields outside this client profile")
    if frozenset(fields.get("scope", [""])[0].split()) - selected.scopes:
        raise GrantRejected("Native token request exceeded the approved scopes")


def _origin(url: str, *, allow_query: bool = False) -> str:
    if not isinstance(url, str):
        raise GrantRejected("Grant endpoints must be exact HTTPS URLs without credentials")
    try:
        parsed = urlsplit(url)
        canonical = httpx2.URL(url) if allow_query else None
        _ = parsed.port
    except (ValueError, httpx2.InvalidURL):
        raise GrantRejected("Malformed OAuth endpoint") from None
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None
            or parsed.password is not None or "#" in url):
        raise GrantRejected("Grant endpoints must be exact HTTPS URLs without credentials")
    # The resource identifier appears in the browser redirect and grant
    # metadata. Accept the supported value-free authentication selector.
    if "?" in url and (not allow_query or url.partition("?")[2] != "login"):
        raise GrantRejected("OAuth endpoint uses an unsupported query selector")
    if canonical is not None and str(canonical) != url:
        raise GrantRejected("OAuth resource and metadata URLs must already be HTTP-canonical")
    return parsed.scheme + "://" + parsed.netloc


def _fields(query: str, *, limit: int) -> dict[str, list[str]]:
    try:
        return parse_qs(query, keep_blank_values=True, strict_parsing=True,
                        max_num_fields=limit)
    except ValueError:
        raise GrantRejected("Malformed OAuth request parameters") from None


@dataclass(frozen=True)
class GrantSelection:
    server_url: str
    resource: str
    issuer: str
    protected_metadata: str
    authorization_metadata: str
    client_id: str
    redirect_uri: str
    scopes: frozenset[str]
    google: GoogleWorkspaceClient | None = field(default=None, repr=False)

    def __post_init__(self):
        server_origin = _origin(self.server_url, allow_query=True)
        issuer_origin = _origin(self.issuer)
        _origin(self.resource, allow_query=True)
        server_resource = resource_url_from_server_url(self.server_url)
        if not check_resource_allowed(server_resource, self.resource):
            raise GrantRejected("The selected resource must be a valid parent of the MCP endpoint")
        if (urlsplit(server_resource).query or urlsplit(self.resource).query) and self.resource != server_resource:
            raise GrantRejected("A query-scoped MCP endpoint requires an exact resource identifier")
        if _origin(self.protected_metadata, allow_query=True) != server_origin:
            raise GrantRejected("Resource metadata must belong to the selected resource origin")
        if _origin(self.authorization_metadata) != issuer_origin:
            raise GrantRejected("Authorization metadata must belong to the selected issuer origin")
        if not isinstance(self.scopes, frozenset) or not _valid_scope_tokens(self.scopes):
            raise GrantRejected("Select explicit immutable OAuth scopes")
        if self.google is None:
            _origin(self.client_id)
            if not urlsplit(self.client_id).path.strip("/"):
                raise GrantRejected("The public CIMD client ID must name a document")
        elif (self.resource != self.server_url or self.issuer != GOOGLE_ISSUER
                or self.client_id != self.google.client_id or self.redirect_uri != self.google.redirect_uri
                or not self.scopes <= WORKSPACE_SCOPES.get(self.server_url, frozenset())):
            raise GrantRejected("The registered Google client requires its exact Workspace resource and read scopes")


class VerifiedGrantPolicy:
    """No client identity, resource, issuer or scope switch during one attempt."""

    def __init__(self, selection: GrantSelection, *, response_max_bytes=DEFAULT_RESPONSE_MAX_BYTES):
        self.selection = selection
        self.response_max_bytes = response_budget(response_max_bytes)
        self.authorization_endpoint: str | None = None
        self.token_endpoint: str | None = None
        self.authorization_metadata: OAuthMetadata | None = None
        self.direct_code_consent_supported = False
        self.resource_verified = False
        self.redirected = False
        self.requested_scopes: frozenset[str] | None = None

    async def response(self, response: httpx2.Response) -> None:
        if response.is_redirect:
            raise GrantRejected("Redirects are refused for MCP and OAuth HTTP requests")
        url = str(response.request.url)
        selected = self.selection
        if url not in {selected.protected_metadata, selected.authorization_metadata}:
            return
        if response.status_code != 200:
            raise GrantRejected("The selected OAuth metadata endpoint did not return 200")
        document = await _read_metadata_response(response, self.response_max_bytes)
        if url == selected.protected_metadata:
            metadata = validate_metadata(ProtectedResourceMetadata, document)
            issuers = document.get("authorization_servers")
            # Google's Workspace PRM spells its root issuer with a slash.
            # Its AS metadata and callback still use the literal issuer below.
            accepted_issuers = {selected.issuer}
            if selected.google is not None:
                accepted_issuers.add(GOOGLE_ISSUER + "/")
            if (document.get("resource") != selected.resource
                    or not issuers or issuers[0] not in accepted_issuers):
                raise GrantRejected("Resource metadata changed the selected resource or issuer")
            methods = metadata.bearer_methods_supported
            if methods is not None and 'header' not in methods:
                raise GrantRejected('The MCP resource does not accept bearer authorization headers')
            if metadata.dpop_bound_access_tokens_required:
                raise GrantRejected('The MCP resource requires sender-constrained OAuth tokens')
            self.resource_verified = True
            return
        metadata = validate_metadata(OAuthMetadata, document)
        # RFC 9207 compares issuer identity strings, not URL-normalized values.
        if not self.resource_verified or document.get("issuer") != selected.issuer:
            raise GrantRejected("Authorization metadata changed the selected issuer")
        if selected.google is None and document.get("client_id_metadata_document_supported") is not True:
            raise GrantRejected("The selected issuer does not advertise CIMD; its own registered client is required")
        if ("S256" not in (metadata.code_challenge_methods_supported or [])
                or "code" not in metadata.response_types_supported
                or not metadata.authorization_endpoint or not metadata.token_endpoint):
            raise GrantRejected("The selected issuer does not support this PKCE code flow")
        if document.get("authorization_response_iss_parameter_supported") is not True:
            raise GrantRejected("The selected issuer does not advertise authorization-response issuer validation")
        if (selected.google is not None
                and not {"authorization_code", "refresh_token"} <= set(metadata.grant_types_supported or [])):
            raise GrantRejected("Google Workspace requires authorization code and refresh grants")
        method = "none" if selected.google is None else GOOGLE_TOKEN_AUTH_METHOD
        if method not in (metadata.token_endpoint_auth_methods_supported or []):
            label = "public-client" if selected.google is None else "registered-client"
            raise GrantRejected(f"The selected issuer does not advertise {label} token authentication")
        authorization, token = str(metadata.authorization_endpoint), str(metadata.token_endpoint)
        if selected.google is None:
            if _origin(authorization) != _origin(selected.issuer) or _origin(token) != _origin(selected.issuer):
                raise GrantRejected("OAuth endpoints left the selected issuer origin")
        elif (authorization, token) != (GOOGLE_AUTHORIZATION_ENDPOINT, GOOGLE_TOKEN_ENDPOINT):
            raise GrantRejected("Google OAuth endpoints changed their registered binding")
        if (self.authorization_endpoint not in {None, authorization}
                or self.token_endpoint not in {None, token}):
            raise GrantRejected("Issuer endpoints changed during the authorization attempt")
        self.authorization_endpoint, self.token_endpoint = authorization, token
        self.authorization_metadata = metadata
        self.direct_code_consent_supported = (
            not document.get('require_pushed_authorization_requests')
            and not document.get('require_signed_request_object')
            and (metadata.grant_types_supported is None or 'authorization_code' in metadata.grant_types_supported)
            and (metadata.response_modes_supported is None or 'query' in metadata.response_modes_supported)
        )

    def redirect(self, url: str) -> str:
        selected = self.selection
        parsed = urlsplit(url)
        if parsed.fragment or parsed.scheme + "://" + parsed.netloc + parsed.path != self.authorization_endpoint:
            raise GrantRejected("Authorization changed its verified endpoint")
        query = _fields(parsed.query, limit=10)
        expected = {"client_id": [selected.client_id], "redirect_uri": [selected.redirect_uri],
                    "response_type": ["code"], "code_challenge_method": ["S256"]}
        if selected.google is None:
            expected["resource"] = [selected.resource]
            if "prompt" in query and "offline_access" in query.get("scope", [""])[0].split():
                expected["prompt"] = ["consent"]
        else:
            expected.update(access_type=["offline"], prompt=["consent"])
        if (set(query) != set(expected) | {"scope", "state", "code_challenge"}
                or any(query.get(key) != value for key, value in expected.items())
                or any(len(value) != 1 for value in query.values())
                or len(query["state"][0]) < 16
                or not re.fullmatch(r"[A-Za-z0-9_-]{43}", query["code_challenge"][0])):
            raise GrantRejected("Authorization changed its approved PKCE/client/resource binding")
        if self.redirected:
            raise GrantRejected("Cannot silently start another consent attempt")
        scopes = _require_approved_consent_scopes(query["scope"][0], selected.scopes)
        self.requested_scopes = scopes
        self.redirected = True
        return query["state"][0]


@dataclass(frozen=True)
class ClientIdentity:
    """Public web identity supplied by the authenticated Core host operation."""

    client_id: str
    redirect_uri: str

    def __post_init__(self):
        if (_origin(self.client_id) != _origin(self.redirect_uri)
                or not urlsplit(self.client_id).path.strip('/')
                or not urlsplit(self.redirect_uri).path.strip('/')):
            raise GrantRejected('OAuth web identity requires exact same-origin document and callback URLs')


class BootstrapPolicy:
    """Verified discovery and one code exchange for a stateless MCP resource.

    Standard discovery candidates come from the SDK. A 404 or 405 permits
    the next standard candidate; malformed metadata or another failure stops
    the attempt. Only verified PRM may approve the issuer's origin.
    """

    def __init__(self, server_url: str, identity: ClientIdentity, scopes: frozenset[str],
                 *, on_exchange, on_rejection=None, response_max_bytes=DEFAULT_RESPONSE_MAX_BYTES):
        self.server_url, self.identity, self.scopes = server_url, identity, scopes
        self.google = identity if isinstance(identity, GoogleWorkspaceClient) else None
        self.response_max_bytes = response_budget(response_max_bytes)
        self.approved_origins = {_origin(server_url, allow_query=True)}
        self.on_exchange, self.on_rejection = on_exchange, on_rejection
        self.resource_metadata_urls: tuple[str, ...] = ()
        self.authorization_metadata_urls: tuple[str, ...] = ()
        self._verified: VerifiedGrantPolicy | None = None
        self.exchange_started = False
        self.grant_ready = False
        self.public_discovery = False
        self._public_scope_hint: str | None = None
        self._probe_seen = False
        self._probe_retried = False

    @property
    def selection(self):
        if self._verified is None or self._verified.authorization_endpoint is None:
            raise GrantRejected('OAuth metadata discovery is not complete')
        return self._verified.selection

    @property
    def requested_scopes(self):
        return None if self._verified is None else self._verified.requested_scopes

    def metadata_consent(self, grant_types):
        selected = self.selection
        issuer = self._verified.authorization_metadata
        if not self._verified.direct_code_consent_supported:
            raise GrantRejected('The selected issuer does not support direct OAuth authorization code consent')
        approved_grant_types = grant_types if 'offline_access' in selected.scopes else None
        requested = self._public_scope_hint or ' '.join(sorted(selected.scopes))
        scopes = get_client_metadata_scopes(requested, None, issuer, approved_grant_types)
        if scopes is None:
            raise GrantRejected('Published OAuth scopes are missing')
        _require_approved_consent_scopes(scopes, selected.scopes)
        return self._verified.authorization_endpoint, self._verified.token_endpoint, scopes

    async def request(self, request):
        url = str(request.url)
        bearer = request.headers.get('Authorization')
        if url == self.server_url:
            if (request.method != 'POST'
                    or request.headers.get('MCP-Method') != DISCOVERY_PROBE_METHOD
                    or request.headers.get('MCP-Protocol-Version') != LATEST_MODERN_VERSION
                    or await request.aread() != DISCOVERY_PROBE_BODY
                    or bool(bearer) != self.grant_ready):
                raise GrantRejected('OAuth acquisition permits only its original MCP discovery probe')
            if self.grant_ready:
                if not self._probe_seen or self._probe_retried:
                    raise GrantRejected('OAuth acquisition cannot replay the completed probe')
                self._probe_retried = True
            else:
                if self._probe_seen:
                    raise GrantRejected('OAuth acquisition cannot replay an unauthenticated probe')
                self._probe_seen = True
            return
        if bearer:
            raise GrantRejected('Credentials cannot leave the selected resource')
        if url in self.resource_metadata_urls or url in self.authorization_metadata_urls:
            if request.method != 'GET':
                raise GrantRejected('Metadata discovery must be an unauthenticated GET')
            if url in self.authorization_metadata_urls:
                self._verified.selection = replace(self._verified.selection, authorization_metadata=url)
            return
        if self._verified is not None and url == self._verified.token_endpoint:
            if not self._verified.redirected or self.exchange_started:
                raise GrantRejected('OAuth code exchange requires its original unused consent attempt')
            selected = replace(self.selection, scopes=self.requested_scopes)
            await validate_token_request(request, selected, grant_type='authorization_code')
            # Reserve before the durable-intent hook. An unacknowledged hook
            # must never make this operation replayable.
            self.exchange_started = True
            await self.on_exchange()
            return
        raise GrantRejected('An unexpected OAuth acquisition request was refused before network I/O')

    async def response(self, response):
        if response.is_redirect:
            raise GrantRejected('Redirects are refused for MCP and OAuth HTTP requests')
        url = str(response.request.url)
        if url == self.server_url:
            if self.grant_ready:
                return
            if response.status_code == 200:
                result = await _public_discovery_result(response, self.response_max_bytes)
                if result.result_type != 'complete':
                    raise GrantRejected('The public MCP discovery result is incomplete')
                if not set(result.supported_versions).intersection(
                        MODERN_PROTOCOL_VERSIONS + HANDSHAKE_PROTOCOL_VERSIONS):
                    raise GrantRejected('The public MCP resource does not advertise a supported protocol')
                hints = _public_bearer_hints(response)
                self._public_scope_hint = hints.get('scope')
                advertised = hints.get('resource_metadata')
                self.public_discovery = True
            elif response.status_code == 401:
                advertised = extract_field_from_www_auth(response, 'resource_metadata')
            else:
                raise GrantRejected('The selected resource did not request OAuth authorization')
            urls = (_public_metadata_urls(self.server_url, advertised) if self.public_discovery
                else build_protected_resource_metadata_discovery_urls(advertised, self.server_url))
            server_origin = _origin(self.server_url, allow_query=True)
            if any(_origin(candidate, allow_query=True) != server_origin for candidate in urls):
                raise GrantRejected('Resource metadata must belong to the selected resource origin')
            self.resource_metadata_urls = tuple(urls)
            return
        if self._verified is not None and url == self._verified.token_endpoint:
            await reject_token_response(response, self.on_rejection)
            return
        if url not in self.resource_metadata_urls and url not in self.authorization_metadata_urls:
            return
        if response.status_code in {404, 405}:
            return
        if response.status_code != 200:
            raise GrantRejected('OAuth metadata discovery did not return 200')
        if url in self.resource_metadata_urls:
            document = await _read_metadata_response(response, self.response_max_bytes)
            metadata = validate_metadata(ProtectedResourceMetadata, document)
            issuers = document.get('authorization_servers')
            if not metadata.authorization_servers or not issuers:
                raise GrantRejected('Resource metadata does not identify an authorization server')
            issuer, resource = issuers[0], document.get('resource')
            if self.google is not None and issuer == GOOGLE_ISSUER + '/':
                issuer = GOOGLE_ISSUER
            _origin(issuer)
            urls = build_oauth_authorization_server_metadata_discovery_urls(issuer, self.server_url)
            selected = GrantSelection(self.server_url, resource, issuer, url, urls[0],
                self.identity.client_id, self.identity.redirect_uri, self.scopes, self.google)
            if self._verified is not None and self._verified.selection != selected:
                raise GrantRejected('Resource metadata changed during the authorization attempt')
            self._verified = VerifiedGrantPolicy(selected, response_max_bytes=self.response_max_bytes)
            await self._verified.response(response)
            self.approved_origins.add(_origin(issuer))
            self.authorization_metadata_urls = tuple(urls)
            return
        await self._verified.response(response)
        if self.google is not None and self._verified.token_endpoint is not None:
            self.approved_origins.add(_origin(self._verified.token_endpoint))

    def redirect(self, url):
        self.selection
        return self._verified.redirect(url)


def _unique_json_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise GrantRejected('Protocol envelopes require unique JSON object fields')
    return fields


async def resource_envelope(request: httpx2.Request, server_url: str) -> JSONRPCMessage | None:
    """Validate the original SDK envelope and retain the exact request bytes."""
    if str(request.url) != server_url:
        raise GrantRejected('Credentials cannot leave the selected resource')
    if request.method in {'GET', 'DELETE'}:
        return None
    if request.method != 'POST':
        raise GrantRejected('Unsupported MCP resource HTTP method')
    message, envelope = _jsonrpc_envelope(await request.aread())
    if isinstance(envelope, JSONRPCNotification):
        try:
            client_notification_adapter.validate_python(message)
        except ValidationError:
            raise GrantRejected('Only native client notifications may use background authority') from None
    return envelope


async def resource_lane(request: httpx2.Request, server_url: str) -> str:
    """Classify the authority required by the original native envelope."""
    envelope = await resource_envelope(request, server_url)
    return 'principal' if isinstance(envelope, JSONRPCRequest) else 'background'


class RefreshPolicy(VerifiedGrantPolicy):
    """Reverify the recorded metadata and allow one explicit Authlib refresh."""

    def __init__(self, selection, *, on_exchange, on_rejection=None, response_max_bytes=DEFAULT_RESPONSE_MAX_BYTES):
        super().__init__(selection, response_max_bytes=response_max_bytes)
        self.on_exchange, self.on_rejection = on_exchange, on_rejection
        self.exchange_started = False

    async def request(self, request):
        selected = self.selection
        url = str(request.url)
        if url in {selected.protected_metadata, selected.authorization_metadata}:
            if request.method != 'GET' or request.headers.get('Authorization'):
                raise GrantRejected('Metadata discovery must be an unauthenticated GET')
            return
        if url == self.token_endpoint and not self.exchange_started:
            await validate_token_request(request, selected, grant_type='refresh_token')
            self.exchange_started = True
            await self.on_exchange()
            return
        raise GrantRejected('An unexpected OAuth refresh request was refused before network I/O')

    async def response(self, response):
        await super().response(response)
        if str(response.request.url) == self.token_endpoint:
            await reject_token_response(response, self.on_rejection)


async def reject_token_response(response, on_rejection):
    """Never pass an AS error body into native SDK/Authlib exception text."""
    if response.status_code in {200, 201}:
        document = metadata_document(await response.aread())
        validate_metadata(OAuthToken, document)
        if 'error' in document:
            raise GrantRejected('OAuth token receipt contains an authorization error')
        return
    if response.status_code in {400, 401}:
        document = metadata_document(await response.aread())
        code = document.get('error')
        if isinstance(code, str) and code and on_rejection is not None:
            definite = (code in _TOKEN_ERRORS and (response.status_code == 400 or code == 'invalid_client')
                and not {'access_token', 'refresh_token'}.intersection(document))
            await on_rejection(code, definite)
    raise GrantRejected('OAuth token request failed; do not replay the exchange')
