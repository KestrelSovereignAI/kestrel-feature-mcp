"""One authenticated reconciliation of selected grants on a local Core host."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys
import tomllib
from typing import Annotated

from pydantic import (
    BaseModel, ConfigDict, Field, StringConstraints, TypeAdapter, ValidationError, model_validator,
)

DIDHash = Annotated[str, StringConstraints(pattern=r'^[0-9a-f]{64}$', strict=True)]


class RecoveryRefused(RuntimeError):
    """Only fixed, public diagnostics may reach the operator log."""


class Target(BaseModel):
    """Explicit local operator intent. No Google tokens or API keys in the profile."""

    model_config = ConfigDict(extra='forbid', strict=True, frozen=True, hide_input_in_errors=True)
    agent: str = Field(min_length=1, max_length=256)
    did_sha256: DIDHash
    connection_id: str = Field(pattern=r'^mcp-remote-[0-9a-f]{64}$')
    server_url: str = Field(pattern=r'^https://', max_length=4096)
    resource: str = Field(pattern=r'^https://', max_length=4096)
    issuer: str = Field(pattern=r'^https://', max_length=4096)
    scopes: list[Annotated[str, StringConstraints(min_length=1, max_length=256)]] = Field(
        min_length=1, max_length=32)

    def select(self, rows):
        from kestrel_sovereign.mcp_oauth import MCPOAuthConnectionStatus

        if not isinstance(rows, list):
            raise RecoveryRefused('invalid_inventory')
        matches = [row for row in map(MCPOAuthConnectionStatus.model_validate, rows)
                   if row.connection_id == self.connection_id]
        if len(matches) != 1:
            raise RecoveryRefused('missing_or_ambiguous')
        row, = matches
        if (row.server_url != self.server_url or row.issuer != self.issuer
                or row.resource != self.resource or sorted(row.scopes) != sorted(self.scopes)):
            raise RecoveryRefused('grant_mismatch')
        if row.state not in {'authorized', 'connected'}:
            raise RecoveryRefused(row.state)
        return row


class Profile(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True, hide_input_in_errors=True)
    targets: list[Target] = Field(min_length=1, max_length=64)

    @model_validator(mode='after')
    def unique(self):
        if len({t.connection_id for t in self.targets}) != len(self.targets):
            raise ValueError('Repeated connection')
        return self


def agent_route(agent, expected_did_hash, request):
    from kestrel_sovereign.multi_agent.route_name import encode_agent_route_name

    base = '/api/agent-routes/' + encode_agent_route_name(agent) + '/api/'
    did = request(base + 'identity').get('did')
    if not isinstance(did, str) or hashlib.sha256(did.encode()).hexdigest() != expected_did_hash:
        raise RecoveryRefused('agent_changed')
    return base


def declared_presets(data_dir):
    from kestrel_feature_mcp.oauth_runtime import OAuthSettings

    with (data_dir / 'kestrel.toml').open('rb') as source:
        document = tomllib.load(source)
    try:
        settings = document['features']['mcp']['config']['oauth']
    except (KeyError, TypeError):
        raise RecoveryRefused('missing_oauth_settings') from None
    oauth = OAuthSettings.model_validate(settings)
    if not oauth.enabled or 'connector_presets' not in oauth.model_fields_set:
        raise RecoveryRefused('explicit_presets_required')
    return [p.model_dump(mode='json') for p in oauth.connector_presets]


def sync_presets(agent, expected_did_hash, data_dir, request, *, check_only):
    """Apply the operator declaration to the independently pinned live identity."""
    # Only the serving process owns the live database. Even a read-only
    # SQLite connection can participate in the shared WAL index.
    base = agent_route(agent, expected_did_hash, request)
    desired = declared_presets(data_dir)
    path = base + 'mcp/connectors/catalog'
    catalog = request(path)
    if catalog.get('live_presets') is not True:
        raise RecoveryRefused('live_presets_unavailable')
    if catalog.get('connectors') == desired:
        return 'current'
    if check_only:
        raise RecoveryRefused('presets_changed')
    request(base + 'features/MCPAgent/config',
            {'config': {'oauth': {'connector_presets': desired}}}, method='PATCH')
    if request(path).get('connectors') != desired or declared_presets(data_dir) != desired:
        raise RecoveryRefused('preset_readback_failed')
    return 'applied'


def reconcile(target, request, *, check_only):
    """Never authorize, force-refresh, retry an exchange, or dispatch a tool."""
    base = agent_route(target.agent, target.did_sha256, request)
    # Earlier hosts retire the original tool registration on every connect.
    if request(base + 'mcp/connectors/catalog').get('connect_renews_lease') is not True:
        raise RecoveryRefused('in_place_renewal_unavailable')
    path = base + 'mcp/oauth/connections'
    row = target.select(request(path).get('connections'))
    if check_only:
        if not row.connected:
            raise RecoveryRefused('dormant')
        return 'connected'
    result = request(path + '/' + target.connection_id + '/connect', {'refresh': False}, method='POST')
    if not target.select([result]).connected:
        raise RecoveryRefused('connection_unavailable')
    return 'renewed' if row.connected else 'recovered'


def run(project, profile, *, check_only, presets_agent=None, expected_did_hash=None):
    if presets_agent is not None:
        if expected_did_hash is None:
            raise RecoveryRefused('expected_agent_required')
        try:
            expected_did_hash = TypeAdapter(DIDHash).validate_python(expected_did_hash)
        except ValidationError:
            raise RecoveryRefused('invalid_agent_digest') from None
    project = project.resolve(strict=True)
    # Use Core's process- AND connected-socket attestation. A PID file, a
    # loopback port or a health response alone cannot identify the recipient.
    from kestrel_sovereign.cli import _operator_api_keys
    from kestrel_sovereign.cli_stop import _attested_local_process, _local_request, _LocalRequestError, _origin
    from kestrel_sovereign.multi_agent.config import MULTI_AGENT_CONFIG_FILENAME, MultiAgentConfig

    config = MultiAgentConfig.load(project / MULTI_AGENT_CONFIG_FILENAME, auto_discover_fallback=False)
    port = config.host.port
    if config.host.bind not in {'127.0.0.1', '::1', 'localhost', '0.0.0.0', '::'}:
        raise RecoveryRefused('loopback_required')
    host = _attested_local_process(project, pid_file=project / 'logs' / '.host.pid',
                                   port=port, bind_host=config.host.bind)
    if host is None:
        raise RecoveryRefused('local_host_unavailable')
    keys = _operator_api_keys(project)
    if not keys:
        raise RecoveryRefused('operator_unavailable')
    # Direct and managed launches resolve the project file differently.
    # Select a credential only on the first read. Never replay a mutation.
    selected = None

    def request(path, body=None, *, method='GET'):
        nonlocal selected
        if selected is None and method != 'GET':
            raise RecoveryRefused('unverified_operator')
        for key in keys if selected is None else (selected,):
            response = _local_request(method, _origin(host) + path, attestation=host,
                headers={'Host': f'localhost:{port}', 'X-API-Key': key}, json=body,
                timeout=100 if body is not None else 10)
            if response.status_code not in {401, 403}:
                break
        if response.status_code == 200:
            selected = key
        if response.status_code != 200:
            raise RecoveryRefused(f'http_{response.status_code}')
        value = response.json()
        if not isinstance(value, dict):
            raise RecoveryRefused('invalid_response')
        return value

    results = []
    local = config.get_local_agents()
    if presets_agent is not None:
        if presets_agent not in local:
            raise RecoveryRefused('not_local')
        try:
            state = sync_presets(presets_agent, expected_did_hash,
                                 local[presets_agent].resolve_data_dir(project), request, check_only=check_only)
        except _LocalRequestError:
            raise RecoveryRefused('operator_request_failed') from None
        return {'pid': host.pid, 'presets': state, 'ready': True}
    for target in profile.targets:
        try:
            if target.agent not in local:
                raise RecoveryRefused('not_local')
            state = reconcile(target, request, check_only=check_only)
        except RecoveryRefused as error:
            state = str(error)
        except (_LocalRequestError, ValueError, OSError):
            state = 'operator_request_failed'
        results.append(state)
    return {'pid': host.pid, 'results': results,
            'ready': all(s in {'connected', 'renewed', 'recovered'} for s in results)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--project', required=True, type=Path)
    selection = parser.add_mutually_exclusive_group(required=True)
    selection.add_argument('--profile', type=Path)
    selection.add_argument('--sync-presets', metavar='AGENT',
                           help="Apply this local agent's declared connector presets live.")
    parser.add_argument('--did-sha256', help="Expected SHA-256 of the agent DID, required for --sync-presets.")
    parser.add_argument('--check', action='store_true', help='Report only. Never extend a lease.')
    args = parser.parse_args()
    if args.profile and args.did_sha256 is not None:
        parser.error('--did-sha256 is only valid with --sync-presets')
    try:
        profile = Profile.model_validate_json(args.profile.read_bytes()) if args.profile else None
        report = run(args.project, profile, check_only=args.check,
                     presets_agent=args.sync_presets, expected_did_hash=args.did_sha256)
    except RecoveryRefused as error:
        report = {'ready': False, 'error': str(error)}
    except (OSError, ValueError, ImportError):
        report = {'ready': False, 'error': 'check_profile_project_and_core'}
    sys.stdout.write(json.dumps(report) + '\n')
    return 0 if report['ready'] else 1


if __name__ == '__main__':
    sys.exit(main())
