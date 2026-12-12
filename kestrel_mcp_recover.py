"""One authenticated reconciliation of selected grants on a local Core host."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator


class RecoveryRefused(RuntimeError):
    """Only fixed, public diagnostics may reach the operator log."""


class Target(BaseModel):
    """Explicit local operator intent. No Google tokens or API keys in the profile."""

    model_config = ConfigDict(extra='forbid', strict=True, frozen=True, hide_input_in_errors=True)
    agent: str = Field(min_length=1, max_length=256)
    did_sha256: str = Field(pattern=r'^[0-9a-f]{64}$')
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


def reconcile(target, request, *, check_only):
    """Never authorize, force-refresh, retry an exchange, or dispatch a tool."""
    from kestrel_sovereign.multi_agent.route_name import encode_agent_route_name

    base = '/api/agent-routes/' + encode_agent_route_name(target.agent) + '/api/'
    did = request(base + 'identity').get('did')
    if not isinstance(did, str) or hashlib.sha256(did.encode()).hexdigest() != target.did_sha256:
        raise RecoveryRefused('agent_changed')
    # Earlier hosts retire the original tool registration on every connect.
    if request(base + 'mcp/connectors/catalog').get('connect_renews_lease') is not True:
        raise RecoveryRefused('in_place_renewal_unavailable')
    path = base + 'mcp/oauth/connections'
    row = target.select(request(path).get('connections'))
    if check_only:
        if not row.connected:
            raise RecoveryRefused('dormant')
        return 'connected'
    result = request(path + '/' + target.connection_id + '/connect', {'refresh': False})
    if not target.select([result]).connected:
        raise RecoveryRefused('connection_unavailable')
    return 'renewed' if row.connected else 'recovered'


def run(project, profile, *, check_only):
    # Use Core's process- AND connected-socket attestation. A PID file, a
    # loopback port or a health response alone cannot identify the recipient.
    from kestrel_sovereign.cli_stop import _attested_local_process, _local_request, _LocalRequestError
    from kestrel_sovereign.multi_agent.config import MULTI_AGENT_CONFIG_FILENAME, MultiAgentConfig
    from kestrel_sovereign.paths import spawned_agent_env

    config = MultiAgentConfig.load(project / MULTI_AGENT_CONFIG_FILENAME, auto_discover_fallback=False)
    port = config.host.port
    host = _attested_local_process(project, pid_file=project / 'logs' / '.host.pid', port=port)
    if host is None:
        raise RecoveryRefused('local_host_unavailable')
    key = spawned_agent_env(project).get('KESTREL_API_KEY')
    if not key:
        raise RecoveryRefused('operator_unavailable')
    headers = {'Host': f'localhost:{port}', 'X-API-Key': key}

    def request(path, body=None):
        response = _local_request('POST' if body is not None else 'GET',
            f'http://{host.connect_host}:{port}' + path, attestation=host,
            headers=headers, json=body, timeout=100 if body is not None else 10)
        if response.status_code != 200:
            raise RecoveryRefused(f'http_{response.status_code}')
        value = response.json()
        if not isinstance(value, dict):
            raise RecoveryRefused('invalid_response')
        return value

    results = []
    local = config.get_local_agents()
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
    parser.add_argument('--profile', required=True, type=Path)
    parser.add_argument('--check', action='store_true', help='Report only. Never extend a lease.')
    args = parser.parse_args()
    try:
        profile = Profile.model_validate_json(args.profile.read_bytes())
        report = run(args.project.resolve(strict=True), profile, check_only=args.check)
    except RecoveryRefused as error:
        report = {'ready': False, 'error': str(error)}
    except (OSError, ValueError, ImportError):
        report = {'ready': False, 'error': 'check_profile_project_and_core'}
    sys.stdout.write(json.dumps(report) + '\n')
    return 0 if report['ready'] else 1


if __name__ == '__main__':
    sys.exit(main())
