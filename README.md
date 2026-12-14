# kestrel-feature-mcp

Model Context Protocol (MCP) server management and tool bridging for Kestrel Sovereign. Discover servers in the official MCP Registry, Docker's catalog, or the bundled local catalog. Connect to public HTTPS endpoints, approved local processes, Docker MCP gateways and custom container servers through the native MCP client.

## Installation

Requires Python 3.11.5 through 3.14, matching the current secure Core dependencies.

```bash
uv pip install kestrel-feature-mcp
```

## Dependencies

- `kestrel-sovereign-sdk[httpx2]` (version constraints are declared in [pyproject.toml](https://github.com/KestrelSovereignAI/kestrel-feature-mcp/blob/main/pyproject.toml))
- `docker>=7.1.0`
- `mcp>=2.3,<3`
- `requests>=2.34.2`
- `anyio>=4.16,<5`
- `Authlib>=1.9.4,<2`
- `pydantic>=2.12,<3`
- `jsonschema>=4.26,<5`

## Usage

Once installed, the `MCPAgent` feature is automatically discovered by kestrel-sovereign via the `kestrel_sovereign.features` entry point.

### Commands

- `!mcp-gateway-start <servers>` — Start Docker MCP Gateway
- `!mcp-gateway-stop` — Stop gateway
- `!mcp-load <HTTPS-URL|local:profile|catalog-name|image>` — Connect an MCP server
- `!mcp-unload <connection|HTTPS-URL|local:profile|container>` — Disconnect a server
- `!mcp-list` — List running MCP servers
- `!mcp-search <query>` — Search official registry server names
- `!mcp-catalog` — List one page of the official registry
- `!mcp-info <name>` — Inspect an official namespaced server and version
- `!mcp-docker-catalog <query>` — Search Docker's catalog

## Local stdio profiles

Set `KESTREL_MCP_LOCAL_PROFILES_FILE` in the host environment to the absolute
path of a deployment-managed JSON file. Organize profiles by agent DID and
profile name, for example:

```json
{
  "did:example:video-agent": {
    "scarlet": {
      "command": "/opt/scarlet/scarlet-engine",
      "cwd": "/srv/video-workspace",
      "args": [
        "mcp", "--server", "http://127.0.0.1:50123",
        "--token-file", "/srv/video-workspace/editor/access-token",
        "--project", "prj_review"
      ],
      "tools": ["project_get", "timeline_get"]
    }
  }
}
```

This read-only example assumes a separate Scarlet engine with a private data
directory. Substitute its actual loopback port, token file path and project
ID. Keep the token value out of arguments and chat. Add `timeline_propose`
to the profile only for an editor allowed to propose changes to this project.

Use `!mcp-load local:scarlet` and `!mcp-unload local:scarlet` to manage the
session. The agent selects the profile by name. The deployment sets the
executable, arguments, working directory, and exact tool names. Use the optional
`pass_env` list to pass named variables from the host environment in addition
to the MCP SDK's default environment. Keep the profile file and executables
under deployment control. The child runs with the host's OS permissions, so
use OS isolation or server-side authorization for filesystem and network
restrictions. A working directory alone provides no access restrictions.

The SDK supervises the process and its tools mount through Kestrel's normal
permission and effect recording path. Loading fails if any configured tool
is missing or the registry cannot mount the complete set. Each connection
lasts for the current feature session. The profile remains available for an
explicit load after restart.

## Native Docker Gateway profiles

Gateway mode requires Docker MCP CLI 0.44.1 or later with native profiles and a
POSIX host. `KESTREL_MCP_DOCKER_CATALOG` selects the OCI catalog used for both
discovery and execution (default `mcp/docker-mcp-catalog`). Server names are exact
catalog names; patterns and separators are refused before replacing a gateway.

Each gateway owns a unique native profile and a private Docker CLI configuration.
Native server names retain their configuration-template and OAuth identity.
`KESTREL_MCP_DOCKER_PROFILE` selects an existing native profile whose selected
server settings, secret bindings and tool allowlists should be retained. The
native `default` profile supplies settings when present; a new installation
without one has no saved server settings. An explicitly named missing profile
fails before replacing a working gateway.
The source profile must retain the same native server snapshot as the selected
catalog before settings can be transferred. Rebuild the native source profile
after changing the catalog definition, including its command or environment.

The process exposes concrete server tools rather than Docker's generic execution
and configuration tools, so every mounted call reaches Kestrel's shared permission
rail. The operator's configuration is read without being rewritten, and implicit
and explicit Docker TLS certificate paths retain their original lookup.

Shutdown joins the original CLI process group and checks native daemon-container
inventory before releasing its profile and private configuration. Docker labels
containers by catalog name, without a per-profile ownership receipt. Remaining
containers therefore produce an explicit unconfirmed retirement, including when
another gateway uses the same server. Kestrel retains reconciliation state and
never deletes containers it cannot attribute. Retirement can be retried after
physical absence is confirmed. Failed inspection, profile operations and
unacknowledged creation also retain their original cleanup state.

## Remote HTTPS servers

Use the normal load/list/unload commands for an unauthenticated public server:

```text
!mcp-load https://learn.microsoft.com/api/mcp
!mcp-list
!mcp-unload https://learn.microsoft.com/api/mcp
```

Remote mode never probes the Docker daemon. Docker connects lazily on the first
container operation. HTTPS endpoints use the SDK's public-address validation
and DNS-pinned native transport, including certificate/hostname verification;
redirects and environment proxy routing are refused. URL credentials, fragments,
non-public addresses and mixed public/private DNS answers are rejected. Container
command arguments are invalid for a remote endpoint.

Load results include the canonical endpoint, DID-bound connection identifier,
negotiated `protocol_version`, mounted count and `persistent` status. Unload
accepts that identifier or the canonical endpoint returned by load. Enabled
connections are restored from the host's agent-scoped enablement store.
Restore reads existing remote rows without rewriting them and rechecks saved
state before tools become callable. Hosts without that capability explicitly
report that connections last for the session.
Saved state is read back before persistence or removal is reported. A host
that silently ignores an enablement write fails explicitly. Storage errors
fail the operation; a failed remote load withdraws handles and closes its transport. Reload, unload and shutdown invalidate old bound callers.
If setup fails after confirmed persistence, its error reports that enablement
remains saved and will restore after restart; unload it to disable that state.
New catalogs become callable only after persistence is confirmed. Unload
invalidates the catalog before waiting on storage removal.
Configuration changes for one remote connection are serialized without locking
ordinary calls or unrelated connections.

Feature shutdown refuses new connection starts and joins admitted Docker starts
before reporting that resources are released. Docker configuration changes are
serialized per feature; remote connections keep their separate connection gates.
If container removal fails, the feature retains its resource record and Docker
client for cleanup retry. Re-enabling the same feature instance completes that
cleanup before allowing a fresh manager and restoring saved connections.
Across connection modes, a host that supports enablement persistence must
confirm the saved state and configuration by readback before publication.
Gateway start also confirms that its complete saved server set matches the
requested replacement. If publication fails after that acknowledgement, the
error discloses the retained enablement and, for gateway start, the replaced
server set. Unload the saved connection to disable restoration.

The generic load command accepts `auth="none"` only. OAuth connections use the
authenticated Console flow below; commands never accept token headers or
start consent implicitly. Saved authentication modes or fields that are not
supported are refused. Connecting to a public documentation server is not the
three-vendor OAuth acceptance experiment in
[Kestrel #3679](https://github.com/KestrelSovereignAI/kestrel-sovereign/issues/3679).
Remote write scopes remain gated on
[#596](https://github.com/KestrelSovereignAI/kestrel-sovereign/issues/596).

## Optional OAuth connectors (0.14)

OAuth is disabled by default and requires the [supported host contract](#runtime-requirements). Configure the
Console's public HTTPS origin in Core with
`KESTREL_MCP_OAUTH_CONSOLE_ORIGIN=https://console.example.com`. That origin must
serve the native callback page and `/js` assets. Core owns the client metadata,
callback routing, authentication, CSRF and finite connection authority; the
feature owns encrypted grants and the original native MCP connections.

Enable the feature's OAuth settings before opening **MCP connectors**:

```json
{"oauth": {"enabled": true}}
```

Enter the HTTPS MCP server URL and the requested scopes, then choose
**Authorize connector**. Consent opens in the same tab. Return to Console and
choose **Connect** after authorization completes. This profile uses a public
Client ID Metadata Document (CIMD), PKCE S256 and issuer-bound responses.
On hosts that support dynamic registration, Kestrel uses the issuer's
advertised registration endpoint when CIMD is unavailable. The host
also supports registering an issuer-specific callback with servers that
omit the response issuer. Kestrel saves the
issued public client ID with the grant and reuses it on refresh. Google
Workspace uses the registered-client setup below. Track live vendor acceptance in
[#3679](https://github.com/KestrelSovereignAI/kestrel-sovereign/issues/3679).

For a large tool catalog, set `oauth.tool_allowlists` to the native tools
you want to mount for an exact connector endpoint. Kestrel validates these
names against the authenticated catalog each time it connects. The configured
tools still follow the normal per-tool permission rules.

```json
{"oauth":{"enabled":true,"tool_allowlists":{
  "https://mcp.paperoffice.ai/claude":["po_workspaces_list"]
}}}
```

Kestrel starts discovery with the native `server/discover` request over
Streamable HTTP. When discovery returns an OAuth challenge, the MCP SDK
discovers the provider metadata and handles CIMD consent. For dynamic
registration, Kestrel sends the SDK-built request and validates the
SDK-parsed receipt. Authlib exchanges the authorization code for dynamic
registration and for public discovery.
For connectors using the value-free `?login` selector,
Kestrel preserves the exact resource identifier and the advertised metadata URL.
Authlib also performs explicit, single-attempt refresh.
Tokens are encrypted with the SDK's agent key. Provision the normal
Kestrel data key before authorization and preserve it across restarts. Tokens
never enter browser storage or enablement records. Status reads do not load the
key or decrypt credentials. A saved connection restarts dormant. In the Console,
the same principal selects **Connect with saved grant** to restore the connector
under fresh Core authority. Changing the client identity requires new consent.

Each authorization has a random generation that survives token refresh and
changes with replacement consent. Its hashed identity is attribution, never
permission to use credentials. The generation is authenticated with the token
bundle and checked during every credential compare-and-swap. Schema/status
migration is key-free. An active grant from an older release is resealed only
during an explicit connection under the original principal's fresh Core lease;
background reads cannot decrypt it. Old unfinished exchange or refresh claims
remain uncertain and cannot resume through this migration.

**Refresh credentials** refreshes and reconnects under the current principal.
Recent resource-rejection labels survive connection cleanup without keeping a
connection open. These diagnostics last for the current feature runtime;
`oauth.max_status_entries` bounds their retained count (default 256). They apply
only to the saved grant revision that the resource refused.
Unknown exchange or refresh outcomes remain visible and are never automatically
replayed; explicitly acknowledge an uncertain outcome before starting replacement
consent. **Disconnect locally** withdraws tools, deletes local tokens and removes
the saved connection. It does not revoke the grant at the provider. The generic
unload command refuses an OAuth connection so it cannot bypass the original
principal's authority. Authorization alone grants no tool permission: calls still
pass through Core's permission, approval, policy and audit boundary.

Apps, OAuth and operator input share one feature configuration generation. Omitted settings are
preserved, all enabled domains are validated before replacement, and existing
connections or pending authorizations must be retired before changing host policy.
You can add, edit or remove `oauth.connector_presets` through the running
feature configuration without unloading connectors. The catalog supplies form
defaults only. Removing a preset leaves existing grants alone. Use **Disconnect
locally** to withdraw access. Changing a registered OAuth client or upgrading
the Python package still requires a host restart.

For a durable catalog change, edit `features.mcp.config.oauth.connector_presets`
in the local agent's `kestrel.toml` first. Confirm that `multi_agent.toml` still
points to the directory the running agent started with. That directory supplies
the preset list. A direct HTTP PATCH by itself affects
only the running feature. With OAuth enabled, apply the declared list to the
running agent and verify the result without dropping the current tools.
Set `EXPECTED_DID_SHA256` to the trusted agent's `did_sha256` from your
operator profile or deployment record. Use the lowercase SHA-256 hex digest
of its UTF-8 canonical DID. The command compares that pin with the authenticated
identity route. It reads only the configuration files and leaves the agent's
live database to its host.

```sh
kestrel-mcp-recover --project "$KESTREL_PROJECT_ROOT" --sync-presets Example --did-sha256 "$EXPECTED_DID_SHA256"
kestrel-mcp-recover --project "$KESTREL_PROJECT_ROOT" --sync-presets Example --did-sha256 "$EXPECTED_DID_SHA256" --check
```

Use an explicit empty list to remove all presets. Omission is refused to prevent
an accidental clear. The command verifies the local agent identity and compares
the live catalog with the file. It leaves all other settings alone. Authorize a
new connector in the Console once, then add it to the recovery profile if desired.

### Keep selected connectors available on a local multi-agent host

An idle operator lease lasts 15 minutes by default. Tools are withdrawn before
expiry so the original owner can close. The provider grant may still be valid.
Core also starts with a fresh registry after a restart. Once you have authorized
a connector, the optional `kestrel-mcp-recover` command can restore it using
the same operator account. It never signs in, prompts for consent or calls a tool.

Install the feature alongside a [supported Core](#runtime-requirements). This
command requires a local multi-agent project with a live Core PID record,
a loopback listener and the original `KESTREL_API_KEY`. The command uses
Core's process and socket ownership checks before sending that key. Keep the
project and recovery profile under the operator's control.

1. Connect the agent in the Console. Use the same local operator for recovery.
2. For each agent, read the authenticated agent route's `/api/identity` and
   `/api/mcp/oauth/connections`. Hash the UTF-8 DID with SHA-256. Copy the
   connection ID, exact server URL, issuer, resource and approved scopes from
   the selected connection. Save a private JSON profile in this format,
   replacing both example identifiers.

```json
{"targets":[{
  "agent":"Example",
  "did_sha256":"<64 lowercase hex digits>",
  "connection_id":"mcp-remote-<64 lowercase hex digits>",
  "server_url":"https://drivemcp.googleapis.com/mcp/v1",
  "issuer":"https://accounts.google.com",
  "resource":"https://drivemcp.googleapis.com/mcp/v1",
  "scopes":["https://www.googleapis.com/auth/drive.readonly"]
}]}
```

3. Run once with `--check` for read-only status, then without it for recovery.

```sh
kestrel-mcp-recover --project "$KESTREL_PROJECT_ROOT" --profile "$HOME/.kestrel/mcp/recovery.json" --check
kestrel-mcp-recover --project "$KESTREL_PROJECT_ROOT" --profile "$HOME/.kestrel/mcp/recovery.json"
```

4. Schedule the second command as the operator at login and periodically
   using a non-overlapping service manager. One minute is suitable for the
   default lease. Allow enough time for the slowest target before the next
   lease expires. After restart the next successful run restores selected
   grants. Edit the profile to change the selected set without restarting.
   Stop the job to let leases expire. Tool permissions still apply on every call.

Results follow profile order. `recovered` means a dormant connection was
mounted. `renewed` means the existing registration was current. Healthy
registrations retain their original bindings on **Renew connection**, including
after a background Task refresh. A new consent creates a different authorization
even on the same server. Each dispatch checks the current token revision. Choose
**Refresh credentials** to exchange the refresh token and reload the catalog. Evicted registrations
report dormant. Nonzero exit means at least one target needs attention.
Inspect the connection status before resolving an unknown exchange or refresh.
A revoked grant needs new consent. The command never starts that flow.

### Google Workspace connectors

Use the [supported Core release](#runtime-requirements) with `registered_clients`
in the MCP OAuth host policy. In Google Auth Platform, create one web OAuth client
marked **Use this client for an AI-powered agent**. Register the exact
`https://<console-host>/oauth/mcp/callback` URI. Enable each selected Workspace
API and its corresponding MCP service in that project.
[Google Workspace setup](https://developers.google.com/workspace/guides/configure-mcp-servers/)

For a single-account installation, create the Google Cloud project and client in
**Personal mode** using that account. Google exempts Personal mode from the
seven-day Testing limit. An existing External project requires a separate
Personal mode project and a new client. After the new client is ready, use
**Disconnect locally** for each old grant, then authorize each connector for the
new client. [Google Auth Platform audience settings](https://support.google.com/cloud/answer/15549945)

For a loopback-bound Console, use the exact `http://localhost:<port>` for
`KESTREL_MCP_OAUTH_CONSOLE_ORIGIN` and set `"loopback_registered_only": true`
in the host policy. Register the matching localhost callback with Google.
[Google redirect rules](https://developers.google.com/identity/protocols/oauth2/web-server#uri-validation)

Set `KESTREL_MCP_GOOGLE_CLIENT_SECRET_FILE` to a secret file readable by the
Console process only. Use mode 0600 on a regular file. Copy the client secret
value from Google into the file as plain text on one line. For a downloaded
client JSON document, use just the `client_secret` value. Put the client ID and
selected URLs in the existing `KESTREL_MCP_OAUTH_POLICY` JSON. This example
enables the shared registration for all five services. The secret is supplied
only to Google's token endpoint.

```json
{
  "registered_clients": [{
    "client_id": "<registered ID>.apps.googleusercontent.com",
    "issuer": "https://accounts.google.com",
    "authorization_endpoint": "https://accounts.google.com/o/oauth2/v2/auth",
    "server_urls": [
      "https://gmailmcp.googleapis.com/mcp/v1",
      "https://drivemcp.googleapis.com/mcp/v1",
      "https://docsmcp.googleapis.com/mcp/v1",
      "https://slidesmcp.googleapis.com/mcp/v1",
      "https://sheetsmcp.googleapis.com/mcp/v1"
    ],
    "resource_parameter": false
  }]
}
```

Select a connector URL with a documented read scope in **MCP connectors** or in
`oauth.connector_presets`. The scope prefix is `https://www.googleapis.com/auth/`.

| Service | Scope for a first read | Tool |
| --- | --- | --- |
| Gmail | `gmail.labels.readonly` | `list_labels` |
| Drive | `drive.readonly` | `search_files` |
| Docs | `drive.readonly` | `read_doc` |
| Slides | `presentations.readonly` | Read a presentation by ID |
| Sheets | `spreadsheets.readonly` | `get_spreadsheet` |

Kestrel requests offline access during explicit consent and stores the refresh
token with the existing encrypted agent grant for that connector. Keep the same
agent data key, database, client registration, and Console origin across a
restart. The client secret file must remain readable for Connect and refresh.
The original operator can select **Connect** to restore the grant and
refresh an expired access token. Google can require consent again after a grant
is revoked or expires. Removing the shared app from your Google account can
revoke all five grants.

Use Gmail's `gmail.metadata` scope on its own for metadata-only reads. Choose
`gmail.readonly` for search or message contents.
[Gmail MCP label scopes](https://developers.google.com/workspace/gmail/api/reference/mcp/tools_list/list_labels) ·
[Gmail search scope requirements](https://developers.google.com/workspace/gmail/api/reference/rest/v1/users.messages/list)

If the registration or secret becomes unavailable, the saved grant remains
authorized and Connect reports the configuration problem. Restore the original
registration and a valid secret for that client before retrying Connect. If
the Connections panel reports an interrupted refresh, use its reauthorization
flow to replace the grant.

Drive's metadata-only grant succeeded for `get_file_metadata` in the live test.
Google rejected `search_files` under that grant. The broader read-only scope
allows search and reading file contents.
[Google Drive scope reference](https://developers.google.com/workspace/drive/api/guides/api-specific-auth#drive-api-scopes)

Google Docs documents `drive.readonly` for `read_doc`. In the live test a
grant limited to `documents.readonly` refreshed successfully, then Google
reported that the owned test document was unavailable. Choose `drive.readonly`
on the Docs connector for the first read. This consent grants Drive-wide read
access and is issued separately for the Docs endpoint.
[Google Docs read tool reference](https://developers.google.com/workspace/docs/api/reference/mcp/tools_list/read_doc)

Verify live consent, read-only tool calls and refresh after restart before
marking Google Workspace acceptance complete in the epic.

## Calling tools

Discovered server tools are mounted in the host's dynamic registry. Invoke the
advertised handle through Kestrel's governed tool dispatch; its exact owner and
handle determine permissions, approvals and audit records. The generic
`mcp_call_tool` / `mcp_gateway_call` tools and their command aliases have been
removed: allowing a generic dispatcher could otherwise bypass a DENY on its
target. A host without the dynamic registry cannot mount MCP tools.

Tool listings retain the official SDK's standard Tool fields, including
`_meta.ui`, annotations, icons and output schemas, across remote, gateway and
container discovery. Server metadata is untrusted data and does not grant
permissions. Apps negotiation is enabled only when the optional authenticated
host and separate sandbox described below are configured.

Each handle is bound to the connection that advertised its schema. Reloading or
withdrawing that connection invalidates its old handles, including a call still
waiting for approval. A fresh handle and approval are required after reload.

## Configuration

| Variable | Description |
|----------|-------------|
| `DOCKER_HOST` | Docker daemon socket (optional, defaults to local) |
| `KESTREL_MCP_REGISTRY_URL` | HTTPS Registry API base, default `https://registry.modelcontextprotocol.io/v0.1` |
| `KESTREL_MCP_REGISTRY_TIMEOUT` | Request deadline including decoding and schema validation, in seconds; default `30` |
| `KESTREL_MCP_REGISTRY_MAX_BYTES` | Maximum response body size, default `2097152` bytes |
| `KESTREL_MCP_REGISTRY_PROBLEM_CHARS` | Maximum characters per diagnostic field, default `256` |
| `KESTREL_MCP_REGISTRY_PROBLEMS_PER_RECORD` | Maximum diagnostic details per rejected record, default `4` |
| `KESTREL_MCP_REGISTRY_TEXT_CHARS` | Maximum characters per tool confirmation or error, default `8192` |

### Discovery sources

`mcp_search`, `mcp_catalog` and `mcp_server_info` default to `source="official"`.
Select `source="local"` explicitly to search or inspect bundled entries by
capability/category. Docker discovery retains the separate `mcp_docker_catalog`
tool. A local entry never overrides an official entry with the same name, and
an official registry error never becomes a successful local result.

Official server-name searches require at least three Unicode characters after
trimming surrounding whitespace. The original query is sent unchanged. Use
`mcp_catalog` to list servers without a search, or `source="local"` for shorter
bundled capability/category queries.

Official catalog and search requests return one page, with `limit` from 1 to 100
(default 20). Omit `limit` and `cursor` for the local source; explicit values
are refused there. Search and catalog list latest versions only; detail lookup
can request a known exact version. Pass the exact `result.metadata.nextCursor` back as `cursor` for
the next page. Detail lookup accepts the namespaced server name and an exact
`version`, or `latest`; results retain the actual version, remote endpoint
templates, package definitions and registry metadata. Search results are
discovery metadata: they do not install packages, connect to remote endpoints or
send credentials. SSE definitions remain visible with an unsupported-transport
label. These discovery tools work without Docker.

In the Console, open **MCP connectors** to search the Registry and select an
HTTPS endpoint. Host operators can supply quick-setup entries in the MCP feature
setting <code>oauth.connector_presets</code>. Each entry takes a Registry
<code>name</code>, a <code>title</code>, a <code>url</code>, the provider's
<code>scopes</code> as a list, and an optional <code>description</code>. Quick
setup fills the URL and scopes. Other Registry entries fill the URL and ask for
the scopes from the provider's documentation. Choose **Authorize connector** to
start consent, then **Connect** to make the tools available to the selected
agent. The panel also accepts a custom server URL.

When an MCP server allows public discovery, **Authorize connector** uses the
server's published OAuth metadata to start consent. Without a scope hint from
the server, consent requests the scopes you selected.
The connector can be authorized before agent tools are mounted or called.
If the provider requests additional scopes, the Console closes that
authorization attempt. Check the connector's documentation for the required
scopes before starting a new approval.

Registry HTTPS requests use the SDK's canonical URL policy and pinned transport,
with native TLS verification, no redirects and no proxy-environment routing.
Private registry addresses, malformed page envelopes, failed pagination and
HTTP errors fail explicitly. Individual records that violate the published
schema are rejected with visible diagnostics and a `partial` result; the exact
next cursor remains available. `result` retains the unmodified response,
including rejected records, and `rejected_records` identifies their indices,
names and schema problems. Only conforming records are displayed as catalog
entries. A rejected detail lookup is inspectable with its schema problems;
`RegistryRecord.require_valid()` refuses it. Publisher text is quoted and
control characters are escaped in the human-readable rendering. The request
deadline and byte limit also apply to custom registry bases.

Schema diagnostics are bounded to 256 characters per path, detail or rejected
name, with four problems per rejected record plus an explicit omitted-count
summary. Every rejected index remains excluded from conforming results even
when diagnostics are omitted. Model-facing confirmation and error text each
have an 8192-character budget; complete record blocks and escaped cursor lines are omitted with a visible
notice rather than cutting an opaque cursor into a different value. The full
response and exact cursor remain in `data.result`. The next cursor has display
priority over record blocks so a normal pagination token remains available when
the record display budget is exhausted. Configure these bounds with
`KESTREL_MCP_REGISTRY_PROBLEM_CHARS`, `KESTREL_MCP_REGISTRY_PROBLEMS_PER_RECORD`
and `KESTREL_MCP_REGISTRY_TEXT_CHARS`. These limits apply to the official source.

Validation follows JSON Schema 2020-12 without a format checker: `uri` and
`date-time` formats are annotations, not additional validity assertions. Strict
JSON syntax, schema types, required fields, enumerations and other assertions
are enforced. Discovery does not establish that an advertised endpoint works.

The bundled `registry_openapi_2025_12_01.json` is an unmodified JSON conversion of
the official [Registry API contract](https://github.com/modelcontextprotocol/registry/blob/11b7b0e274d518b6f449c5ee3518a6151d9848b9/docs/reference/api/openapi.yaml),
commit `11b7b0e274d518b6f449c5ee3518a6151d9848b9`. Its upstream YAML SHA-256 is
`3ed9ca429754087f2c7de81aa845c1cab3286c33941ac48482f923bbd6f1442d`;
the converted JSON SHA-256 is
`69a092a20321d6616d0e83933b1de39916bd0fa87975d7931ef3b92f825c7edc`.
The upstream license is included alongside it as `registry_contract_LICENSE.txt`.
This Registry API/schema revision is independent of the MCP wire revision.

`tests/fixtures/official_registry_rejected_repository.json` was captured from
the official registry on 2026-10-17 for `ai.agentrapay/agentra` version `1.0.0`.
Its `repository: {}` violates the published required-field contract. The
fixture proves visible rejection and continued pagination; the schema is not
relaxed to accept it.

## Development

Publishing waits for the installed-wheel release check. It uses the wheel
from the publish build and the current public wheel for the companion package.
An isolated browser container verifies installed files against both wheels, calls a tool
from an MCP App, retains a Task, restarts the host, refreshes the saved grant,
and calls the App tool and reads the original Task result. The authorization
server and MCP server are owned HTTPS test peers. The check installs the
[Kestrel MCP SDK wheels](requirements/mcp-tasks-sdk.txt), checks that tool and
resource retries drop stale request state, and retains the wheel digests and
browser result as a workflow artifact.

To gate a Core release, check out this repository at a reviewed commit and run
`.github/actions/release-mcp-check` from that checkout with `candidate: core`.
The runner uses Git's file inventory to build its test container.

Run the same check locally with both wheel paths and a working Docker daemon:

```sh
uv run --locked python tests/browser/run_native.py \
  --core-wheel /path/to/kestrel_sovereign-0.66.21-py3-none-any.whl \
  --feature-wheel /path/to/kestrel_feature_mcp-0.29.1-py3-none-any.whl \
  --output /tmp/kestrel-mcp-release-check
```

The [manual vendor OAuth acceptance spike](tests/oauth_acceptance/README.md)
drives initial consent with the native SDK and a published Kestrel client
identity. It has separate discovery and authorization modes and keeps tokens
in memory. It does not enable production OAuth connections or establish refresh
after restart.

Production custody uses one encrypted credential slot per
agent, principal, and connection. It records authorization and exchange intent
before token HTTP, requires commit acknowledgment and readback before use, and
retains unknown exchange/refresh outcomes without replay. Status and restart
metadata reads neither load encryption keys nor decrypt credentials. Local
revocation leaves a tombstone and does not claim vendor revocation.

Its table is `mcp_oauth_credential_slots`. The earlier `mcp_oauth_grants`
foundation was used only by isolated tests and is not read or migrated. Scope
and issuer changes replace the same slot under its current revision; they
cannot create parallel live grants. The native HTTP and Console browser tests exercise
Core controllers, independent TLS authorization/resource peers, governed tool
dispatch, refresh, dormant restart and local disconnect. They establish neither
real-vendor compatibility nor the remaining full permission acceptance gate.

```bash
uv sync --locked --extra test
uv run pytest
```

## Native MCP protocol

The feature uses the official MCP 2.x `Client` over Streamable HTTP. Its standard
version negotiation selects `2026-07-28` with modern servers and a mutually
supported published revision with other servers. Tool listings expose the
selected `protocol_version`. Container servers must expose MCP at `/mcp`; the
standalone HTTP+SSE transport and gateway `transport="sse"` selection have been
removed. Docker MCP Gateway 0.44.1 negotiates `2025-11-25`; its lack of the
newer revision is tracked in
[Kestrel #3683](https://github.com/KestrelSovereignAI/kestrel-sovereign/issues/3683).
Features requiring newer capabilities must check the negotiated connection.
Gateway server lists describe requested configuration; observed tools do not
prove readiness of every requested server. A call that loses its response or
times out has an unconfirmed execution outcome, because the server may have
already produced effects. Its tool error carries `data.execution_outcome="unknown"`.
The connection does not replay that call. A retry needs policy approval and an
explicit idempotency or safe-repeat guarantee; an error is not evidence that
nothing executed. Standard pre-execution JSON-RPC rejections retain their
original error. Caller cancellation remains cancellation.
State-only multi round-trip requests require the [supported host contract](#runtime-requirements) so faults
after execution begins remain unconfirmed across model, named and direct tool
dispatch. Hosts must declare `supports_unconfirmed_tool_outcomes` exactly true;
unsupported hosts are refused before connection acquisition or Apps/OAuth
enablement. They use the SDK's public one-round session APIs. Each round keeps the original tool/arguments or resource URI, echoes only
the latest opaque state, and checks the original connection, caller and any
live App View. OAuth rounds check the original principal and lease; the native
HTTP credential boundary refuses expired credentials without starting a refresh.
Initial foreground credential admission remains separate. The one call deadline
includes every round and backoff. A lost response, later rejection or authority
loss never establishes that earlier rounds were effect-free.

`KESTREL_MCP_STATE_ONLY_MAX_ROUNDS` defaults to 10 continuations (up to 11
requests); zero disables them. `KESTREL_MCP_STATE_ONLY_BACKOFF_INITIAL` and
`KESTREL_MCP_STATE_ONLY_BACKOFF_MAX` default to 0.05 and 0.25 seconds, with capped
exponential pacing. Low-level calls without an original host authority check
do not continue. The SDK's automatic input loop stays disabled. Nonempty input
requests require the governed input host described below; without it they are
refused without fulfillment. The [Kestrel MCP SDK wheels](requirements/mcp-tasks-sdk.txt)
accept an empty `inputRequests` map without `requestState`. The retry omits
`requestState`, even when an earlier round supplied it. The stock MCP SDK 2.3.0
rejects that response at native validation.
See the [MRTR specification](https://modelcontextprotocol.io/specification/2026-07-28/basic/patterns/mrtr)
and [public SDK manual loop](https://py.sdk.modelcontextprotocol.io/handlers/multi-round-trip/).
Managed container and gateway HTTP connections also ignore environment proxies,
including for gateway bearer headers.
Tool discovery follows pagination and fails on repeated cursors. Negotiation
uses the connection deadline, then discovery uses the whole-call deadline.
Cancelled startup waits on its original transport owner within the shutdown
budget. A later caller cancellation or outer timeout retains the original
startup deadline in its explicit cause/group evidence. Shutdown has its
own graceful deadline (`KESTREL_MCP_CLOSE_TIMEOUT`, default 15 seconds), including
session termination and partially completed SDK entry. Forced cleanup gets one
further budget of the same length. The owner timer survives caller cancellation;
failures propagate and any unfinished owner is retained for a cleanup retry.

Upgrade the MCP feature before upgrading a host with the Phoenix 20/Pydantic AI
2 dependency set. Feature 0.4's `mcp<2` requirement cannot resolve with that set.
The host dependency lock must be regenerated and verified as part of the same
rollout (Kestrel Sovereign epic #3679).

Container identities bind the agent DID and image, with Docker's implicit
`:latest` tag made explicit by the same planner used for routing and unload.
Catalog names resolve to their container image through the load route. New managers require
`owner_did`; they reuse a process only when its ownership and image labels
match. Each agent can reload or unload its own server independently. MCP
container ports bind only to host loopback. Listings retain failed containers'
identifiers so they can be unloaded even when no tools were published. Saved
container entries using the former global identifiers require explicit removal
with `!mcp-unload <old-identifier>` and reconnection with `!mcp-load <image>`.
The current unload result does not distinguish saved-configuration removal
from live-process removal; outcome reporting is tracked in
[#26](https://github.com/KestrelSovereignAI/kestrel-feature-mcp/issues/26).
Shut down the old feature before upgrading to release the processes it owns.
Hosts expose their agent DID through `agent_id`; invalid identities fail startup.
The first container operation acquires the Docker client off the event loop.
An unavailable local daemon disables that operation and leaves remote mode
available. Missing Docker dependencies and programming errors propagate at
that first container use, independently of typed daemon connection failures. Saved container connections retain
their container mode when restored, even if the Docker catalog changes. Server
selectors and image references reject surrounding whitespace before routing.

Container creation is recorded before Docker starts the process, so a rejected
command still leaves an identifiable resource that unload can reclaim. Resource
reload checks the running container's command, environment, and mounts before
restarting it. Unload the container before loading different settings. Native
containers take their environment from the image and explicit launch settings.
They do not inherit the local Docker client's proxy configuration.

`!mcp-list` includes saved connections whose runtime is unavailable. Use the
exact listed identifier with `!mcp-unload`, including when a catalog rename or
change makes an old selector point elsewhere. Unload reports confirmed saved
configuration removal and runtime retirement separately. A saved OAuth grant
is managed through the authenticated MCP connection panel.

Resource configuration transitions are serialized per container; a slow load does not
block another container's unload. Model-facing handles use the image reference,
while resource ownership keeps the full DID-bound identifier. Ordinary MCP tool calls
remain concurrent and hold no configuration lock.

Docker catalog discovery uses the current OCI catalog JSON API. Set `KESTREL_MCP_DOCKER_CATALOG` to select a catalog reference (default `mcp/docker-mcp-catalog`). Missing metadata is pulled into Docker's cache; unreadable catalogs return an error. Catalog counts describe available definitions, while gateway status reports this process's requested configuration and observed tools.

The installation CI matrix also runs the production connection through the
official [MCP conformance harness](https://github.com/modelcontextprotocol/conformance),
pinned to `0.2.0-alpha.12` with an npm integrity lock. The canonical
[`profile.json`](tests/conformance/profile.json) selects `tools_call`,
`request-metadata`, `http-standard-headers`, `http-custom-headers`,
`http-invalid-tool-headers`, and
`json-schema-ref-no-deref` at `2026-07-28`, with no expected-failure baseline.
These checks exercise native tool exchange, request metadata, version negotiation,
standard headers on tool calls and resource reads, custom header value encoding,
rejection of malformed header declarations while retaining valid tools, and refusal
to fetch external JSON Schema references. Optional client capabilities
and unexercised request methods are reported as skipped by the official scenarios.
OAuth, input requests, and extension scenarios remain outside this profile.
Passing these six scenarios does not establish full client
conformance (epic #3679 A7).

To run the same profile locally with Python test dependencies and Node 24+:

```bash
npm ci --prefix tests/conformance --ignore-scripts --no-audit --no-fund
version=$(.venv/bin/python -c 'from tests.conformance.client import load_profile; print(load_profile()["protocol_version"])') || exit $?
scenarios=$(.venv/bin/python -c 'from tests.conformance.client import load_profile; print(" ".join(load_profile()["scenarios"]))') || exit $?
for scenario in $scenarios; do
  tests/conformance/node_modules/.bin/conformance client \
    --command '.venv/bin/python tests/conformance/client.py' \
    --scenario "$scenario" --spec-version "$version" --timeout 60000 \
    --output-dir "tests/conformance/results/$scenario" || exit $?
done
```

Update the pinned harness and lock together, rerun the profile, and review
new required scenarios as the remaining host capabilities land.

## Optional operator input (0.16)

Governed tool calls can pause for standard MCP form elicitation, including calls
from an open MCP App. Input is disabled by default. It requires Core's durable,
authenticated `mcp-input` host, introduced in the Core 0.65 delivery; earlier
hosts refuse explicit enablement. Configure it before loading connections:

```json
{"inputs": {"enabled": true}}
```

For saved agent configuration, use the registered package key:

```toml
[features.mcp.config.inputs]
enabled = true

[features.mcp.config.inputs.host]
max_pending = 64
max_payload_bytes = 1048576
max_request_bytes = 65536
retention_seconds = 900.0
operation_seconds = 30.0
```

An input card identifies the requesting server and permits review, modification,
decline and cancellation. Server text is rendered as text. Form values are
validated against the original schema, including its formats. Answers, original
arguments and native request state stay out of conversation parts and browser
storage. Core encrypts the checkpoint and answers under the agent's data key;
preserve that key across restarts. `retention_seconds` is the response deadline,
not a promise that encrypted reconciliation records are deleted at that time.

The original turn returns control without awaiting the person. Submitting an
answer creates a fresh governed dispatch under the authenticated principal,
original chat, current connection contract, tool permissions and approvals.
A durable compare-and-swap consumes each waiting revision before network I/O.
The native SDK request keeps the exact original arguments and opaque
`requestState`, supplies standard `inputResponses`, and receives a fresh RPC
identifier. Reloading a card reads saved state, including subsequent form rounds;
it does not repeat the original operation. A matching reconnected server can
resume its checkpoint after a host restart if the remote state remains valid.

App continuations retain the exact original physical View through private HTTP
delivery. A closed, replaced or lost View cannot be adopted after restart.
Completed private native results reach that View through AppBridge; an initial
tool's completed App publication uses Core's audited part renderer. Another
initial App call is refused while that View's input remains pending.

Signal-driven and other unattended work receives an audited `no_approver`
decline. URL-mode elicitation receives an audited standard decline, with no
navigation. Legacy inline requests have no restartable checkpoint and are also
declined. Resources and prompts do not acquire a tool's interactive authority;
this delivery provides durable forms for governed tool calls. Unknown or
already-consumed continuations remain fenced against replay, including when
native execution completed but result storage or delivery failed.

Durable MCP Tasks can be enabled for governed OAuth tool calls on the published
Tasks schema. Install the matched `mcp` and `mcp-types` wheels from the
[Kestrel MCP SDK release](https://github.com/KestrelSovereignAI/kestrel-mcp-python-sdk/releases/tag/kestrel-mcp-2.3.1.dev19-ttl1-mrtr1)
in the same Python environment as Core and the MCP Feature.

```sh
uv pip install -r https://raw.githubusercontent.com/KestrelSovereignAI/kestrel-feature-mcp/v0.28.3/requirements/mcp-tasks-sdk.txt
```

Enable the Inputs and OAuth hosts and set `tasks` to `true` in the MCP Feature
configuration. Native Tasks require Core's Task maintenance admission capability.
See [Runtime requirements](#runtime-requirements). Core applies its original
tool permission and `mcp-tasks` capability policy to each eligible tool call.
A managed source checkout must resolve the same SDK wheels in its lock before
enabling Tasks.

```json
{"tasks": true, "inputs": {"enabled": true}, "oauth": {"enabled": true}}
```

The SDK wheels preserve Task retention at the native response parser. Each
wheel is pinned by digest in the requirements file, and the SDK and types wheels
share the same release version.

The connection layer can explicitly return the SDK's native claimed result with
`allow_claimed=True`, including after MRTR. `BoundMCPCaller.request_task` accepts
only the native get/update/cancel request classes and retains credential
admission, current host authority, the original connection and a bounded native
request. It does not poll or retry mutations. Configuring a Tasks extension
requires explicit claim handling on each eligible call. These transport APIs do
not provide durable admission or permission; the complete host and wait-provider
integration is still required before enabling the capability.
`MCPConnection.supports_task_claims` diagnoses the capability adopted by the
current connection; later extension-object mutations do not change that session.

The Task runtime composes with Core's live registered-handler proof
and joint Input custody. It admits the actual OAuth credential before capturing
its immutable authorization generation, retains original decided arguments and
the canonical Tool contract, and reserves custody before a declaring call.
Native complete results (including `isError`), Task creation claims, and
original-method Input waits remain distinct. A continuation consumes its linked
Input and Task issuance in one commit under fresh original tool governance;
Task custody settles before its preceding Input response. Reopened hosts require
a fresh eligible binding and permission, never an old execution credential.
A proven unsent continuation retires both claims in one transaction. The input
surface reports that local NON_RESUMABLE disposition only from authenticated
storage; it never fabricates a remote result or clears a post-send uncertainty.

Local maintenance reconciles uncertain reservation acknowledgements and closes
expired Input waits. Unknown wire outcomes retain custody and prevent automatic
replay. Known pre-execution rejections preserve the native error evidence.
Completed dispatches release their bounded owner hold after audit and publication.

The observation worker uses a separate SDK connection for a bounded
`tasks/get` under the original OAuth authorization. Core rechecks that grant
before storing a result and can publish status-only waits to the original chat.
A stopped watch stays stopped.

Through the Task host, an operator can answer the original Task form
and an authenticated sovereign operator can request cancellation. Core applies
the original tool permission and journals the native request before sending.
An action can wait for an in-flight observation of that Task to retire, up to
the OAuth close budget.
The original chat or physical App View can receive the final result. Closing a
View ends its local interaction and preserves the remote Task.

The released SDK includes the native fix for the
[TTL normalization defect](https://github.com/modelcontextprotocol/python-sdk/issues/3866).
Run the retention check against the installed SDK when qualifying a release.

```sh
python -m pytest tests/unit/test_tasks_native_peer.py -k preserves_task_retention --runxfail
```

All cases must pass. The check exercises the initial claim and subsequent
`tasks/get` over native HTTP. Affected SDKs change negative TTLs to zero,
including values the Task schema should reject. Ordinary CI records that exact
outcome as an expected failure. `--runxfail` makes it fail the activation check.

Tests cover encrypted fixture grants with native SDK HTTPS peers, result
recovery in a fresh process, and browser delivery through the official
AppBridge. The conformance workflow exercises native Tasks against the
published MCP Everything server in a separate wire interoperability check.

## Optional MCP Apps host

The optional host composes native AppBridge rendering, Core-authenticated View
routes, governed App tool calls and bounded private result retention. It requires
the [supported host contract](#runtime-requirements) and a separate credential-free sandbox origin. Apps are
disabled by default. Configure the feature before loading MCP connections:

```json
{
  "apps": {
    "enabled": true,
    "host": {
      "host_origin": "https://console.example.com",
      "sandbox_url": "https://apps-sandbox.example.net/proxy",
      "connection_policies": {}
    }
  }
}
```

The public `host_origin` is explicit, including behind a TLS proxy. Run the
sandbox service with the same `hostOrigin`; its policy and the feature's
per-connection policy must both allow any requested network or device grants.
Empty policies deny those grants. Invalid configuration is rejected before
replacing the current host. Unload connections before changing configuration.

Saved connections restore in the native `on_agent_ready` phase, after initial
registration or soft re-enable commits. Maintenance boot does not restore
outbound connections. Core reports ready-hook failures and keeps the committed
feature enabled; failed connections remain unavailable. At initial boot,
agent cognition may begin while saved connections are still restoring.

Only the enabled complete host advertises the official Apps extension, across
remote, container and gateway connections. The parent renderer receives the
original chat's locator, fetches its native resource and result through Core,
and gives them to the opaque App iframe. App calls use the original governed
tool bindings and required audit. Leaving a chat, removing its rendered part,
retiring a connection or shutting down the feature closes its physical Views.
Reopening reads the retained result without replaying the initial tool.
Choose **Open App** to allocate a View and **Close App** to release it. Replaying
conversation history creates no Views or resource reads until an App is opened,
so a long conversation does not automatically exhaust its View budget.

Configuration and connection admission share the feature's lifecycle gates.
A start from an earlier configuration generation is refused. Cleanup attempts
every original resource and propagates failures and cancellation; settled
maintenance failures are reported without poisoning later re-enable attempts.
An unfinished close retains its original owner and is retried before re-enable.

## Runtime requirements

Version 0.8.0 introduced the native components described below; 0.9.0 added
completed post-tool policy, 0.10.0 added private initial result associations,
and 0.10.1 added ownership through physical HTTP delivery.
Native Tasks and the test profile require Core 0.66.21 or newer. Apps and OAuth
use the host capability checks below, with SDK 0.55.0 or newer for native
Apps, OAuth dynamic registration, Google Workspace and durable tool outcomes.
Initial publication and result associations are detailed below.
An unsupported host is refused before connecting or saving enablement.
The host must declare `supports_durable_tool_effects` as exactly `True`.
Every App tool call carries an `operation_id` for its original intent: a
redelivery retains that ID, while a new user action receives a fresh ID.
The host records durable admission before dispatch. An unconfirmed outcome
requires reconciliation; neither a reconnect nor a repeated delivery may
silently dispatch the same effect again.
When a server rejects a call with `HeaderMismatch`, Kestrel retires the original
catalog. Reload the connection to discover and admit the new contract before
calling again. The [transport specification](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http#client-behavior)
recommends refreshing and retrying; Kestrel requires that recovery to pass through
fresh host admission instead of resending under the previous approval.
The App execution component preserves known native refusals before an effect
starts, including withdrawal of the original OAuth grant. After native
admission, a missing complete governed result is unconfirmed. Consumers must
not turn that uncertainty into an automatic retry.
Construct the App executor with its actual host, for example
`AppExecutor(host=agent, max_pending_calls=configured_limit)`. The host must
declare `supports_deferred_tool_results` as exactly `True`. App results use the SDK's deferred delivery contract: completed,
allowing post-tool policy on the unchanged public result is required before
private native output can be delivered. Denial, ASK/stop, replacement,
redaction and incomplete hooks withhold it, even if the public values did not
change. Required structured audit must still complete before delivery.
Withdrawing a View before native admission raises `ResourceConflict`; withdrawal
after admission raises `ResourceOutcomeUnknown`. An awaiting caller's own
cancellation remains cancellation. Closing a View joins its owned calls and
required audit finalization; it cannot undo effects already accepted remotely.

App execution additionally requires `supports_owned_mcp_app_calls` to be exactly
`True` and the host's `mcp_app_call_scope(operation, name=..., cancel=...)`.
The scope admits the original native child and yields its `task` and `wait()`
observer. The View retains that exact child through physical scope retirement.
Caller cancellation uses the View's existing cancellation policy, so overlapping
View closure and caller cancellation cannot interrupt its cleanup twice. An
older host without this contract is refused; the feature does not create an
independent child in its place. Durable form input still requires the Core 0.65
input host described above.

Initial publication requires the supported host contracts
`supports_audited_deferred_tool_results` and `supports_tool_publication_context`,
both exactly `True`. Pass a synchronous `initial_publisher` to `AppExecutor`;
the callback receives the original tool, actual chat destination, native result
and arguments only after the policy and audit boundary. Headless or expired
chat collectors do not create a result association. Publication failures preserve the completed
tool result and emit a UI failure notice without suggesting tool replay.

`AppPublications` is an in-process composition component. Construct it with the
actual `host`, `agent_id` and configured limits; use its `executor` when building
the wrappers retained by Core's registration callback. It owns the executor and
publisher together, so no construction trampoline or separate publisher is needed.
The host supplies the original publisher identity and independently authenticates every reader of that
original principal, agent and chat. A serialized part carries only a random
locator and session metadata; possession grants no read or execution authority.
The `publication_owner(context)` callback returns an immutable, comparable
principal snapshot, or `None` when there is no authorized interactive publisher.
`require_reader(owner, context)` must independently authenticate the current
reader, check that original principal and exact agent/chat, then return `None` or
raise. Expected denials may use `ResourceError` or `PermissionError`; locator
failures have one non-disclosing error. A failed View authority check refuses
that operation, preserving its original cause and no-replay outcome after admission.
An unauthorized reader does not revoke the legitimate owner's View or sibling
calls. Source withdrawal, expiry and explicit close own permanent revocation.
Cancellation and process control retain their existing semantics. Callbacks must
be ordinary synchronous functions or bound methods; returned awaitables and
generators are refused. The monotonic clock also permits synchronous builtins.

Configure `max_publications`, `max_views`, `max_publications_per_owner`,
`max_views_per_owner`, `max_payload_bytes`, `max_pending_calls` and
`retention_seconds`. The two owner limits count across that principal's chats;
setting them below the feature totals reserves capacity for other principals.
Payload limits count the native result and arguments as UTF-8 JSON before retained
copies are made. Reopening a View reads a copy of the stored native
result without invoking the tool again. Registration replacement or withdrawal
revokes associated Views synchronously; the host must then await `drain_retired()`
before closing the original connection, and `close()` before feature teardown.
`drain_retired()` also expires idle results and stale original connections or
registrations before joining their Views, reclaiming both result and View capacity.
Source predicates are checked only for their own records during publication or
read. A failing predicate fences its original batch; a drain attempts every
source and joins all revoked work before raising a failure. If checks and joins
both fail, an explicit exception group preserves every original failure,
including control errors and cancellation; the drain never reports success.
On unplanned connection loss, retire the owner and drain promptly so stale
results and Views do not keep holding capacity. Retire or replace a fenced
owner to release its retained wrapper and binding references.

From 0.10.1, physical HTTP response children use
`AppView.borrow_delivery()` through their actual transport send, checking the
yielded guard before and after delivery. `cancel_delivery()` cancels an original
child at most once; View retirement joins it alongside approvals and calls.
Cancellation authority ends with each borrow. Retirement joins the borrow's
settlement, not unrelated later work on the host's task. A task cannot close its
own borrowed View; its external lifetime owner must close it.
`AppExecutor.supports_owned_delivery is True` identifies this host contract;
`AppView.is_closed` is lifecycle state and grants no access.
On a privacy or other host policy transition, `withdraw_publications()` erases
private associations and fences every View synchronously; then drain retired
work. This leaves the original tool registrations available for new policy-bound
results and never reopens an old private result. Withdrawal does not cancel an
initial chat tool that has already run: the host's `publication_owner` must
compare the original turn's privacy-policy epoch with the current epoch after
the required audit. It must refuse a staged result from a previous epoch, even
if the host has since returned to the same privacy mode. A fresh caller or a
current mode check alone cannot renew that original turn's publication rights.
Each registration needs fresh tool wrappers, so a result staged before an audit
await cannot be reassociated with a replacement registration of the same object.
No Apps capability is advertised until those host integrations are present.

The package includes a standalone public sandbox service. Run it on a separate
origin that receives no host identity cookies, behind your normal HTTPS ingress:

```bash
kestrel-mcp-apps-sandbox --config /absolute/path/to/sandbox.json
```

This command requires Node.js 22 or newer. Set `KESTREL_MCP_APPS_NODE` to an
explicit executable when Node is not on `PATH`. Relative configuration and
executable paths resolve from the caller's working directory. The launcher
starts the built service without importing the agent feature or passing host credentials,
`HOME`, cloud configuration or `NODE_OPTIONS` into that process. It verifies
the packaged asset hashes before listening and refuses credentials on its
public HTTP routes.

Supply the deployment configuration explicitly. For example, for local
development with the host console on port 8000:

```json
{
  "listen": {"host": "127.0.0.1", "port": 8090},
  "sandbox": {
    "hostOrigin": "http://127.0.0.1:8000",
    "maxMessageBytes": 8388608,
    "maxHtmlBytes": 1048576,
    "policy": {}
  }
}
```

The operator's `policy` bounds resource-requested `connectDomains`,
`resourceDomains`, `baseUriDomains` and device `permissions`. Empty grants deny
those capabilities. Nested network-frame grants are unsupported and refused.
Only exact configured origins can be granted. HTTP limits are configurable
through the deployment's `httpLimits` object: `maxHeaderBytes`,
`requestTimeoutMs`, `headersTimeoutMs` and `keepAliveTimeoutMs`.

For a standalone container, build from the repository root with Docker BuildKit:

```bash
docker build -f docker/Dockerfile.apps-sandbox -t kestrel-mcp-apps-sandbox .
docker run --read-only --cap-drop=ALL --security-opt=no-new-privileges \
  --mount type=bind,source=/absolute/path/to/sandbox.json,target=/etc/kestrel-mcp-apps/sandbox.json,readonly \
  --publish 127.0.0.1:8090:8090 kestrel-mcp-apps-sandbox
```

Set `listen.host` to `0.0.0.0` in the container's JSON configuration and publish
its configured listener port. The image follows
maintained Node LTS, runs as a non-root user and includes the hash-verified
sandbox assets, their manifest and the project license. Its build context excludes source, Git
metadata and host configuration. Mount no host identity files or credentials,
and expose the service through a separate HTTPS origin. Startup refuses
corrupted assets.

The source of the bundled assets is `web/`, its npm lock and the unchanged
official SDK packages. Regenerate the checked-in bundles and original license
notices together.

The build also identifies dependencies embedded inside the official SDK's
distribution through its source maps. It requires their original notices from
the hashed [notice inventory](web/licenses/README.md), and refuses unknown
embedded versions or altered notice files. These attribution records do not
constrain the runtime dependency resolver.

CI checks a clean rebuild byte for byte:

```bash
npm ci --prefix web --no-audit --no-fund
npm run build --prefix web
npm run build --prefix web -- --check
npm run test:node --prefix web
npm exec --prefix web -- playwright install --with-deps chromium
npm test --prefix web
```

The browser checks use the actual built standalone service, the official App
and AppBridge, and an opaque View inside the separate-origin proxy. The Python
browser lane also drives the actual Core chat renderer and authenticated HTTP
controller, a native MCP peer and SQLite audit. ALLOW, ASK and DENY campaigns
check external effects and every successful or refused dispatch row against the
original agent, tool and chat. ASK approves one call, refuses replay of that
approval and denies a fresh call. The checks also cover model-only tool refusal,
navigation, reopening and DOM retirement.

The `apps-native-browser` CI job and local runner use an explicitly owned
container built from the immutable official Playwright image declared in
`tests/browser/runtime.json`. The runner retains the original immutable Docker
ID before startup, joins the entire namespace, and verifies its removal on
success, failure or interruption. The container has no host mounts, Docker
socket, external network or host PID namespace. A normal GitHub job container
exposes its host Docker socket and is unsuitable for this boundary.

Node/Playwright normally close through their original stdin and browser
lifetime; a stalled shutdown is a test failure. Docker retires every child,
including detached descendants or a child created during shutdown. Run locally
with Docker running and the test extra installed:

```bash
uv run --locked --extra test --python 3.14 python tests/browser/run_native.py --output /absolute/temporary/browser-results
```

The output contains the source inventory, build log, JUnit results and original
container receipt. `--cleanup` reconciles that same receipt; CI invokes it in an
`always()` step as well as the runner's normal `finally` cleanup. Native Docker
tests exercise the same owner on original failure, late forks and normal exit.
These checks establish component integration; full Bootstrap, the actual
approval dialog, deployed-host acceptance and real vendor OAuth consent remain
separate acceptance work.
