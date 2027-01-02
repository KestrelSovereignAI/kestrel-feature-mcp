"""Registered OAuth profile for Google's official Workspace MCP resources."""

from .registered_oauth import RegisteredOAuthClient


GOOGLE_ISSUER = "https://accounts.google.com"
GOOGLE_AUTHORIZATION_ENDPOINT = GOOGLE_ISSUER + "/o/oauth2/v2/auth"
GOOGLE_TOKEN_ENDPOINT = "https://oauth2.googleapis.com/token"
GOOGLE_CLIENT_SECRET_FILE = "KESTREL_MCP_GOOGLE_CLIENT_SECRET_FILE"
GOOGLE_TOKEN_AUTH_METHOD = "client_secret_post"

_WORKSPACE_SCOPES = {
    "gmail": ("gmail.readonly", "gmail.labels.readonly", "gmail.metadata"),
    "drive": ("drive.readonly", "drive.metadata.readonly"),
    "docs": ("documents.readonly", "drive.readonly"),
    "slides": ("presentations.readonly",),
    "sheets": ("spreadsheets.readonly",),
}
WORKSPACE_SCOPES = {
    f"https://{product}mcp.googleapis.com/mcp/v1": frozenset(
        f"https://www.googleapis.com/auth/{scope}" for scope in scopes)
    for product, scopes in _WORKSPACE_SCOPES.items()
}


class GoogleWorkspaceClient(RegisteredOAuthClient):
    provider = "Google"
    issuer = GOOGLE_ISSUER
    issuer_aliases = frozenset({GOOGLE_ISSUER + "/"})
    authorization_endpoint = GOOGLE_AUTHORIZATION_ENDPOINT
    token_endpoint = GOOGLE_TOKEN_ENDPOINT
    token_auth_method = GOOGLE_TOKEN_AUTH_METHOD
    secret_file_env = GOOGLE_CLIENT_SECRET_FILE
    client_id_pattern = r"[A-Za-z0-9_-]+\.apps\.googleusercontent\.com"
    secret_pattern = r"[A-Za-z0-9_-]{1,512}"
    scope_limits = WORKSPACE_SCOPES
    resource_parameter = False
    authorization_parameters = (("access_type", "offline"), ("prompt", "consent"))
