"""Registered OAuth profile for Google's official Workspace MCP resources."""

from dataclasses import dataclass, field
import os
import re
import stat

from pydantic import SecretStr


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


@dataclass(frozen=True)
class GoogleWorkspaceClient:
    client_id: str
    redirect_uri: str
    secret: SecretStr = field(repr=False)

    def token_auth_parameters(self) -> dict[str, str]:
        return {"token_endpoint_auth_method": GOOGLE_TOKEN_AUTH_METHOD,
                "client_secret": self.secret.get_secret_value()}

    @classmethod
    def from_registration(cls, client_id: str, redirect_uri: str):
        if not re.fullmatch(r"[A-Za-z0-9_-]+\.apps\.googleusercontent\.com", client_id):
            raise ValueError("Google Workspace requires a registered Google OAuth client ID")
        path = os.environ.get(GOOGLE_CLIENT_SECRET_FILE)
        if not path:
            raise ValueError(f"Configure the Google client secret with {GOOGLE_CLIENT_SECRET_FILE}")
        try:
            nonblocking = getattr(os, "O_NONBLOCK", 0)
            with open(path, "rb", opener=lambda path, flags: os.open(path, flags | nonblocking)) as source:
                if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
                    raise OSError("Expected a regular file")
                secret = source.read(514).decode("ascii").removesuffix("\n")
        except (OSError, UnicodeError, ValueError):
            raise ValueError("The registered Google client secret file could not be read") from None
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,512}", secret):
            raise ValueError("The registered Google client secret file is invalid")
        return cls(client_id, redirect_uri, SecretStr(secret))
