"""Explicit profiles for confidential, operator-registered MCP OAuth clients."""

from dataclasses import dataclass, field
import os
import re
import stat
from typing import ClassVar, Literal, Mapping

from pydantic import SecretStr


@dataclass(frozen=True)
class RegisteredOAuthClient:
    client_id: str
    redirect_uri: str
    secret: SecretStr = field(repr=False)

    provider: ClassVar[str]
    issuer: ClassVar[str]
    issuer_aliases: ClassVar[frozenset[str]] = frozenset()
    authorization_endpoint: ClassVar[str]
    token_endpoint: ClassVar[str]
    token_auth_method: ClassVar[Literal['client_secret_post']]
    secret_file_env: ClassVar[str]
    client_id_pattern: ClassVar[str]
    secret_pattern: ClassVar[str]
    scope_limits: ClassVar[Mapping[str, frozenset[str]]]
    resource_parameter: ClassVar[bool]
    authorization_parameters: ClassVar[tuple[tuple[str, str], ...]] = ()

    def token_auth_parameters(self) -> dict[str, str]:
        return {'token_endpoint_auth_method': self.token_auth_method,
                'client_secret': self.secret.get_secret_value()}

    @classmethod
    def from_registration(cls, client_id: str, redirect_uri: str):
        if not re.fullmatch(cls.client_id_pattern, client_id):
            raise ValueError(f'{cls.provider} requires a registered {cls.provider} OAuth client ID')
        path = os.environ.get(cls.secret_file_env)
        if not path:
            raise ValueError(f'Configure the {cls.provider} client secret with {cls.secret_file_env}')
        try:
            nonblocking = getattr(os, 'O_NONBLOCK', 0)
            with open(path, 'rb', opener=lambda path, flags: os.open(path, flags | nonblocking)) as source:
                if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
                    raise OSError('Expected a regular file')
                secret = source.read(514).decode('ascii').removesuffix('\n')
        except (OSError, UnicodeError, ValueError):
            raise ValueError(f'The registered {cls.provider} client secret file could not be read') from None
        if not re.fullmatch(cls.secret_pattern, secret):
            raise ValueError(f'The registered {cls.provider} client secret file is invalid')
        return cls(client_id, redirect_uri, SecretStr(secret))
