"""Host-configured MCP processes. Agent calls select a profile by name."""

import json
import os
import re
from dataclasses import dataclass
from pathlib import Path

from mcp import StdioServerParameters, types
from pydantic import BaseModel, ConfigDict, Field, field_validator

from .connection import MCPConnection, connection_digest, describe_tools


LOCAL_PROFILES_FILE = "KESTREL_MCP_LOCAL_PROFILES_FILE"
LOCAL_PREFIX = "local:"


class LocalMCPError(ValueError):
    """The requested host profile cannot be connected."""


class LocalMCPProfile(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    command: str
    cwd: str
    args: list[str] = Field(default_factory=list)
    pass_env: list[str] = Field(default_factory=list)
    tools: list[str] = Field(min_length=1)

    @field_validator("command", "cwd")
    @classmethod
    def absolute_path(cls, value: str) -> str:
        if "\0" in value or not Path(value).is_absolute():
            raise ValueError("Local MCP command and working directory must be absolute paths")
        return value

    @field_validator("pass_env", "tools")
    @classmethod
    def unique_names(cls, names: list[str]) -> list[str]:
        if len(names) != len(set(names)) or any(not name.strip() for name in names):
            raise ValueError("Local MCP tool and environment names must be unique and non-empty")
        return names

    def parameters(self) -> StdioServerParameters:
        missing = set(self.pass_env).difference(os.environ)
        if missing:
            raise LocalMCPError("Required environment variables for this MCP profile are missing")
        return StdioServerParameters(command=self.command, args=self.args, cwd=self.cwd,
                                    env={key: os.environ[key] for key in self.pass_env})


def read_local_profile(name: str, owner_did: str) -> LocalMCPProfile:
    if re.fullmatch(r"[a-z][a-z0-9_-]{0,31}", name) is None:
        raise LocalMCPError("Local MCP selectors must name a host profile")
    configured = os.environ.get(LOCAL_PROFILES_FILE)
    if not configured:
        raise LocalMCPError("The host has not configured local MCP profiles")
    path = Path(configured)
    if not path.is_absolute():
        raise LocalMCPError("The host local MCP profile file path must be absolute")
    try:
        catalog = json.loads(path.read_text(encoding="utf-8"))
        profiles = catalog.get(owner_did, {}) if isinstance(catalog, dict) else None
        if not isinstance(profiles, dict):
            raise ValueError("Invalid local MCP profile catalog")
        profile = profiles.get(name)
        if profile is None:
            raise LocalMCPError("No such local MCP profile is authorized for this agent")
        return LocalMCPProfile.model_validate(profile)
    except LocalMCPError:
        raise
    except (OSError, ValueError) as error:
        raise LocalMCPError("The host local MCP profile file is unreadable or invalid") from error


@dataclass
class LocalMCPServer:
    name: str
    identity: str
    connection: MCPConnection
    tools: list[types.Tool] | None = None

    @classmethod
    def identify(cls, name: str, profile: LocalMCPProfile, owner_did: str) -> str:
        specification = json.dumps([name, profile.model_dump()], sort_keys=True)
        return connection_digest(specification, owner_did)

    @property
    def owner(self) -> str:
        return f"mcp:local:{self.identity}"

    def tool_descriptions(self) -> list[dict]:
        return describe_tools(self.connection, self.tools or [], connection=LOCAL_PREFIX + self.name, via="local")
