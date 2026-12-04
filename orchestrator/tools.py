"""MCP client side of the trust boundary.

The orchestrator never imports psycopg or touches database credentials. It can
only invoke the three tools exposed by ``mcp_server`` over stdio (local dev) or
Streamable HTTP (separate container / ECS task).
"""

from __future__ import annotations

import json
import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from mcp import Client, StdioServerParameters

from orchestrator.config import Settings

#: Tools the orchestrator is willing to call even if the server advertises more.
ALLOWED_TOOLS = frozenset({"describe_schema", "run_readonly_query", "database_health"})

#: The only environment variables forwarded to a stdio MCP subprocess. Notably
#: absent: ORCH_VAULT_* (orchestrator identity) and any LLM settings.
_MCP_ENV_ALLOWLIST = (
    "VAULT_ADDR",
    "VAULT_AUTH_METHOD",
    "VAULT_ROLE_ID_FILE",
    "VAULT_SECRET_ID_FILE",
    "VAULT_TOKEN_FILE",
    "VAULT_AWS_ROLE",
    "VAULT_APPROLE_MOUNT",
    "VAULT_DB_ROLE",
    "VAULT_DB_MOUNT",
    "VAULT_CACERT",
    "VAULT_NAMESPACE",
    "PG_HOST",
    "PG_PORT",
    "PG_DATABASE",
    "PG_SSLMODE",
    "PG_SSLROOTCERT",
    "PG_STATEMENT_TIMEOUT_MS",
    "MCP_LOG_LEVEL",
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent


@dataclass(frozen=True)
class ToolOutcome:
    is_error: bool
    structured: dict[str, Any] | None
    text: str

    def as_text(self) -> str:
        if self.structured is not None:
            return json.dumps(self.structured, default=str)
        return self.text


class ToolExecutor(Protocol):
    async def call(self, name: str, arguments: dict[str, Any]) -> ToolOutcome: ...


class MCPToolExecutor:
    """Long-lived MCP client session. Use as ``async with MCPToolExecutor(...)``."""

    def __init__(self, target: Any, *, timeout_s: float = 60.0) -> None:
        self._client = Client(target, read_timeout_seconds=timeout_s)

    @classmethod
    def from_settings(cls, settings: Settings) -> MCPToolExecutor:
        if settings.mcp_transport == "http":
            if os.environ.get("MCP_HTTP_AUTH") == "gcp_id_token":
                return cls(_gcp_authenticated_transport(settings.mcp_http_url))
            return cls(settings.mcp_http_url)
        env = {k: os.environ[k] for k in _MCP_ENV_ALLOWLIST if k in os.environ}
        params = StdioServerParameters(
            command=sys.executable,
            args=["-m", "mcp_server.server", "--transport", "stdio"],
            env=env,
            cwd=str(PROJECT_ROOT),
        )
        return cls(params)

    async def __aenter__(self) -> MCPToolExecutor:
        await self._client.__aenter__()
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self._client.__aexit__(*exc)

    async def call(self, name: str, arguments: dict[str, Any]) -> ToolOutcome:
        if name not in ALLOWED_TOOLS:
            return ToolOutcome(True, None, f"tool '{name}' is not allowed by the orchestrator")
        result = await self._client.call_tool(name, arguments)
        text = "\n".join(getattr(block, "text", "") for block in result.content or [])
        return ToolOutcome(
            is_error=bool(result.is_error),
            structured=dict(result.structured_content) if result.structured_content else None,
            text=text,
        )


def _gcp_authenticated_transport(url: str) -> Any:
    """Streamable HTTP transport carrying a Google-signed ID token (Cloud Run IAM invoker).

    The token is minted by the metadata server for this workload's service account; no
    key material exists on disk. Tokens last ~1h, which bounds an orchestrator job run.
    """
    import urllib.parse
    import urllib.request

    from mcp.client.streamable_http import streamable_http_client
    from mcp.shared._httpx_utils import create_mcp_http_client

    parsed = urllib.parse.urlsplit(url)
    audience = urllib.parse.quote(f"{parsed.scheme}://{parsed.netloc}", safe="")
    req = urllib.request.Request(  # noqa: S310 — fixed metadata URL
        "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/"
        f"default/identity?audience={audience}",
        headers={"Metadata-Flavor": "Google"},
    )
    with urllib.request.urlopen(req, timeout=5) as resp:  # noqa: S310 — fixed metadata URL
        token = resp.read().decode()
    http = create_mcp_http_client(headers={"Authorization": f"Bearer {token}"})
    return streamable_http_client(url, http_client=http)
