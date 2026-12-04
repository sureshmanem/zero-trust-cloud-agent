"""Orchestrator settings. Only *non-secret* values come from the environment / .env."""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Literal


def _bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    # Edge (LM Studio, OpenAI-compatible) — PII scrubbing, triage, embeddings
    lmstudio_base_url: str = "http://localhost:1234/v1"
    local_model: str = "qwen3-14b-mlx"
    embed_model: str = "text-embedding-nomic-embed-text-v1.5"
    # Cloud (OpenRouter, OpenAI-compatible) — planning & synthesis
    openrouter_base_url: str = "https://openrouter.ai/api/v1"
    frontier_model: str = "anthropic/claude-sonnet-5.5"
    planner_backend: Literal["frontier", "local"] = "frontier"
    openrouter_kv_path: str = "llm/openrouter"
    # Security posture
    require_local_scrub: bool = False
    """Fail closed (refuse to call the frontier model) if LM Studio scrubbing is unavailable."""
    max_tool_calls: int = 4
    # MCP trust boundary
    mcp_transport: Literal["stdio", "http"] = "stdio"
    mcp_http_url: str = "http://127.0.0.1:8765/mcp"
    # Checkpointing
    checkpoint_backend: Literal["sqlite", "postgres", "memory"] = "sqlite"
    sqlite_path: str = ".state/checkpoints.sqlite"
    checkpoint_kv_path: str = "orchestrator/checkpoint-db"
    # Observability
    phoenix_endpoint: str = "http://localhost:6006/v1/traces"
    phoenix_project: str = "zero-trust-cloud-agent"
    tracing_enabled: bool = True

    @classmethod
    def from_env(cls) -> Settings:
        d = cls()
        return cls(
            lmstudio_base_url=os.environ.get("LMSTUDIO_BASE_URL", d.lmstudio_base_url),
            local_model=os.environ.get("LOCAL_LLM_MODEL", d.local_model),
            embed_model=os.environ.get("LOCAL_EMBED_MODEL", d.embed_model),
            openrouter_base_url=os.environ.get("OPENROUTER_BASE_URL", d.openrouter_base_url),
            frontier_model=os.environ.get("FRONTIER_MODEL", d.frontier_model),
            planner_backend=os.environ.get("PLANNER_BACKEND", d.planner_backend),  # type: ignore[arg-type]
            openrouter_kv_path=os.environ.get("OPENROUTER_KV_PATH", d.openrouter_kv_path),
            require_local_scrub=_bool("REQUIRE_LOCAL_SCRUB", d.require_local_scrub),
            max_tool_calls=int(os.environ.get("MAX_TOOL_CALLS", d.max_tool_calls)),
            mcp_transport=os.environ.get("MCP_TRANSPORT", d.mcp_transport),  # type: ignore[arg-type]
            mcp_http_url=os.environ.get("MCP_HTTP_URL", d.mcp_http_url),
            checkpoint_backend=os.environ.get("CHECKPOINT_BACKEND", d.checkpoint_backend),  # type: ignore[arg-type]
            sqlite_path=os.environ.get("CHECKPOINT_SQLITE_PATH", d.sqlite_path),
            checkpoint_kv_path=os.environ.get("CHECKPOINT_KV_PATH", d.checkpoint_kv_path),
            phoenix_endpoint=os.environ.get("PHOENIX_COLLECTOR_ENDPOINT", d.phoenix_endpoint),
            phoenix_project=os.environ.get("PHOENIX_PROJECT_NAME", d.phoenix_project),
            tracing_enabled=_bool("TRACING_ENABLED", d.tracing_enabled),
        )
