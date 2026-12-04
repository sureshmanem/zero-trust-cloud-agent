# syntax=docker/dockerfile:1.7
# Two least-privilege images from one file. No secrets are baked in: identities
# are injected at runtime (ECS task role → Vault AWS auth, or mounted AppRole files).
#
#   podman build --target mcp-server   -t zt-mcp-server .
#   podman build --target orchestrator -t zt-orchestrator .

FROM ghcr.io/astral-sh/uv:python3.12-bookworm-slim AS base
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /app
COPY pyproject.toml uv.lock* README.md ./
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev --no-install-project --extra aws || \
    uv sync --no-dev --no-install-project --extra aws
COPY mcp_server ./mcp_server
COPY orchestrator ./orchestrator
RUN uv sync --no-dev --extra aws && \
    useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin agent
ENV PATH="/app/.venv/bin:$PATH"

# ---------------------------------------------------------------- MCP tool server
FROM base AS mcp-server
# The only image that can reach PostgreSQL (enforced by security groups, not by this file).
RUN rm -rf /app/orchestrator
USER 10001
EXPOSE 8765
ENTRYPOINT ["python", "-m", "mcp_server.server", "--transport", "streamable-http", \
            "--host", "0.0.0.0", "--port", "8765", "--allow-non-loopback"]

# ---------------------------------------------------------------- orchestrator
FROM base AS orchestrator
# Ships without a database driver path to the ops DB: it talks to the MCP server only.
ENV MCP_TRANSPORT=http
USER 10001
ENTRYPOINT ["python", "-m", "orchestrator.cli"]
