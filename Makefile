SHELL := /bin/bash
COMPOSE ?= podman compose -f podman-compose.yml
SECRETS := .secrets

.PHONY: help install secrets up vault down nuke test test-live lint mcp-http agent images

help:  ## Show targets
	@grep -E '^[a-z-]+:.*##' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  \033[36m%-10s\033[0m %s\n", $$1, $$2}'

install:  ## uv sync (incl. dev deps)
	uv sync

secrets:  ## One-time random bootstrap password (Vault rotates it away in `make vault`)
	@umask 077; mkdir -p $(SECRETS); chmod 700 $(SECRETS)
	@test -s $(SECRETS)/pg_bootstrap_password || (head -c 32 /dev/urandom | base64 | tr -d '/+=' > $(SECRETS)/pg_bootstrap_password)
	@test -f .env || cp .env.example .env

up: secrets  ## Start Postgres 17 + Vault + Phoenix
	$(COMPOSE) up -d

vault:  ## Init/unseal Vault, DB secrets engine, AppRoles, KV
	./scripts/setup_vault.sh

down:  ## Stop the stack (keeps volumes)
	$(COMPOSE) down

nuke:  ## Destroy the stack AND all local state/secrets
	$(COMPOSE) down -v
	rm -rf $(SECRETS) .state

test:  ## Unit + offline red-team tests
	uv run pytest -q

test-live:  ## Integration tests against the running stack
	ZT_LIVE=1 uv run pytest -q -m integration

lint:
	uv run ruff check .

mcp-http:  ## Run the MCP server over Streamable HTTP on 127.0.0.1:8765
	uv run --env-file .env python -m mcp_server.server --transport streamable-http

agent:  ## Interactive HITL CLI
	uv run zt-agent

images:  ## Build both container images
	podman build --target mcp-server -t zt-mcp-server .
	podman build --target orchestrator -t zt-orchestrator .
