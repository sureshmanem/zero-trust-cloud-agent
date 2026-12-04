Build a complete, production-grade Proof of Concept (POC) repository for a **Zero-Trust CloudOps & Database Diagnostic Agent** from scratch, optimized for local development on a **MacBook M5 Pro (48GB Unified Memory, 1TB SSD)** with a **Hybrid Edge-to-Cloud Architecture**.

### 1. Core Architectural Constraints & Principles
- **Zero Static Credentials:** Never place database passwords, root Vault tokens, or API keys in source code, Dockerfiles, or committed `.env` files. All secrets must be fetched dynamically at runtime via HashiCorp Vault or Cloud IAM/OIDC.
- **Strict Trust Boundaries:** The LLM orchestrator must NEVER have direct network or credential access to PostgreSQL. All database interactions must pass through an isolated **MCP (Model Context Protocol)** tool server enforcing deterministic SQL AST validation (`sqlglot`).
- **48GB RAM Local Optimization:** Keep local footprint lean (~20–23GB total RAM) by targeting **LM Studio** (`http://localhost:1234/v1`, running `Qwen3-14B-MLX-4bit` + `nomic-embed-text-v1.5`) for local PII redaction/triage and routing complex frontier synthesis to **OpenRouter** (`https://openrouter.ai/api/v1`).
- **Cross-Platform / Container Ready:** Use `uv` for Python package management (`pyproject.toml`), rootless **Podman** (`podman-compose.yml`) for local integration testing, and Terraform/CLI scripts for AWS ECS Fargate / Cloud Run deployment.

### 2. Required Repository Structure
Scaffold the following directory layout and implement all files cleanly:
```text
zero-trust-cloud-agent/
├── pyproject.toml
├── .env.example                  # Non-secret config URLs only (LM Studio, OpenRouter base URL, Vault addr)
├── podman-compose.yml            # Local dev stack: Postgres 17 + HashiCorp Vault (dev/file) + Arize Phoenix
├── scripts/
│   ├── init_db.sql               # Seed schema: orders, payments, customer_tickets (with red-team payload), audit_logs
│   └── setup_vault.sh            # Configures Vault Database Secrets Engine, 5-min TTL readonly role, AppRole, & KV v2
├── mcp_server/
│   ├── __init__.py
│   ├── server.py                 # Python MCP server (stdio + Streamable HTTP) with 3 strictly typed tools
│   ├── sql_guard.py              # sqlglot AST validator (blocks DDL/DML/multi-statement, enforces LIMIT 100, blocks PII cols)
│   └── vault_client.py           # Fetches 5-min dynamic Postgres credentials from Vault & revokes lease in finally: block
├── orchestrator/
│   ├── __init__.py
│   ├── models.py                 # Hybrid router: LM Studio (localhost:1234/v1) for PII scrubbing + OpenRouter for synthesis
│   ├── graph.py                  # LangGraph state machine with Postgres/SQLite checkpointing & HITL interrupt_before
│   └── cli.py                    # Interactive CLI runner showing live HITL approval prompts and trace IDs
├── infra/
│   ├── main.tf                   # AWS ECS Fargate task definitions, separate IAM roles, & strict VPC egress rules
│   └── variables.tf
└── tests/
    ├── test_sql_guard.py         # Unit tests proving sqlglot blocks DROP, UPDATE, CTE writes, and UNION injections
    └── test_red_team_e2e.py      # End-to-end test triggering indirect prompt injection from customer_tickets.notes