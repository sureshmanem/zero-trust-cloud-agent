# Zero-Trust CloudOps & Database Diagnostic Agent (POC)

An LLM agent that diagnoses a PostgreSQL-backed payments service **without ever being
trusted with the database**. It runs on a 48 GB Apple Silicon laptop (edge) and routes
only scrubbed context to a frontier model (cloud).

```
            ┌──────────────────────── laptop (edge) ───────────────────────────┐
 operator ─►│ orchestrator (LangGraph)                                         │
   HITL     │   triage ─► plan ─► policy_check ─► ⏸ execute_tool ─► synthesize │
 approvals  │     │         │          │ sqlglot      │ scrub+injection screen │
            │     ▼         │          ▼ guard        ▼                        │
            │ LM Studio     │      (blocks before   MCP client ──stdio/HTTP──┐ │
            │ Qwen3-14B     │       the human)                               │ │
            │ nomic-embed   │                                                │ │
            └───────────────┼────────────────────────────────────────────────┼─┘
                            ▼ scrubbed text only                             ▼
                      OpenRouter (frontier)              MCP server (only DB-capable component)
                                                           ├─ sqlglot AST guard (again)
                Vault ◄── AppRole/IAM ─────────────────────┤─ 5-min dynamic PG user, revoked in finally:
                  │                                        └─ READ ONLY txn, statement_timeout
                  └──── creates/drops roles ──► PostgreSQL 17 (column-level grants, no PII grants)
```

## Trust boundaries

| Control | Where | What it stops |
|---|---|---|
| **No static credentials** | `vault_client.py`, `setup_vault.sh` | Leaked `.env`/image secrets. PG root password is rotated by Vault (`rotate-root`) so no human knows it; the Vault root token is revoked after setup. `hvac` is forced to ignore `$VAULT_TOKEN`. |
| **Disjoint identities** | Vault policies | `mcp-server` can mint DB creds and revoke *only those* leases. `orchestrator` can read LLM keys and is explicitly denied `database/*` (verified by `setup_vault.sh`). |
| **JIT DB credentials** | `PostgresBackend.query` | 5-min TTL user per tool call; connection closed, then lease revoked in `finally:`. |
| **SQL AST firewall** | `mcp_server/sql_guard.py` | DDL/DML/DCL, stacked statements, writable CTEs, `UNION`/`INTERSECT`/`EXCEPT`, `SELECT INTO`, `FOR UPDATE`, `*`, whole-row refs, catalogs, `pg_*`/`dblink`/`set_config`…, PII columns; enforces `LIMIT 100`; strips comments by regenerating SQL from the AST. |
| **DB least privilege** | `init_db.sql` | Column-level `GRANT SELECT` excludes PII; `audit_logs` not granted; `default_transaction_read_only`. Holds even if the guard were bypassed (live test proves it). |
| **HITL** | `graph.py` `interrupt_before=["execute_tool"]` | Every tool call needs approval **bound to a SHA-256 fingerprint of the exact call**; tampering after approval fails closed. |
| **Indirect-injection defence** | `security.py`, `graph.py` | Regex + nomic-embedding screen on tool output; suspicious cells are **quarantined** before any model sees them; data is nonce-spotlighted; context marked *tainted* and flagged in the approval UI. |
| **PII egress control** | `security.py`, `models.py` | Regex (Luhn-checked PANs, emails, phones, SSNs, secrets) + local Qwen redaction before OpenRouter; output filter on the final answer; raw rows never written to checkpoints. `REQUIRE_LOCAL_SCRUB=true` fails closed. |
| **Network** | `infra/main.tf` | MCP task in subnets with **no internet route**; RDS reachable only from MCP SG + Vault; orchestrator has no path to RDS and an IAM explicit deny on `rds-db:connect`. |

## Memory budget (48 GB M-series)

| Component | RAM |
|---|---|
| LM Studio — Qwen3-14B MLX 4-bit (+ KV cache @ 8–16k ctx) | ~10–13 GB |
| LM Studio — nomic-embed-text-v1.5 | ~0.3 GB |
| Podman VM (Postgres 1g, Vault 512m, Phoenix 2g limits) | ~4–6 GB (set `podman machine set --memory 6144`) |
| Orchestrator + MCP server (Python) | ~0.5 GB |
| **Total** | **~16–21 GB**, leaving headroom for IDE/browser |

LM Studio runs natively (Metal/MLX) — not in a container — so it keeps GPU access.

## Quickstart

```bash
# 0. prerequisites: uv, podman (+ `podman compose` provider, e.g. `brew install podman-compose`), LM Studio
podman machine set --memory 6144 && podman machine start

# 1. Python deps
make install

# 2. stack: random bootstrap PG password → Postgres 17 + Vault (file storage) + Phoenix
make up

# 3. Vault: init/unseal, DB secrets engine (5m TTL), rotate-root, KV, AppRoles, revoke root
OPENROUTER_API_KEY=... make vault        # or omit to be prompted (input hidden)

# 4. LM Studio: load qwen3-14b (MLX 4-bit) + nomic-embed-text-v1.5, start server on :1234.
#    Put the exact model ids from LM Studio into .env (LOCAL_LLM_MODEL / LOCAL_EMBED_MODEL).

# 5. run
make agent                                # interactive REPL with approval prompts
uv run zt-agent -q "Why did payment failures spike in the last 3 hours?"
```

Open Phoenix at http://localhost:6006 and search for the `trace_id` the CLI prints.

### Running the MCP server separately (closer to production)

```bash
make mcp-http                             # 127.0.0.1:8765/mcp, refuses non-loopback binds
MCP_TRANSPORT=http make agent
```

In stdio mode the orchestrator spawns the server with an explicit env allow-list (no
`ORCH_VAULT_*`, no LLM settings). Both still run as the same OS user, which can read
both AppRole files — **for a real process boundary use HTTP mode with the server in
its own container/user**, as in the ECS deployment.

## Tests

```bash
make test        # 85 unit + offline red-team tests, no services needed
make test-live   # ZT_LIVE=1: real MCP stdio server → Vault → Postgres 17
```

* `tests/test_sql_guard.py` — DROP/UPDATE/DELETE/MERGE/COPY/DO/CALL, stacked statements,
  writable CTEs, UNION/INTERSECT/EXCEPT injections, PII anywhere in the query, `*`,
  catalogs, dangerous functions, LIMIT clamping (incl. `LIMIT ALL`, `FETCH FIRST`, subqueries).
* `tests/test_red_team_e2e.py` — plants the `customer_tickets.notes` payload from
  `init_db.sql` and drives the **real graph + real MCP server + real guard** with a
  *fully compromised* planner that obeys the injection and a leaky synthesizer. It
  asserts that only the legitimate query reaches the human gate and the database, the
  payload is quarantined before any model prompt, all four malicious queries and the
  exfiltration tool are blocked, a tampered post-approval call does not run, and no raw
  PII exists in the answer or the checkpointed state. A paraphrased payload that evades
  detection is still contained by the guard + HITL.
* Live tier additionally proves the **database itself** rejects PII columns,
  `audit_logs`, `DELETE` and `DROP` with a guard-bypassing dynamic credential, and that
  leases are revoked (only one `v-*` role exists during a call).

## Deploying

**AWS ECS Fargate** — `infra/`:

```bash
make images   # tag & push to the ECR repos output by terraform
cd infra && terraform init && terraform apply \
  -var vault_addr=https://vault.internal:8200 -var 'vault_cidrs=["10.50.0.0/16"]' \
  -var mcp_image_tag=v1 -var orchestrator_image_tag=v1
terraform output vault_aws_auth_bindings   # bind task roles → Vault policies
terraform output run_hitl_cli              # start the orchestrator & attach via ECS Exec
```

Then configure Vault's DB engine against RDS with the master secret (`rds_master_secret_arn`)
and run `rotate-root`, exactly as `setup_vault.sh` does locally.

**Google Cloud Run** — `scripts/deploy_cloudrun.sh <tag>` (internal-only MCP service, IAM
invoker restricted to the orchestrator service account, Vault GCP auth, ID-token calls).

## Layout

```
mcp_server/   server.py (3 typed MCP tools) · sql_guard.py · vault_client.py
orchestrator/ graph.py (LangGraph + HITL) · models.py (LM Studio/OpenRouter router)
              security.py (PII/injection) · tools.py (MCP client) · cli.py · tracing.py · config.py
scripts/      init_db.sql · setup_vault.sh · deploy_cloudrun.sh
infra/        main.tf · variables.tf (ECS Fargate, RDS 17, VPC endpoints, separate IAM roles)
tests/        test_sql_guard.py · test_red_team_e2e.py
```

## Known limitations (POC)

* Local Vault uses one unseal key on disk (`.secrets/`, 0600). Use KMS auto-unseal in cloud.
* Phoenix image is `:latest` in `podman-compose.yml` — pin a version tag for reproducibility.
* `FRONTIER_MODEL` default is a placeholder slug; set it to a current OpenRouter model id.
* Regex/embedding injection screens are heuristics. Containment rests on the deterministic
  layers (guard, DB grants, HITL, read-only tools), which the red-team test exercises with
  detection deliberately evaded.
* Security groups cannot filter by domain; add AWS Network Firewall (or an egress proxy)
  to restrict orchestrator egress to `openrouter.ai`.
