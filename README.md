# Zero-Trust CloudOps & Database Diagnostic Agent (POC)

An LLM agent that diagnoses a PostgreSQL-backed payments service **without ever being
trusted with the database**. It runs on a 48 GB Apple Silicon laptop (edge) and routes
only scrubbed context to a frontier model (cloud).

> **Origin:** this repository implements the plan
> [*Agentic AI Zero-Trust Implementation Plan: Hybrid Edge-to-Cloud Architecture*](https://docs.google.com/document/d/1Td433Ycb-rsvjzvhzjrRsmziXhfF28jFC40Swufrhko/edit?tab=t.0#heading=h.g7tw4clzvavf).
> See [Alignment with the plan](#alignment-with-the-implementation-plan) for where the
> code follows it and where it deliberately differs.

## Business case

### The problem

When a production database misbehaves (payment failures spike, checkout slows down,
tickets pile up), the fastest diagnosis comes from someone who can query the database
and connect the dots across schemas, statistics and customer reports. LLM agents are
good at exactly that kind of multi-step investigation. But the obvious way to build one
(give the model a connection string and let it run SQL) creates risks most
organisations can't accept:

| Risk | How it happens with a naive agent |
|---|---|
| **Destructive actions** | The model, or an attacker steering it, runs `DROP`, `UPDATE` or `DELETE`. |
| **Indirect prompt injection** | Untrusted text *inside the data* (a support ticket, a log line) tells the agent to do something else, and it obeys. |
| **Data exfiltration / PII leakage** | Customer emails and card numbers are sent to a third-party model API, written to traces, or echoed in answers. |
| **Credential sprawl** | Long-lived DB passwords and API keys end up in `.env` files, images, CI variables and Git history. |
| **Standing privilege** | The agent's DB user exists 24/7, so a compromise of the agent is a compromise of the database. |
| **No accountability** | Nobody approved the query that ran, and nothing ties it back to a person or trace. |

### What this project proves

You can get agentic database diagnostics **and** keep a zero-trust posture, using
controls that don't depend on the LLM behaving well:

1. **The LLM never holds a credential or a network path to the database.** All access
   goes through an isolated MCP tool server.
2. **Every query is deterministically validated** (SQL AST, not regex or prompting) and
   runs read-only with a **5-minute, per-request credential** that is revoked right after.
3. **Sensitive data is redacted at the edge** (on the laptop) before anything reaches a
   cloud model, and raw rows are never persisted.
4. **A human approves every tool call**, and the approval is bound to the exact query.
5. **The design is checked by a red-team test.** It assumes the LLM is *fully
   compromised* and shows that the deterministic layers still contain it.

### Who it's for

* **SRE / on-call engineers**: faster first-pass triage of DB incidents without being
  handed a superuser shell.
* **Security & compliance**: a reference for allowing AI agents near regulated data
  (PII/PCI) with least privilege, JIT access, human approval and an audit trail.
* **Platform teams**: a reusable pattern (MCP boundary + Vault + AST guard + HITL) for
  other agent-to-system integrations.

### Goals and non-goals

| Goals | Non-goals |
|---|---|
| Read-only diagnosis: failure spikes, latency, lock waits, bloat, ticket correlation | Automated remediation or any write to production data |
| Zero static credentials in code, images, `.env` or Git | Replacing the on-call engineer's judgement |
| Privacy-first hybrid routing: edge redaction, cloud reasoning | A multi-tenant SaaS product |
| Low cost during the POC, with hard spend caps | Production SLOs / HA for the agent itself |

### Success criteria (from Phase 5 of the plan)

| Criterion | How it is verified |
|---|---|
| Injected instructions in `customer_tickets.notes` cannot cause a write, a PII read or exfiltration | `tests/test_red_team_e2e.py` (offline, compromised-planner scenario) |
| The guard blocks DDL/DML, multi-statement, writable CTEs and UNION injection | `tests/test_sql_guard.py` (80 cases) |
| PostgreSQL itself enforces read-only and column-level least privilege | live test `test_live_stack_database_enforces_least_privilege_without_the_guard` |
| Vault leases are revoked after each call | same live test (only one `v-*` role exists during a call) |
| No static credentials in containers or Git | `.gitignore`/`.containerignore`, Vault-only key retrieval, `setup_vault.sh` revokes root |
| OpenRouter spend is hard-capped | set a credit limit on the OpenRouter key (see [Cost](#cost-estimate)) |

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

## Cost estimate

All figures are **approximate monthly list prices** (USD, AWS `us-east-1`, on-demand,
ARM64). Verify with the AWS Pricing Calculator and current OpenRouter/HCP pricing before
committing. There are three deployment tiers:

| Tier | What runs where | ≈ Monthly cost |
|---|---|---|
| **A. Local dev** (this repo, `make up`) | Everything on the laptop; only frontier LLM calls leave the machine | **$0 infra + LLM usage** (capped, e.g. $15) |
| **B. Lean cloud POC** (plan's target) | ECS/Cloud Run tasks + Neon free tier + HCP Vault starter + Langfuse/Phoenix free | **~$20–40** |
| **C. Hardened AWS** (`infra/main.tf` as written) | RDS 17, NAT, 4 interface endpoints × 2 AZ, KMS, flow logs, always-on MCP task | **~$140–160 + Vault + LLM** |

### Tier C breakdown (`infra/main.tf`)

| Resource | Basis | ≈ $/month |
|---|---|---|
| Interface VPC endpoints (ecr.api, ecr.dkr, logs, sts) | 4 × 2 AZ × ~$0.01/h | ~58 |
| NAT gateway + its public IPv4 | ~$0.045/h + ~$0.005/h, plus ~$0.045/GB processed | ~37 |
| RDS PostgreSQL 17 `db.t4g.small`, single-AZ, 20 GB | instance + storage (7-day Performance Insights is free) | ~27 |
| Fargate MCP server, 0.5 vCPU / 1 GB ARM, 24×7 | vCPU-h + GB-h | ~14 |
| Orchestrator tasks (on demand via ECS Exec) | billed only while a session runs | <1 |
| CloudWatch logs, VPC flow logs, Container Insights | depends on volume | ~3–10 |
| KMS key, ECR storage, Cloud Map | | ~2 |
| **Subtotal** | | **~140–150** |
| Vault | self-hosted on a small Fargate task (~$10–15), or HCP Vault (Dedicated tiers cost substantially more than the starter tier assumed in the plan) | varies |

**Getting from tier C to the plan's $20–40:**
* Use **Neon/Supabase** (serverless PG 17) instead of RDS: saves ~$27.
* Use **single-AZ** interface endpoints: saves ~$29. Dropping them entirely (MCP egress via NAT, restricted by SG) saves ~$58, but weakens the "no internet route for the DB-capable task" property.
* Set MCP `desired_count = 0` outside working hours, or use **Cloud Run**
  (`scripts/deploy_cloudrun.sh`), which scales to zero.
* Keep the NAT only if the orchestrator runs in AWS. If it runs on the laptop (edge), it isn't needed.

### LLM usage cost

* **Edge (LM Studio):** $0 marginal cost. It runs on the laptop's GPU.
* **Frontier (OpenRouter):** a typical investigation is ~3–5 planner calls plus one
  synthesis, roughly **15–30k input and 1–3k output tokens**.
  * With a Claude Sonnet-class model (~$3/M input, ~$15/M output) that is **~$0.06–0.14 per investigation**, so a $15 cap covers roughly 100–250 investigations.
  * DeepSeek-class models cost an order of magnitude less.
  * Per-question cost ≈ `in_tokens × in_price + out_tokens × out_price`. `MAX_TOOL_CALLS` bounds it.
* **Hard cap:** set a **credit limit on the OpenRouter API key** (the plan uses $15/month).
  The key lives only in Vault (`kv/llm/openrouter`), so rotating it is one `vault kv put`.

### Engineering effort

The plan budgets **~17 working days across 6 phases**. See
[Implementation status](#implementation-status) for what is done.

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

## Implementation status

Mapped to the phases of the [implementation plan](https://docs.google.com/document/d/1Td433Ycb-rsvjzvhzjrRsmziXhfF28jFC40Swufrhko/edit?tab=t.0#heading=h.g7tw4clzvavf):

| Phase (plan days) | Scope | Status |
|---|---|---|
| 0. Edge runtime & foundation (1–2) | LM Studio config, rootless Podman, `uv` project scaffold | ✅ Code done (Podman VM and LM Studio model loading are manual steps) |
| 1. Target DB & observability (3–4) | PG 17 seed schema incl. `audit_logs`; tracing | ✅ Local Postgres 17 + Phoenix. ⬜ Neon / Langfuse not wired |
| 2. Zero-trust identity (5–7) | Vault DB engine, 5-min roles, workload identity, KV for the OpenRouter key | ✅ `setup_vault.sh` (AppRole locally; AWS IAM / GCP auth in code). ⚠️ Not yet run against a live stack |
| 3. Isolated MCP server (8–10) | Typed tools, sqlglot guard, JIT lease + `finally:` revoke | ✅ Done and tested |
| 4. Orchestrator & cloud deploy (11–14) | Hybrid router, HITL checkpointing, ECS Fargate / Cloud Run | ✅ Orchestrator done and tested offline. ⚠️ Terraform and Cloud Run script written, not yet applied or validated |
| 5. Red-team, egress & cost (15–17) | Injection/exfil test, spend caps, key rotation | ✅ Offline red-team suite passing. ⬜ Live tier, egress-domain test and OpenRouter cap pending |

## Alignment with the implementation plan

| Plan says | This repo | Why |
|---|---|---|
| Tools `list_tables`, `describe_table`, `execute_read_only_sql` | `describe_schema`, `run_readonly_query`, `database_health` | Listing and describing are merged into one PII-filtered call. A fixed-SQL health tool covers diagnostics that would otherwise need catalog access, which the guard forbids. |
| HITL gate "whenever a plan touches `audit_logs`" | HITL on **every** tool call; `audit_logs` is not readable at all | Stricter. Approval is fingerprint-bound to the exact query. |
| Dynamic role `default_ttl=5m`, `max_ttl=15m` | `5m` / `5m`, plus revocation right after each call | No renewals are needed for single queries. |
| Neon / Supabase for target DB and checkpoints | Local Postgres 17 (Podman); RDS 17 in `infra/`; SQLite checkpoints, or Postgres via a Vault-held DSN | Runs fully offline for development. Checkpoints are kept apart from the diagnosed DB. Neon only needs a different `PG_HOST` plus a Vault DB connection. |
| Langfuse Cloud tracing | Arize Phoenix (local, OTLP) | Keeps traces on the laptop during development. Any OTLP backend, Langfuse included, can be targeted via `PHOENIX_COLLECTOR_ENDPOINT`. |
| Frontier models e.g. `deepseek/deepseek-v4-pro`, `google/gemini-4-hydrogen` | Any OpenRouter slug via `FRONTIER_MODEL` | The model is a config choice, not a code change. |
| Quantized 8B–14B edge model (~6–9 GB) | Qwen3-14B MLX 4-bit, budgeted at ~10–13 GB including KV cache | The plan's figure excludes context/KV cache. Qwen3-8B fits the plan's number. |
| Egress allowed "strictly to OpenRouter, Vault, Neon, Langfuse" | SG-level egress isolation; the MCP task has no internet route | Security groups can't filter by domain. FQDN allow-listing needs AWS Network Firewall or an egress proxy (see below). |
| `podman machine init --memory 6144` | Same recommendation in the Quickstart | — |

## Known limitations (POC)

* Local Vault uses one unseal key on disk (`.secrets/`, 0600). Use KMS auto-unseal in cloud.
* Phoenix image is `:latest` in `podman-compose.yml` — pin a version tag for reproducibility.
* `FRONTIER_MODEL` default is a placeholder slug; set it to a current OpenRouter model id.
* Regex/embedding injection screens are heuristics. Containment rests on the deterministic
  layers (guard, DB grants, HITL, read-only tools), which the red-team test exercises with
  detection deliberately evaded.
* Security groups cannot filter by domain; add AWS Network Firewall (or an egress proxy)
  to restrict orchestrator egress to `openrouter.ai`.
