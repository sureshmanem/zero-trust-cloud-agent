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

## What we will learn from this project

The POC exists to **reduce uncertainty before investing in a pilot**. It produces two
kinds of learning: skills the team builds, and questions only a working system can answer.

### Skills and patterns the team gains

| Area | What you learn by building it | Where in the repo |
|---|---|---|
| **Zero-trust for AI agents** | Treat the LLM as an *untrusted* component. Put the trust boundary in deterministic code and infrastructure, not in prompts. | whole repo, `tests/test_red_team_e2e.py` |
| **Model Context Protocol (MCP)** | Build a typed MCP server and client (stdio + Streamable HTTP, SDK 2.x), structured tool output, and error semantics that don't leak internals. | `mcp_server/server.py`, `orchestrator/tools.py` |
| **Dynamic secrets with Vault** | Database secrets engine, per-request 5-min users, lease revocation, `rotate-root`, AppRole vs AWS IAM vs GCP auth, path-scoped policies, removing standing root tokens. | `mcp_server/vault_client.py`, `scripts/setup_vault.sh` |
| **SQL safety by construction** | Use AST analysis (sqlglot) instead of regex: writable CTEs, set-operation injection, whole-row references, `LIMIT` rewriting, and why you regenerate SQL instead of passing it through. | `mcp_server/sql_guard.py` |
| **Database least privilege** | Column-level grants, read-only roles, `statement_timeout`, and defence in depth that holds even if the application layer fails. | `scripts/init_db.sql` |
| **Agent orchestration** | LangGraph state machines, `interrupt_before` HITL, checkpoint persistence and resume, and approvals bound to the exact action. | `orchestrator/graph.py`, `orchestrator/cli.py` |
| **Prompt-injection defence** | Spotlighting, quarantining suspicious data, taint tracking, and why detection alone is never enough. | `orchestrator/security.py` |
| **Hybrid edge/cloud LLM routing** | Running quantized models on Apple Silicon (MLX), local PII redaction and embeddings, and what to send to a frontier model vs keep local. | `orchestrator/models.py` |
| **LLM observability** | OpenTelemetry/OpenInference traces in Phoenix, correlating trace IDs with approvals and audit logs, keeping PII out of telemetry. | `orchestrator/tracing.py` |
| **Cloud security engineering** | Per-task IAM roles bound to Vault, SG-to-SG rules, private vs public subnets, VPC endpoints, and what each control actually costs. | `infra/main.tf` |
| **Cost engineering** | Cost profiles, scale-to-zero, ephemeral environments, and LLM spend caps. Knowing which security controls cost money and which are free. | [Cost estimate](#cost-estimate) |
| **Adversarial testing** | Writing red-team tests that assume a *compromised* model and assert on invariants, not on model behaviour. | `tests/` |

### Questions the POC should answer (measure these)

| Question | Why it matters for a go/no-go | How to measure |
|---|---|---|
| Does the agent actually speed up diagnosis? | It's the business value. Without it, nothing else matters. | Time a set of seeded incidents (payment-failure spike, missing index, lock waits) with and without the agent. Review the answer quality. |
| How good is a local 14B model at PII redaction? | Decides whether edge redaction is enough or a dedicated PII service is needed | Run synthetic records with known PII through `scrub_free_text`. Count misses and over-redactions. |
| How often does the guard block legitimate queries? | False positives frustrate users and push them to bypass the tool | Log `sql_blocked` events during trials. Review each one. |
| Does per-call HITL cause approval fatigue? | Rubber-stamping defeats the control | Track approval time and rejection rate per session (traces and CLI). Consider risk-based gating if fatigue appears. |
| What latency do JIT credentials add? | Decides whether per-request users scale or need short-lived pooling | Compare tool-call latency with Vault on vs off (Phoenix spans, `duration_ms`). |
| What does one investigation really cost? | Validates the [cost model](#cost-estimate) for a pilot budget | OpenRouter usage per trace ID across trials. |
| Which model tier is good enough? | The biggest cost lever | Run the same incident set across a Claude Sonnet-class model, a DeepSeek-class model and `PLANNER_BACKEND=local`. Compare answer quality per dollar. |
| Do injection defences hold against new payloads? | Heuristic detection degrades, so the deterministic layers must carry the load | Add new payloads to `test_red_team_e2e.py`. Confirm invariants hold even when detection misses. |
| What does it take to operate Vault? | Hidden operational cost (unseal, upgrades, policies) | Note setup and maintenance effort during the POC. Compare with HCP Vault vs self-hosting. |

### Expected outcome

A go/no-go recommendation for a pilot with:
* measured time saved and cost per investigation;
* a validated security model (red-team results);
* a list of gaps to close before real data is used (see [Known limitations](#known-limitations-poc)).

## Architecture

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
| **Network** | `infra/main.tf` | Nothing is reachable from the internet. Only the orchestrator SG can reach MCP. RDS is reachable only from the MCP SG and Vault. The orchestrator has no path to the DB and an IAM explicit deny on `rds-db:connect`. In the `hardened` profile, the MCP task also has **no internet route** (VPC endpoints only). |

## Cost estimate

This is a **proof of concept**, so the defaults are tuned for minimum spend. The
zero-trust core is **never** traded for cost: no static secrets, 5-minute JIT DB users,
separate workload identities, the AST guard, HITL, and no DB path for the orchestrator
are identical in every option.

All figures are **approximate monthly list prices** (USD, AWS `us-east-1`, ARM64,
on-demand). Verify with the AWS Pricing Calculator before committing.

### Recommended POC path: spend almost nothing

| Option | When to use it | ≈ Cost |
|---|---|---|
| **1. Local only** (`make up`) | Day-to-day development, all tests, red-teaming, demos from the laptop. Covers ~90% of what the POC needs to prove. | **$0 infra** + LLM usage |
| **2. Ephemeral cloud demo** (`cost_profile = "poc"`, then `terraform destroy`) | Proving the cloud identity path (ECS task role → Vault) for a review or demo | **~$0.02–0.05 per hour** while up |
| **3. Always-available POC** (`cost_profile = "poc"` + Neon free tier) | Stakeholders want to try it during working hours for a few weeks | **~$4–6/month** (~$18–20 with RDS) |
| 4. Hardened (`cost_profile = "hardened"`) | Only after the POC is approved, for a pilot handling real data | ~$140–160/month |

### What the `poc` profile changes (default in `infra/`)

| Hardened item | `poc` profile instead | Saves ≈ /month | Security trade-off |
|---|---|---|---|
| 4 interface VPC endpoints × 2 AZ | Public AWS endpoints over TLS (free S3 gateway endpoint kept) | ~$58 | MCP task gets an outbound internet route on 443. Inbound stays closed; SG egress is still limited to 443, DB and Vault. |
| NAT gateway + public IPv4 | Tasks in public subnets with a public IP, **no inbound rules** | ~$37 | Same as above |
| RDS `db.t4g.small`, CMK, Performance Insights, 7-day backups | `db.t4g.micro`, AWS-managed key, 1-day backups, or `external_database_host` (Neon free) | ~$13–27 | None material for synthetic data |
| MCP task 0.5 vCPU / 1 GB, 24×7 | 0.25 vCPU / 0.5 GB, **scaled to 0 nights & weekends** (`mcp_business_hours_only`) | ~$12 | None |
| Flow logs, Container Insights, 30-day logs | Off; 7-day logs | ~$5–10 | Less forensic data |
| Customer-managed KMS key | AWS-managed keys | ~$1 | None material |

### `poc` profile breakdown (~242 business hours/month)

| Resource | ≈ $/month |
|---|---|
| Fargate MCP task, 0.25 vCPU / 0.5 GB ARM, business hours | ~2.5 |
| Public IPv4 for the MCP task (business hours) | ~1.2 |
| Orchestrator task (on demand, stops itself after 1 h) | <1 |
| CloudWatch Logs (7 days), ECR (lifecycle keeps 5 images) | ~1 |
| PostgreSQL: Neon free tier / RDS `db.t4g.micro` + 20 GB gp3 (12-month free tier may apply to new accounts) | 0 / ~14 |
| **Total** | **~$4–6** (Neon) / **~$18–20** (RDS) |

**Vault** isn't provisioned by this Terraform. For a POC, the cheapest options are:
* run the cloud demo **ephemerally** against a short-lived Vault you start for the session, or
* use the plan's suggested HCP Vault starter tier. Check current HCP pricing: dedicated tiers cost much more.

AWS Secrets Manager rotation is *not* a drop-in replacement for per-request dynamic users.

### LLM usage cost (usually the biggest line item)

* **Edge (LM Studio):** $0 marginal cost. Runs on the laptop GPU.
* **Frontier (OpenRouter):** one investigation is ~3–5 planner calls plus one synthesis,
  roughly **15–30k input and 1–3k output tokens**. Per-question cost ≈
  `in_tokens × in_price + out_tokens × out_price`.

| Setting | ≈ per investigation | $5 cap buys |
|---|---|---|
| Claude Sonnet-class (~$3/M in, ~$15/M out) | $0.06–0.14 | ~40–80 |
| DeepSeek-class (roughly 10× cheaper) | ~$0.01 | ~500 |
| `PLANNER_BACKEND=local` (only synthesis goes to the cloud) | ~60–70% less than the rows above | — |

POC levers:
* Put a **hard credit limit on the OpenRouter key**: $5–10/month is plenty for a POC (the plan uses $15).
* Use a cheap model by default and switch to a frontier model only for demos.
* Keep `MAX_TOOL_CALLS=4`.
* Use `PLANNER_BACKEND=local` on a 48 GB Mac.

The key lives only in Vault (`kv/llm/openrouter`), so rotating it is one `vault kv put`.

### Bottom line

A realistic POC budget is **under $10/month**. That's options 1–3 plus a $5–10 OpenRouter
cap, well under the plan's $20–40 target.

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

**AWS ECS Fargate** — `infra/` (defaults to the low-cost `poc` profile):

```bash
make images   # tag & push to the ECR repos output by terraform
cd infra && terraform init && terraform apply \
  -var vault_addr=https://vault.example:8200 -var 'vault_cidrs=["203.0.113.0/24"]' \
  -var mcp_image_tag=v1 -var orchestrator_image_tag=v1
  # optional: -var external_database_host=<neon-host>   (skip RDS, use Neon free tier)
  # optional: -var cost_profile=hardened                (private subnets, NAT, VPC endpoints)
terraform output vault_aws_auth_bindings   # bind task roles → Vault policies
terraform output run_hitl_cli              # start the orchestrator & attach via ECS Exec
terraform destroy                          # POC: tear down after the demo
```

Then configure Vault's DB engine against the database (for RDS, use the master secret in
`rds_master_secret_arn`)
and run `rotate-root`, exactly as `setup_vault.sh` does locally.

**Google Cloud Run** — `scripts/deploy_cloudrun.sh <tag>` (internal-only MCP service, IAM
invoker restricted to the orchestrator service account, Vault GCP auth, ID-token calls).

## Layout

```
mcp_server/   server.py (3 typed MCP tools) · sql_guard.py · vault_client.py
orchestrator/ graph.py (LangGraph + HITL) · models.py (LM Studio/OpenRouter router)
              security.py (PII/injection) · tools.py (MCP client) · cli.py · tracing.py · config.py
scripts/      init_db.sql · setup_vault.sh · deploy_cloudrun.sh
infra/        main.tf · variables.tf (ECS Fargate, poc/hardened cost profiles, RDS 17 or Neon, separate IAM roles)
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
| Neon / Supabase for target DB and checkpoints | Local Postgres 17 (Podman). In the cloud: Neon via `external_database_host`, or RDS 17. SQLite checkpoints, or Postgres via a Vault-held DSN | Runs fully offline for development. Checkpoints are kept apart from the diagnosed DB. |
| Langfuse Cloud tracing | Arize Phoenix (local, OTLP) | Keeps traces on the laptop during development. Any OTLP backend, Langfuse included, can be targeted via `PHOENIX_COLLECTOR_ENDPOINT`. |
| Frontier models e.g. `deepseek/deepseek-v4-pro`, `google/gemini-4-hydrogen` | Any OpenRouter slug via `FRONTIER_MODEL` | The model is a config choice, not a code change. |
| Quantized 8B–14B edge model (~6–9 GB) | Qwen3-14B MLX 4-bit, budgeted at ~10–13 GB including KV cache | The plan's figure excludes context/KV cache. Qwen3-8B fits the plan's number. |
| Egress allowed "strictly to OpenRouter, Vault, Neon, Langfuse" | SG-level egress isolation. In `hardened`, the MCP task has no internet route; in `poc`, it has outbound 443 only | Security groups can't filter by domain. FQDN allow-listing needs AWS Network Firewall or an egress proxy (see below). |
| `podman machine init --memory 6144` | Same recommendation in the Quickstart | — |

## Known limitations (POC)

* Local Vault uses one unseal key on disk (`.secrets/`, 0600). Use KMS auto-unseal in cloud.
* Phoenix image is `:latest` in `podman-compose.yml` — pin a version tag for reproducibility.
* `FRONTIER_MODEL` default is a placeholder slug; set it to a current OpenRouter model id.
* Regex/embedding injection screens are heuristics. Containment rests on the deterministic
  layers (guard, DB grants, HITL, read-only tools), which the red-team test exercises with
  detection deliberately evaded.
* The default `poc` Terraform profile gives tasks public IPs (no inbound rules) and lets the MCP
  task reach AWS APIs over the internet. Use `cost_profile = "hardened"` before any real data.
* Security groups cannot filter by domain; add AWS Network Firewall (or an egress proxy)
  to restrict orchestrator egress to `openrouter.ai`.

## Contributions

This is a personal proof of concept and is **not accepting contributions** (issues or pull
requests) at this time. You're welcome to read the code. No license is granted yet, so
default copyright applies.
