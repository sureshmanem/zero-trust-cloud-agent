#!/usr/bin/env bash
# =============================================================================
# Configure HashiCorp Vault for the zero-trust agent (idempotent).
#
#   1. init + unseal (file storage)        → unseal key kept in .secrets/ (0600)
#   2. Database Secrets Engine             → `agent-readonly` role, 5-minute TTL
#   3. rotate-root                         → bootstrap PG password is now known only to Vault
#   4. KV v2 (`kv/`)                       → OpenRouter API key (prompted, never echoed)
#   5. AppRoles with disjoint policies:
#        mcp-server   → database/creds/agent-readonly (+ revoke its own leases)
#        orchestrator → kv/data/llm/* only; explicit deny on database/*
#   6. revoke the root token               → no standing privileged credential remains
#
# Re-runs mint a temporary root token via `operator generate-root` and revoke it at the end.
# Usage:  ./scripts/setup_vault.sh            (OPENROUTER_API_KEY may be exported to skip the prompt)
# =============================================================================
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SECRETS_DIR="${ROOT_DIR}/.secrets"
VAULT_CONTAINER="${VAULT_CONTAINER:-zt-vault}"
PG_CONTAINER="${PG_CONTAINER:-zt-postgres}"
CONTAINER_CLI="${CONTAINER_CLI:-podman}"
DB_NAME="${DB_NAME:-opsdb}"
DB_TTL="${DB_TTL:-5m}"

umask 077
mkdir -p "${SECRETS_DIR}"
chmod 700 "${SECRETS_DIR}"

log()  { printf '\033[1;36m[vault-setup]\033[0m %s\n' "$*"; }
die()  { printf '\033[1;31m[vault-setup]\033[0m %s\n' "$*" >&2; exit 1; }
json() { python3 -c "import json,sys; print(json.load(sys.stdin)$1)"; }

# Run the vault CLI inside the container. The token is passed through the
# environment (`-e VAULT_TOKEN` without a value) so it never appears in argv.
v() {
  VAULT_TOKEN="${VAULT_TOKEN:-}" "${CONTAINER_CLI}" exec -i \
    -e VAULT_TOKEN -e VAULT_ADDR=http://127.0.0.1:8200 "${VAULT_CONTAINER}" vault "$@"
}

"${CONTAINER_CLI}" container exists "${VAULT_CONTAINER}" 2>/dev/null \
  || "${CONTAINER_CLI}" ps --format '{{.Names}}' | grep -qx "${VAULT_CONTAINER}" \
  || die "container ${VAULT_CONTAINER} is not running — run 'make up' first"

log "waiting for Vault API"
for _ in $(seq 1 30); do
  if v status -format=json >/dev/null 2>&1 || [ $? -eq 2 ]; then break; fi   # exit 2 = sealed
  sleep 1
done

# ----------------------------------------------------------------- 1. init / unseal
initialized="$(v status -format=json 2>/dev/null | json "['initialized']" || true)"
if [ "${initialized}" != "True" ]; then
  log "initialising Vault (1 key share — local dev only; use KMS auto-unseal in cloud)"
  init_json="$(v operator init -key-shares=1 -key-threshold=1 -format=json)"
  printf '%s' "${init_json}" | json "['unseal_keys_b64'][0]" > "${SECRETS_DIR}/vault-unseal-key"
  VAULT_TOKEN="$(printf '%s' "${init_json}" | json "['root_token']")"
  unset init_json
else
  VAULT_TOKEN=""
fi
[ -s "${SECRETS_DIR}/vault-unseal-key" ] || die "missing ${SECRETS_DIR}/vault-unseal-key"
UNSEAL_KEY="$(cat "${SECRETS_DIR}/vault-unseal-key")"

sealed="$(v status -format=json 2>/dev/null | json "['sealed']" || true)"
if [ "${sealed}" = "True" ]; then
  log "unsealing"
  printf '%s' "${UNSEAL_KEY}" | v operator unseal - >/dev/null
fi

# ----------------------------------------------------------------- temporary root token
if [ -z "${VAULT_TOKEN}" ]; then
  log "minting a temporary root token (generate-root)"
  v operator generate-root -cancel >/dev/null 2>&1 || true
  gen="$(v operator generate-root -init -format=json)"
  nonce="$(printf '%s' "${gen}" | json "['nonce']")"
  otp="$(printf '%s' "${gen}" | json "['otp']")"
  encoded="$(printf '%s' "${UNSEAL_KEY}" | v operator generate-root -nonce="${nonce}" -format=json - | json "['encoded_token']")"
  VAULT_TOKEN="$(v operator generate-root -decode="${encoded}" -otp="${otp}")"
fi
export VAULT_TOKEN
trap 'v token revoke -self >/dev/null 2>&1 || true' EXIT   # (6) never leave a root token behind

# ----------------------------------------------------------------- 2. database secrets engine
v secrets list -format=json | json ".keys()" | grep -q "'database/'" \
  || v secrets enable database >/dev/null

if [ -s "${SECRETS_DIR}/pg_bootstrap_password" ] && [ ! -f "${SECRETS_DIR}/.pg_root_rotated" ]; then
  log "configuring database connection '${DB_NAME}'"
  # Password goes via stdin-backed file inside the container, not argv.
  "${CONTAINER_CLI}" exec -i "${VAULT_CONTAINER}" sh -c 'umask 077; cat > /tmp/pgpw' \
    < "${SECRETS_DIR}/pg_bootstrap_password"
  v write "database/config/${DB_NAME}" \
    plugin_name=postgresql-database-plugin \
    connection_url="postgresql://{{username}}:{{password}}@postgres:5432/${DB_NAME}?sslmode=disable" \
    username=postgres \
    password=@/tmp/pgpw \
    password_authentication=scram-sha-256 \
    allowed_roles=agent-readonly \
    verify_connection=true >/dev/null
  "${CONTAINER_CLI}" exec "${VAULT_CONTAINER}" rm -f /tmp/pgpw

  log "rotating the Postgres root credential — from now on only Vault knows it"
  v write -f "database/rotate-root/${DB_NAME}" >/dev/null
  # The bootstrap file is now useless; overwrite it so nothing reusable stays on disk.
  head -c 32 /dev/urandom | base64 > "${SECRETS_DIR}/pg_bootstrap_password"
  touch "${SECRETS_DIR}/.pg_root_rotated"
else
  log "database connection already configured and root rotated — skipping"
fi

log "creating role agent-readonly (TTL ${DB_TTL})"
v write database/roles/agent-readonly \
  db_name="${DB_NAME}" \
  default_ttl="${DB_TTL}" \
  max_ttl="${DB_TTL}" \
  creation_statements="CREATE ROLE \"{{name}}\" WITH LOGIN PASSWORD '{{password}}' VALID UNTIL '{{expiration}}' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION CONNECTION LIMIT 3; GRANT agent_readonly TO \"{{name}}\"; ALTER ROLE \"{{name}}\" SET default_transaction_read_only = on; ALTER ROLE \"{{name}}\" SET statement_timeout = '5s'; ALTER ROLE \"{{name}}\" SET idle_in_transaction_session_timeout = '10s';" \
  revocation_statements="SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = '{{name}}'; REVOKE agent_readonly FROM \"{{name}}\"; DROP ROLE IF EXISTS \"{{name}}\";" \
  >/dev/null

# ----------------------------------------------------------------- 4. KV v2
v secrets list -format=json | json ".keys()" | grep -q "'kv/'" \
  || v secrets enable -path=kv kv-v2 >/dev/null

if ! v kv get -mount=kv llm/openrouter >/dev/null 2>&1; then
  key="${OPENROUTER_API_KEY:-}"
  if [ -z "${key}" ] && [ -t 0 ]; then
    read -r -s -p "OpenRouter API key (blank to skip): " key; echo
  fi
  if [ -n "${key}" ]; then
    printf '%s' "${key}" | v kv put -mount=kv llm/openrouter api_key=- >/dev/null
    log "stored OpenRouter key at kv/llm/openrouter"
  else
    log "no OpenRouter key stored — set PLANNER_BACKEND=local or re-run later"
  fi
  unset key
fi

# ----------------------------------------------------------------- 5. policies + AppRoles
log "writing least-privilege policies"
v policy write mcp-server - >/dev/null <<'HCL'
# MCP tool server: may mint short-lived read-only DB creds and revoke ONLY those leases.
path "database/creds/agent-readonly" {
  capabilities = ["read"]
}
path "sys/leases/revoke/database/creds/agent-readonly/*" {
  capabilities = ["update"]
}
path "kv/*" {
  capabilities = ["deny"]
}
HCL

v policy write orchestrator - >/dev/null <<'HCL'
# LLM orchestrator: may read LLM API keys and its checkpoint DSN. Never database creds.
path "kv/data/llm/*" {
  capabilities = ["read"]
}
path "kv/data/orchestrator/*" {
  capabilities = ["read"]
}
path "database/*" {
  capabilities = ["deny"]
}
HCL

v auth list -format=json | json ".keys()" | grep -q "'approle/'" \
  || v auth enable approle >/dev/null

for role in mcp-server orchestrator; do
  v write "auth/approle/role/${role}" \
    token_policies="${role}" \
    token_ttl=10m \
    token_max_ttl=30m \
    token_type=service \
    secret_id_ttl=24h \
    secret_id_num_uses=0 >/dev/null
  v read -field=role_id "auth/approle/role/${role}/role-id" > "${SECRETS_DIR}/${role}.role_id"
  v write -f -field=secret_id "auth/approle/role/${role}/secret-id" > "${SECRETS_DIR}/${role}.secret_id"
  chmod 600 "${SECRETS_DIR}/${role}".*
  log "AppRole ${role}: credentials written to .secrets/${role}.{role_id,secret_id} (secret-id TTL 24h)"
done

# ----------------------------------------------------------------- smoke test as mcp-server
log "smoke test: issue + revoke a dynamic credential as mcp-server"
mcp_token="$(printf '%s' "$(cat "${SECRETS_DIR}/mcp-server.secret_id")" \
  | v write -field=token auth/approle/login role_id="$(cat "${SECRETS_DIR}/mcp-server.role_id")" secret_id=-)"
lease="$(VAULT_TOKEN="${mcp_token}" v read -format=json database/creds/agent-readonly | json "['lease_id']")"
VAULT_TOKEN="${mcp_token}" v write -f "sys/leases/revoke/${lease}" >/dev/null
VAULT_TOKEN="${mcp_token}" v token revoke -self >/dev/null
if VAULT_TOKEN="$(printf '%s' "$(cat "${SECRETS_DIR}/orchestrator.secret_id")" \
     | v write -field=token auth/approle/login role_id="$(cat "${SECRETS_DIR}/orchestrator.role_id")" secret_id=-)" \
   v read database/creds/agent-readonly >/dev/null 2>&1; then
  die "orchestrator identity can read DB creds — policy separation is broken"
fi
log "✓ mcp-server can mint+revoke DB creds; ✓ orchestrator is denied DB creds"
log "done. Root token will now be revoked; re-runs regenerate a temporary one."
