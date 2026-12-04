#!/usr/bin/env bash
# =============================================================================
# Deploy to Google Cloud Run (alternative to infra/ ECS Fargate).
#
#   * Two service accounts, no keys: sa-zt-mcp (DB-capable via Vault) and sa-zt-orch.
#   * Both authenticate to Vault with the GCP auth method (metadata-server JWT).
#   * mcp-server: ingress=internal, IAM-authenticated, egress through a VPC connector
#     to Cloud SQL private IP + Vault only. Only sa-zt-orch holds run.invoker on it.
#   * orchestrator: a Cloud Run *job* (HITL CLI runs with --auto=reject in batch mode,
#     or interactively from a workstation with MCP_TRANSPORT=http through IAP).
#
# Required env: GCP_PROJECT, GCP_REGION, VPC_CONNECTOR, VAULT_ADDR, PG_HOST
# Usage: ./scripts/deploy_cloudrun.sh <image-tag>
# =============================================================================
set -euo pipefail

TAG="${1:?usage: deploy_cloudrun.sh <image-tag>}"
: "${GCP_PROJECT:?}" "${GCP_REGION:?}" "${VPC_CONNECTOR:?}" "${VAULT_ADDR:?}" "${PG_HOST:?}"
REPO="${GCP_REGION}-docker.pkg.dev/${GCP_PROJECT}/zt-agent"
SA_MCP="sa-zt-mcp@${GCP_PROJECT}.iam.gserviceaccount.com"
SA_ORCH="sa-zt-orch@${GCP_PROJECT}.iam.gserviceaccount.com"

gcloud config set project "${GCP_PROJECT}" >/dev/null

for sa in sa-zt-mcp sa-zt-orch; do
  gcloud iam service-accounts describe "${sa}@${GCP_PROJECT}.iam.gserviceaccount.com" >/dev/null 2>&1 \
    || gcloud iam service-accounts create "${sa}" --display-name "zero-trust agent: ${sa}"
done

gcloud artifacts repositories describe zt-agent --location "${GCP_REGION}" >/dev/null 2>&1 \
  || gcloud artifacts repositories create zt-agent --repository-format docker --location "${GCP_REGION}"
gcloud auth configure-docker "${GCP_REGION}-docker.pkg.dev" --quiet

for target in mcp-server orchestrator; do
  podman build --platform linux/amd64 --target "${target}" -t "${REPO}/zt-${target}:${TAG}" .
  podman push "${REPO}/zt-${target}:${TAG}"
done

gcloud run deploy zt-mcp-server \
  --image "${REPO}/zt-mcp-server:${TAG}" \
  --region "${GCP_REGION}" \
  --service-account "${SA_MCP}" \
  --ingress internal \
  --no-allow-unauthenticated \
  --vpc-connector "${VPC_CONNECTOR}" \
  --vpc-egress all-traffic \
  --port 8765 \
  --cpu 1 --memory 512Mi --max-instances 3 \
  --set-env-vars "VAULT_ADDR=${VAULT_ADDR},VAULT_AUTH_METHOD=gcp,VAULT_GCP_ROLE=mcp-server,PG_HOST=${PG_HOST},PG_DATABASE=opsdb,PG_SSLMODE=require"

gcloud run services add-iam-policy-binding zt-mcp-server \
  --region "${GCP_REGION}" --member "serviceAccount:${SA_ORCH}" --role roles/run.invoker

MCP_URL="$(gcloud run services describe zt-mcp-server --region "${GCP_REGION}" --format 'value(status.url)')/mcp"

gcloud run jobs deploy zt-orchestrator \
  --image "${REPO}/zt-orchestrator:${TAG}" \
  --region "${GCP_REGION}" \
  --service-account "${SA_ORCH}" \
  --vpc-connector "${VPC_CONNECTOR}" \
  --vpc-egress private-ranges-only \
  --cpu 1 --memory 1Gi \
  --set-env-vars "VAULT_ADDR=${VAULT_ADDR},ORCH_VAULT_AUTH_METHOD=gcp,ORCH_VAULT_GCP_ROLE=orchestrator,MCP_TRANSPORT=http,MCP_HTTP_URL=${MCP_URL},MCP_HTTP_AUTH=gcp_id_token,CHECKPOINT_BACKEND=memory,TRACING_ENABLED=false"

cat <<EOF

Deployed. Bind Vault roles to the service accounts (run once as a Vault admin):

  vault auth enable gcp
  vault write auth/gcp/role/mcp-server   type=iam bound_service_accounts=${SA_MCP}  token_policies=mcp-server   token_ttl=10m
  vault write auth/gcp/role/orchestrator type=iam bound_service_accounts=${SA_ORCH} token_policies=orchestrator token_ttl=10m

The orchestrator job authenticates to the internal MCP service with a metadata-server
ID token (MCP_HTTP_AUTH=gcp_id_token); only sa-zt-orch holds roles/run.invoker.
EOF
