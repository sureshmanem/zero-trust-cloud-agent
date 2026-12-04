variable "project" {
  description = "Name prefix for all resources."
  type        = string
  default     = "zt-agent"
}

variable "cost_profile" {
  description = <<-EOT
    "poc" (default): no NAT, no interface endpoints, tasks in public subnets with public IPs but
    no internet ingress, db.t4g.micro, AWS-managed keys, 7-day logs.
    "hardened": private subnets + NAT, MCP with no internet route (VPC endpoints), CMK, flow logs,
    Container Insights, Performance Insights. The zero-trust identity/credential model is identical.
  EOT
  type        = string
  default     = "poc"
  validation {
    condition     = contains(["poc", "hardened"], var.cost_profile)
    error_message = "cost_profile must be \"poc\" or \"hardened\"."
  }
}

variable "aws_region" {
  description = "AWS region."
  type        = string
  default     = "us-east-1"
}

variable "vpc_cidr" {
  description = "CIDR for the dedicated VPC."
  type        = string
  default     = "10.40.0.0/16"
}

variable "az_count" {
  description = "Number of AZs (>= 2 for RDS subnet groups)."
  type        = number
  default     = 2
}

# ----------------------------------------------------------------- Vault
variable "vault_addr" {
  description = "Vault API address reachable from the VPC (e.g. HCP Vault via peering/PrivateLink)."
  type        = string
}

variable "vault_cidrs" {
  description = "CIDRs of the Vault cluster. Tasks may egress to these on 8200; Vault may reach RDS on 5432."
  type        = list(string)
}

variable "vault_namespace" {
  description = "Vault Enterprise/HCP namespace (empty for OSS)."
  type        = string
  default     = ""
}

# ----------------------------------------------------------------- images
variable "mcp_image_tag" {
  description = "Immutable tag of the zt-mcp-server image in ECR."
  type        = string
}

variable "orchestrator_image_tag" {
  description = "Immutable tag of the zt-orchestrator image in ECR."
  type        = string
}

variable "cpu_architecture" {
  description = "ARM64 matches images built natively on Apple Silicon (and Graviton is cheaper)."
  type        = string
  default     = "ARM64"
  validation {
    condition     = contains(["ARM64", "X86_64"], var.cpu_architecture)
    error_message = "cpu_architecture must be ARM64 or X86_64."
  }
}

# ----------------------------------------------------------------- database
variable "db_instance_class" {
  description = "Override; defaults to db.t4g.micro (poc) or db.t4g.small (hardened)."
  type        = string
  default     = null
}

variable "external_database_host" {
  description = <<-EOT
    Use an existing PostgreSQL 17 (e.g. Neon free tier) instead of creating RDS. Vault must be able
    to reach it to create dynamic users. Leave empty to create RDS.
  EOT
  type        = string
  default     = ""
}

variable "external_database_port" {
  type    = number
  default = 5432
}

variable "db_allocated_storage_gb" {
  type    = number
  default = 20
}

variable "db_name" {
  type    = string
  default = "opsdb"
}

variable "deletion_protection" {
  description = "Keep false for a POC you create/destroy around demos."
  type        = bool
  default     = false
}

# ----------------------------------------------------------------- scheduling (cost)
variable "mcp_business_hours_only" {
  description = "Scale the MCP service to 0 outside business hours (~70% Fargate saving)."
  type        = bool
  default     = true
}

variable "business_hours_start_cron" {
  type    = string
  default = "cron(0 8 ? * MON-FRI *)"
}

variable "business_hours_stop_cron" {
  type    = string
  default = "cron(0 19 ? * MON-FRI *)"
}

variable "business_hours_timezone" {
  type    = string
  default = "America/New_York"
}

# ----------------------------------------------------------------- LLM endpoints (non-secret)
variable "frontier_model" {
  description = "OpenRouter model slug. Cheaper models (e.g. DeepSeek-class) cut LLM cost ~10x."
  type        = string
  default     = "anthropic/claude-sonnet-5.5"
}

variable "planner_backend" {
  description = "\"local\" keeps tool planning on the edge model; only synthesis uses OpenRouter."
  type        = string
  default     = "frontier"
}

variable "max_tool_calls" {
  description = "Upper bound on planner iterations per question (bounds LLM spend)."
  type        = number
  default     = 4
}

variable "edge_llm_base_url" {
  description = <<-EOT
    OpenAI-compatible endpoint for the PII-scrubbing model in the cloud (e.g. a vLLM/Ollama
    service inside the VPC). LM Studio on the laptop has no cloud equivalent. Leave the default
    to fall back to deterministic regex scrubbing only.
  EOT
  type        = string
  default     = "http://edge-llm.agent.internal:1234/v1"
}

variable "require_local_scrub" {
  type    = bool
  default = false
}

variable "log_retention_days" {
  description = "Override; defaults to 7 (poc) or 30 (hardened)."
  type        = number
  default     = null
}

variable "tags" {
  type    = map(string)
  default = {}
}
