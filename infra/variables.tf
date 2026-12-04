variable "project" {
  description = "Name prefix for all resources."
  type        = string
  default     = "zt-agent"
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
  type    = string
  default = "db.t4g.small"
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
  type    = bool
  default = true
}

# ----------------------------------------------------------------- LLM endpoints (non-secret)
variable "frontier_model" {
  description = "OpenRouter model slug."
  type        = string
  default     = "anthropic/claude-sonnet-5.5"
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
  type    = number
  default = 30
}

variable "tags" {
  type    = map(string)
  default = {}
}
