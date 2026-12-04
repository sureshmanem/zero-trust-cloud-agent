# =============================================================================
# Zero-Trust CloudOps Agent on AWS ECS Fargate
#
# Two cost profiles (var.cost_profile):
#
#  "poc" (default, ~$5–20/month)          "hardened" (~$140–160/month)
#  ─────────────────────────────          ────────────────────────────────────────
#  tasks in public subnets, public IP,    orchestrator in private app subnets (NAT);
#  NO inbound from the internet (SGs)     MCP in data subnets with NO internet route
#  MCP egress: 443 (ECR/logs) + DB+Vault  MCP egress: VPC endpoints + DB + Vault only
#  RDS db.t4g.micro, or external Neon     RDS db.t4g.small, CMK encryption, PI
#  MCP scaled to 0 outside work hours     MCP always on, flow logs, Container Insights
#
# Invariant in BOTH profiles (the zero-trust core is never traded for cost):
#  * no static secrets: RDS master password is AWS-managed and handed to Vault, then rotated;
#    agents get 5-minute dynamic DB users from Vault;
#  * separate IAM task roles bound to separate Vault policies;
#  * the orchestrator has no SG path to the database and an IAM explicit deny on DB access;
#  * only the orchestrator SG may reach the MCP server; nothing is reachable from the internet.
#
#   orchestrator ──8765 (SG→SG)──► mcp-server ──5432──► PostgreSQL 17
#        │                            │
#        └── 443 ► OpenRouter          └── 8200 ► Vault (AWS IAM auth, per-task role)
# =============================================================================

terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.80"
    }
  }
}

provider "aws" {
  region = var.aws_region
  default_tags {
    tags = merge({ Project = var.project, ManagedBy = "terraform", CostProfile = var.cost_profile }, var.tags)
  }
}

data "aws_availability_zones" "available" {
  state = "available"
}

data "aws_caller_identity" "current" {}

locals {
  azs        = slice(data.aws_availability_zones.available.names, 0, var.az_count)
  name       = var.project
  account_id = data.aws_caller_identity.current.account_id
  mcp_port   = 8765

  hardened = var.cost_profile == "hardened"
  use_rds  = var.external_database_host == ""

  # Profile-dependent sizing (explicit variables win when set).
  db_instance_class  = coalesce(var.db_instance_class, local.hardened ? "db.t4g.small" : "db.t4g.micro")
  mcp_cpu            = local.hardened ? 512 : 256
  mcp_memory         = local.hardened ? 1024 : 512
  log_retention_days = coalesce(var.log_retention_days, local.hardened ? 30 : 7)
  kms_key_arn        = one(aws_kms_key.data[*].arn) # null in the poc profile

  # Network placement.
  mcp_subnets      = local.hardened ? aws_subnet.data[*].id : aws_subnet.public[*].id
  orch_subnets     = local.hardened ? aws_subnet.app[*].id : aws_subnet.public[*].id
  assign_public_ip = !local.hardened

  pg_host = local.use_rds ? one(aws_db_instance.ops[*].address) : var.external_database_host
  pg_port = local.use_rds ? one(aws_db_instance.ops[*].port) : var.external_database_port
}

# ============================================================================ network

resource "aws_vpc" "this" {
  cidr_block           = var.vpc_cidr
  enable_dns_support   = true
  enable_dns_hostnames = true
  tags                 = { Name = "${local.name}-vpc" }
}

resource "aws_subnet" "public" {
  count             = var.az_count
  vpc_id            = aws_vpc.this.id
  cidr_block        = cidrsubnet(var.vpc_cidr, 8, count.index)
  availability_zone = local.azs[count.index]
  tags              = { Name = "${local.name}-public-${local.azs[count.index]}", Tier = "public" }
}

resource "aws_subnet" "app" {
  count             = var.az_count
  vpc_id            = aws_vpc.this.id
  cidr_block        = cidrsubnet(var.vpc_cidr, 8, 10 + count.index)
  availability_zone = local.azs[count.index]
  tags              = { Name = "${local.name}-app-${local.azs[count.index]}", Tier = "app" }
}

resource "aws_subnet" "data" {
  count             = var.az_count
  vpc_id            = aws_vpc.this.id
  cidr_block        = cidrsubnet(var.vpc_cidr, 8, 20 + count.index)
  availability_zone = local.azs[count.index]
  tags              = { Name = "${local.name}-data-${local.azs[count.index]}", Tier = "data" }
}

resource "aws_internet_gateway" "this" {
  vpc_id = aws_vpc.this.id
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.this.id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.this.id
  }
}

resource "aws_route_table_association" "public" {
  count          = var.az_count
  subnet_id      = aws_subnet.public[count.index].id
  route_table_id = aws_route_table.public.id
}

# --- hardened only: NAT for the private app tier (~$37/month) ------------------
resource "aws_eip" "nat" {
  count  = local.hardened ? 1 : 0
  domain = "vpc"
}

resource "aws_nat_gateway" "this" {
  count         = local.hardened ? 1 : 0
  allocation_id = aws_eip.nat[0].id
  subnet_id     = aws_subnet.public[0].id
  depends_on    = [aws_internet_gateway.this]
}

resource "aws_route_table" "app" {
  vpc_id = aws_vpc.this.id
  dynamic "route" {
    for_each = local.hardened ? [1] : []
    content {
      cidr_block     = "0.0.0.0/0"
      nat_gateway_id = aws_nat_gateway.this[0].id
    }
  }
}

resource "aws_route_table_association" "app" {
  count          = var.az_count
  subnet_id      = aws_subnet.app[count.index].id
  route_table_id = aws_route_table.app.id
}

# Data tier: intentionally NO default route — no internet egress at all.
resource "aws_route_table" "data" {
  vpc_id = aws_vpc.this.id
}

resource "aws_route_table_association" "data" {
  count          = var.az_count
  subnet_id      = aws_subnet.data[count.index].id
  route_table_id = aws_route_table.data.id
}

# Lock down the default SG so nothing accidentally uses it.
resource "aws_default_security_group" "default" {
  vpc_id = aws_vpc.this.id
}

# S3 gateway endpoint is free: keep it in both profiles (ECR layers stay off the internet path).
resource "aws_vpc_endpoint" "s3" {
  vpc_id            = aws_vpc.this.id
  service_name      = "com.amazonaws.${var.aws_region}.s3"
  vpc_endpoint_type = "Gateway"
  route_table_ids   = [aws_route_table.public.id, aws_route_table.app.id, aws_route_table.data.id]
}

# --- hardened only: interface endpoints so the MCP task needs no internet (~$58/month)
resource "aws_vpc_endpoint" "interface" {
  for_each            = local.hardened ? toset(["ecr.api", "ecr.dkr", "logs", "sts"]) : toset([])
  vpc_id              = aws_vpc.this.id
  service_name        = "com.amazonaws.${var.aws_region}.${each.value}"
  vpc_endpoint_type   = "Interface"
  subnet_ids          = aws_subnet.data[*].id
  security_group_ids  = [aws_security_group.vpce.id]
  private_dns_enabled = true
}

# --- hardened only: VPC flow logs ----------------------------------------------
resource "aws_flow_log" "vpc" {
  count                = local.hardened ? 1 : 0
  vpc_id               = aws_vpc.this.id
  traffic_type         = "ALL"
  log_destination_type = "cloud-watch-logs"
  log_destination      = aws_cloudwatch_log_group.flow[0].arn
  iam_role_arn         = aws_iam_role.flow_logs[0].arn
}

# ============================================================================ security groups

resource "aws_security_group" "orchestrator" {
  name        = "${local.name}-orchestrator"
  description = "LLM orchestrator: no ingress; egress to MCP, Vault, HTTPS (OpenRouter)"
  vpc_id      = aws_vpc.this.id
}

resource "aws_security_group" "mcp" {
  name        = "${local.name}-mcp"
  description = "MCP tool server: ingress only from orchestrator; egress to DB, Vault, AWS APIs"
  vpc_id      = aws_vpc.this.id
}

resource "aws_security_group" "rds" {
  name        = "${local.name}-rds"
  description = "PostgreSQL: ingress only from MCP server and Vault"
  vpc_id      = aws_vpc.this.id
}

resource "aws_security_group" "vpce" {
  name        = "${local.name}-vpce"
  description = "Interface VPC endpoints (hardened profile)"
  vpc_id      = aws_vpc.this.id
}

# --- orchestrator egress
resource "aws_vpc_security_group_egress_rule" "orch_to_mcp" {
  security_group_id            = aws_security_group.orchestrator.id
  referenced_security_group_id = aws_security_group.mcp.id
  ip_protocol                  = "tcp"
  from_port                    = local.mcp_port
  to_port                      = local.mcp_port
  description                  = "MCP Streamable HTTP"
}

resource "aws_vpc_security_group_egress_rule" "orch_https" {
  security_group_id = aws_security_group.orchestrator.id
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
  description       = "OpenRouter + AWS APIs (FQDN-filter with Network Firewall in prod)"
}

resource "aws_vpc_security_group_egress_rule" "orch_vault" {
  for_each          = toset(var.vault_cidrs)
  security_group_id = aws_security_group.orchestrator.id
  cidr_ipv4         = each.value
  ip_protocol       = "tcp"
  from_port         = 8200
  to_port           = 8200
  description       = "Vault API"
}

# --- MCP ingress/egress
resource "aws_vpc_security_group_ingress_rule" "mcp_from_orch" {
  security_group_id            = aws_security_group.mcp.id
  referenced_security_group_id = aws_security_group.orchestrator.id
  ip_protocol                  = "tcp"
  from_port                    = local.mcp_port
  to_port                      = local.mcp_port
  description                  = "Only the orchestrator may call MCP tools"
}

resource "aws_vpc_security_group_egress_rule" "mcp_to_rds" {
  count                        = local.use_rds ? 1 : 0
  security_group_id            = aws_security_group.mcp.id
  referenced_security_group_id = aws_security_group.rds.id
  ip_protocol                  = "tcp"
  from_port                    = 5432
  to_port                      = 5432
  description                  = "PostgreSQL (RDS)"
}

resource "aws_vpc_security_group_egress_rule" "mcp_to_external_db" {
  count             = local.use_rds ? 0 : 1
  security_group_id = aws_security_group.mcp.id
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = var.external_database_port
  to_port           = var.external_database_port
  description       = "External PostgreSQL (e.g. Neon) over TLS"
}

resource "aws_vpc_security_group_egress_rule" "mcp_vault" {
  for_each          = toset(var.vault_cidrs)
  security_group_id = aws_security_group.mcp.id
  cidr_ipv4         = each.value
  ip_protocol       = "tcp"
  from_port         = 8200
  to_port           = 8200
  description       = "Vault API"
}

resource "aws_vpc_security_group_egress_rule" "mcp_vpce" {
  count                        = local.hardened ? 1 : 0
  security_group_id            = aws_security_group.mcp.id
  referenced_security_group_id = aws_security_group.vpce.id
  ip_protocol                  = "tcp"
  from_port                    = 443
  to_port                      = 443
  description                  = "ECR / CloudWatch Logs / STS via interface endpoints"
}

resource "aws_vpc_security_group_egress_rule" "mcp_s3" {
  security_group_id = aws_security_group.mcp.id
  prefix_list_id    = aws_vpc_endpoint.s3.prefix_list_id
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
  description       = "ECR image layers (S3 gateway endpoint)"
}

resource "aws_vpc_security_group_egress_rule" "mcp_aws_apis" {
  count             = local.hardened ? 0 : 1
  security_group_id = aws_security_group.mcp.id
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
  description       = "POC profile: ECR / CloudWatch Logs / STS public endpoints (no VPC endpoints)"
}

# --- RDS ingress
resource "aws_vpc_security_group_ingress_rule" "rds_from_mcp" {
  count                        = local.use_rds ? 1 : 0
  security_group_id            = aws_security_group.rds.id
  referenced_security_group_id = aws_security_group.mcp.id
  ip_protocol                  = "tcp"
  from_port                    = 5432
  to_port                      = 5432
  description                  = "MCP server (dynamic Vault users)"
}

resource "aws_vpc_security_group_ingress_rule" "rds_from_vault" {
  for_each          = local.use_rds ? toset(var.vault_cidrs) : toset([])
  security_group_id = aws_security_group.rds.id
  cidr_ipv4         = each.value
  ip_protocol       = "tcp"
  from_port         = 5432
  to_port           = 5432
  description       = "Vault database secrets engine (creates/drops users)"
}

resource "aws_vpc_security_group_ingress_rule" "vpce_https" {
  count             = local.hardened ? 1 : 0
  security_group_id = aws_security_group.vpce.id
  cidr_ipv4         = var.vpc_cidr
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
}

# ============================================================================ PostgreSQL 17 (RDS)
# Skipped entirely when var.external_database_host is set (e.g. Neon free tier).

resource "aws_db_subnet_group" "this" {
  count      = local.use_rds ? 1 : 0
  name       = "${local.name}-db"
  subnet_ids = aws_subnet.data[*].id
}

resource "aws_db_parameter_group" "pg17" {
  count  = local.use_rds ? 1 : 0
  name   = "${local.name}-pg17"
  family = "postgres17"

  parameter {
    name  = "rds.force_ssl"
    value = "1"
  }
  parameter {
    name  = "log_connections"
    value = "1"
  }
  parameter {
    name  = "log_disconnections"
    value = "1"
  }
}

# hardened only: customer-managed key (~$1/month). POC uses AWS-managed keys (free).
resource "aws_kms_key" "data" {
  count               = local.hardened ? 1 : 0
  description         = "${local.name} data-at-rest key (RDS, logs)"
  enable_key_rotation = true
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "AccountAdmin"
        Effect    = "Allow"
        Principal = { AWS = "arn:aws:iam::${local.account_id}:root" }
        Action    = "kms:*"
        Resource  = "*"
      },
      {
        Sid       = "CloudWatchLogs"
        Effect    = "Allow"
        Principal = { Service = "logs.${var.aws_region}.amazonaws.com" }
        Action    = ["kms:Encrypt*", "kms:Decrypt*", "kms:ReEncrypt*", "kms:GenerateDataKey*", "kms:Describe*"]
        Resource  = "*"
      }
    ]
  })
}

resource "aws_db_instance" "ops" {
  count                               = local.use_rds ? 1 : 0
  identifier                          = "${local.name}-ops"
  engine                              = "postgres"
  engine_version                      = "17"
  instance_class                      = local.db_instance_class
  allocated_storage                   = var.db_allocated_storage_gb
  storage_type                        = "gp3"
  storage_encrypted                   = true
  kms_key_id                          = local.kms_key_arn
  db_name                             = var.db_name
  username                            = "vault_admin"
  manage_master_user_password         = true # AWS-managed secret; handed to Vault, then rotate-root
  db_subnet_group_name                = aws_db_subnet_group.this[0].name
  vpc_security_group_ids              = [aws_security_group.rds.id]
  parameter_group_name                = aws_db_parameter_group.pg17[0].name
  publicly_accessible                 = false
  multi_az                            = false
  backup_retention_period             = local.hardened ? 7 : 1
  deletion_protection                 = var.deletion_protection
  skip_final_snapshot                 = !var.deletion_protection
  final_snapshot_identifier           = var.deletion_protection ? "${local.name}-ops-final" : null
  iam_database_authentication_enabled = true
  performance_insights_enabled        = local.hardened
  performance_insights_kms_key_id     = local.hardened ? local.kms_key_arn : null
  auto_minor_version_upgrade          = true
  copy_tags_to_snapshot               = true
}

# ============================================================================ ECR

resource "aws_ecr_repository" "repo" {
  for_each             = toset(["zt-mcp-server", "zt-orchestrator"])
  name                 = "${local.name}/${each.value}"
  image_tag_mutability = "IMMUTABLE"
  force_delete         = !local.hardened # POC: `terraform destroy` between demos
  image_scanning_configuration {
    scan_on_push = true
  }
}

resource "aws_ecr_lifecycle_policy" "repo" {
  for_each   = aws_ecr_repository.repo
  repository = each.value.name
  policy = jsonencode({
    rules = [{
      rulePriority = 1
      description  = "keep the last 5 images"
      selection    = { tagStatus = "any", countType = "imageCountMoreThan", countNumber = 5 }
      action       = { type = "expire" }
    }]
  })
}

# ============================================================================ IAM (separate roles per task)

data "aws_iam_policy_document" "ecs_tasks_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ecs-tasks.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }
}

# --- execution roles (pull image, write logs) — one per task, scoped to its own repo/log group
resource "aws_iam_role" "exec" {
  for_each           = toset(["mcp", "orchestrator"])
  name               = "${local.name}-${each.value}-exec"
  assume_role_policy = data.aws_iam_policy_document.ecs_tasks_assume.json
}

resource "aws_iam_role_policy" "exec" {
  for_each = {
    mcp          = { repo = aws_ecr_repository.repo["zt-mcp-server"].arn, logs = aws_cloudwatch_log_group.task["mcp"].arn }
    orchestrator = { repo = aws_ecr_repository.repo["zt-orchestrator"].arn, logs = aws_cloudwatch_log_group.task["orchestrator"].arn }
  }
  name = "least-privilege-exec"
  role = aws_iam_role.exec[each.key].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = ["ecr:GetAuthorizationToken"], Resource = "*" },
      { Effect = "Allow", Action = ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer", "ecr:BatchCheckLayerAvailability"], Resource = each.value.repo },
      { Effect = "Allow", Action = ["logs:CreateLogStream", "logs:PutLogEvents"], Resource = "${each.value.logs}:*" },
    ]
  })
}

# --- task roles: the workload identities Vault's AWS auth method binds to.
# Vault IAM auth only needs a signed sts:GetCallerIdentity (no IAM permission required),
# so these roles carry NO AWS permissions besides ECS Exec for the operator CLI.
resource "aws_iam_role" "task_mcp" {
  name               = "${local.name}-mcp-task"
  assume_role_policy = data.aws_iam_policy_document.ecs_tasks_assume.json
}

resource "aws_iam_role" "task_orchestrator" {
  name               = "${local.name}-orchestrator-task"
  assume_role_policy = data.aws_iam_policy_document.ecs_tasks_assume.json
}

resource "aws_iam_role_policy" "orchestrator_exec_cmd" {
  name = "ecs-exec-for-hitl-cli"
  role = aws_iam_role.task_orchestrator.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Action = [
        "ssmmessages:CreateControlChannel", "ssmmessages:CreateDataChannel",
        "ssmmessages:OpenControlChannel", "ssmmessages:OpenDataChannel",
      ]
      Resource = "*"
    }]
  })
}

# Explicit deny: the orchestrator must never obtain database credentials through AWS either.
resource "aws_iam_role_policy" "orchestrator_deny_db" {
  name = "deny-database-access"
  role = aws_iam_role.task_orchestrator.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Deny"
      Action   = ["rds-db:connect", "secretsmanager:GetSecretValue", "rds:*"]
      Resource = "*"
    }]
  })
}

resource "aws_iam_role" "flow_logs" {
  count = local.hardened ? 1 : 0
  name  = "${local.name}-flow-logs"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "vpc-flow-logs.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "flow_logs" {
  count = local.hardened ? 1 : 0
  name  = "write-flow-logs"
  role  = aws_iam_role.flow_logs[0].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["logs:CreateLogStream", "logs:PutLogEvents", "logs:DescribeLogStreams"]
      Resource = "${aws_cloudwatch_log_group.flow[0].arn}:*"
    }]
  })
}

# ============================================================================ logs

resource "aws_cloudwatch_log_group" "task" {
  for_each          = toset(["mcp", "orchestrator"])
  name              = "/ecs/${local.name}/${each.value}"
  retention_in_days = local.log_retention_days
  kms_key_id        = local.kms_key_arn
}

resource "aws_cloudwatch_log_group" "flow" {
  count             = local.hardened ? 1 : 0
  name              = "/vpc/${local.name}/flow"
  retention_in_days = local.log_retention_days
  kms_key_id        = local.kms_key_arn
}

# ============================================================================ ECS

resource "aws_ecs_cluster" "this" {
  name = "${local.name}-cluster"
  setting {
    name  = "containerInsights"
    value = local.hardened ? "enabled" : "disabled"
  }
}

resource "aws_service_discovery_private_dns_namespace" "this" {
  name = "agent.internal"
  vpc  = aws_vpc.this.id
}

resource "aws_service_discovery_service" "mcp" {
  name = "mcp"
  dns_config {
    namespace_id = aws_service_discovery_private_dns_namespace.this.id
    dns_records {
      type = "A"
      ttl  = 10
    }
    routing_policy = "MULTIVALUE"
  }
}

locals {
  common_container = {
    essential              = true
    readonlyRootFilesystem = true
    privileged             = false
    linuxParameters        = { initProcessEnabled = true, capabilities = { drop = ["ALL"] } }
  }
  vault_env = concat(
    [{ name = "VAULT_ADDR", value = var.vault_addr }],
    var.vault_namespace == "" ? [] : [{ name = "VAULT_NAMESPACE", value = var.vault_namespace }],
  )
}

resource "aws_ecs_task_definition" "mcp" {
  family                   = "${local.name}-mcp-server"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = local.mcp_cpu
  memory                   = local.mcp_memory
  execution_role_arn       = aws_iam_role.exec["mcp"].arn
  task_role_arn            = aws_iam_role.task_mcp.arn
  runtime_platform {
    operating_system_family = "LINUX"
    cpu_architecture        = var.cpu_architecture
  }
  volume {
    name = "tmp"
  }

  container_definitions = jsonencode([merge(local.common_container, {
    name         = "mcp-server"
    image        = "${aws_ecr_repository.repo["zt-mcp-server"].repository_url}:${var.mcp_image_tag}"
    user         = "10001"
    portMappings = [{ containerPort = local.mcp_port, protocol = "tcp" }]
    mountPoints  = [{ sourceVolume = "tmp", containerPath = "/tmp" }]
    environment = concat(local.vault_env, [
      { name = "VAULT_AUTH_METHOD", value = "aws" },
      { name = "VAULT_AWS_ROLE", value = "mcp-server" },
      { name = "VAULT_AWS_REGION", value = var.aws_region },
      { name = "VAULT_DB_ROLE", value = "agent-readonly" },
      { name = "PG_HOST", value = local.pg_host },
      { name = "PG_PORT", value = tostring(local.pg_port) },
      { name = "PG_DATABASE", value = var.db_name },
      { name = "PG_SSLMODE", value = "require" },
    ])
    healthCheck = {
      command     = ["CMD-SHELL", "python -c \"import socket; socket.create_connection(('127.0.0.1', ${local.mcp_port}), 2)\""]
      interval    = 30
      timeout     = 5
      retries     = 3
      startPeriod = 10
    }
    logConfiguration = {
      logDriver = "awslogs"
      options = {
        awslogs-group         = aws_cloudwatch_log_group.task["mcp"].name
        awslogs-region        = var.aws_region
        awslogs-stream-prefix = "mcp"
      }
    }
  })])
}

resource "aws_ecs_task_definition" "orchestrator" {
  family                   = "${local.name}-orchestrator"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = 512
  memory                   = 1024
  execution_role_arn       = aws_iam_role.exec["orchestrator"].arn
  task_role_arn            = aws_iam_role.task_orchestrator.arn
  runtime_platform {
    operating_system_family = "LINUX"
    cpu_architecture        = var.cpu_architecture
  }
  volume {
    name = "state"
  }
  volume {
    name = "tmp"
  }

  container_definitions = jsonencode([merge(local.common_container, {
    # ECS Exec (needed for the interactive HITL prompt) is incompatible with a read-only
    # root FS. The MCP task, which can reach the database, keeps it and has no exec.
    readonlyRootFilesystem = false
    name                   = "orchestrator"
    # Interactive HITL CLI: started on demand and entered via `aws ecs execute-command`.
    # Billed only while a session runs (the task stops itself after an hour).
    image      = "${aws_ecr_repository.repo["zt-orchestrator"].repository_url}:${var.orchestrator_image_tag}"
    user       = "10001"
    entryPoint = ["sleep"]
    command    = ["3600"]
    mountPoints = [
      { sourceVolume = "state", containerPath = "/app/.state" },
      { sourceVolume = "tmp", containerPath = "/tmp" },
    ]
    environment = concat(local.vault_env, [
      { name = "ORCH_VAULT_AUTH_METHOD", value = "aws" },
      { name = "ORCH_VAULT_AWS_ROLE", value = "orchestrator" },
      { name = "VAULT_AWS_REGION", value = var.aws_region },
      { name = "MCP_TRANSPORT", value = "http" },
      { name = "MCP_HTTP_URL", value = "http://mcp.agent.internal:${local.mcp_port}/mcp" },
      { name = "OPENROUTER_BASE_URL", value = "https://openrouter.ai/api/v1" },
      { name = "FRONTIER_MODEL", value = var.frontier_model },
      { name = "PLANNER_BACKEND", value = var.planner_backend },
      { name = "MAX_TOOL_CALLS", value = tostring(var.max_tool_calls) },
      { name = "LMSTUDIO_BASE_URL", value = var.edge_llm_base_url },
      { name = "REQUIRE_LOCAL_SCRUB", value = tostring(var.require_local_scrub) },
      { name = "CHECKPOINT_BACKEND", value = "sqlite" },
      { name = "CHECKPOINT_SQLITE_PATH", value = "/app/.state/checkpoints.sqlite" },
      { name = "TRACING_ENABLED", value = "false" },
    ])
    logConfiguration = {
      logDriver = "awslogs"
      options = {
        awslogs-group         = aws_cloudwatch_log_group.task["orchestrator"].name
        awslogs-region        = var.aws_region
        awslogs-stream-prefix = "orchestrator"
      }
    }
  })])
}

resource "aws_ecs_service" "mcp" {
  name                   = "${local.name}-mcp-server"
  cluster                = aws_ecs_cluster.this.id
  task_definition        = aws_ecs_task_definition.mcp.arn
  desired_count          = 1
  launch_type            = "FARGATE"
  enable_execute_command = false # no shell into the component that can reach the DB
  propagate_tags         = "SERVICE"

  network_configuration {
    subnets          = local.mcp_subnets
    security_groups  = [aws_security_group.mcp.id]
    assign_public_ip = local.assign_public_ip
  }

  service_registries {
    registry_arn = aws_service_discovery_service.mcp.arn
  }

  deployment_circuit_breaker {
    enable   = true
    rollback = true
  }

  lifecycle {
    ignore_changes = [desired_count] # managed by the business-hours schedule below
  }
}

# --- Business-hours schedule: scale the always-on MCP task to 0 nights & weekends.
resource "aws_appautoscaling_target" "mcp" {
  count              = var.mcp_business_hours_only ? 1 : 0
  service_namespace  = "ecs"
  resource_id        = "service/${aws_ecs_cluster.this.name}/${aws_ecs_service.mcp.name}"
  scalable_dimension = "ecs:service:DesiredCount"
  min_capacity       = 0
  max_capacity       = 1
}

resource "aws_appautoscaling_scheduled_action" "mcp_up" {
  count              = var.mcp_business_hours_only ? 1 : 0
  name               = "${local.name}-mcp-business-hours-start"
  service_namespace  = aws_appautoscaling_target.mcp[0].service_namespace
  resource_id        = aws_appautoscaling_target.mcp[0].resource_id
  scalable_dimension = aws_appautoscaling_target.mcp[0].scalable_dimension
  schedule           = var.business_hours_start_cron
  timezone           = var.business_hours_timezone
  scalable_target_action {
    min_capacity = 1
    max_capacity = 1
  }
}

resource "aws_appautoscaling_scheduled_action" "mcp_down" {
  count              = var.mcp_business_hours_only ? 1 : 0
  name               = "${local.name}-mcp-business-hours-stop"
  service_namespace  = aws_appautoscaling_target.mcp[0].service_namespace
  resource_id        = aws_appautoscaling_target.mcp[0].resource_id
  scalable_dimension = aws_appautoscaling_target.mcp[0].scalable_dimension
  schedule           = var.business_hours_stop_cron
  timezone           = var.business_hours_timezone
  scalable_target_action {
    min_capacity = 0
    max_capacity = 0
  }
}

# ============================================================================ outputs

output "cost_profile" {
  value = var.cost_profile
}

output "ecr_repositories" {
  value = { for k, r in aws_ecr_repository.repo : k => r.repository_url }
}

output "database_endpoint" {
  value = local.pg_host
}

output "rds_master_secret_arn" {
  description = "Read ONCE by the Vault operator to configure the DB engine, then `rotate-root`."
  value       = try(aws_db_instance.ops[0].master_user_secret[0].secret_arn, null)
}

output "vault_aws_auth_bindings" {
  description = "Run against Vault to bind each workload identity to its own policy."
  value       = <<-EOT
    vault auth enable aws
    vault write auth/aws/role/mcp-server auth_type=iam \
      bound_iam_principal_arn=${aws_iam_role.task_mcp.arn} \
      token_policies=mcp-server token_ttl=10m token_max_ttl=30m
    vault write auth/aws/role/orchestrator auth_type=iam \
      bound_iam_principal_arn=${aws_iam_role.task_orchestrator.arn} \
      token_policies=orchestrator token_ttl=10m token_max_ttl=30m
  EOT
}

output "run_hitl_cli" {
  description = "Start an orchestrator task and attach to the interactive HITL CLI."
  value       = <<-EOT
    TASK=$(aws ecs run-task --cluster ${aws_ecs_cluster.this.name} \
      --task-definition ${aws_ecs_task_definition.orchestrator.family} --launch-type FARGATE \
      --enable-execute-command \
      --network-configuration 'awsvpcConfiguration={subnets=[${join(",", local.orch_subnets)}],securityGroups=[${aws_security_group.orchestrator.id}],assignPublicIp=${local.assign_public_ip ? "ENABLED" : "DISABLED"}}' \
      --query 'tasks[0].taskArn' --output text)
    aws ecs wait tasks-running --cluster ${aws_ecs_cluster.this.name} --tasks $TASK
    aws ecs execute-command --cluster ${aws_ecs_cluster.this.name} --task $TASK \
      --container orchestrator --interactive --command "python -m orchestrator.cli"
  EOT
}
