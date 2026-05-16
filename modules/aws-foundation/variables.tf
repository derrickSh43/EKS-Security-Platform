variable "account_id" {
  description = "AWS account ID."
  type        = string
}

variable "partition" {
  description = "AWS partition."
  type        = string
}

variable "aws_region" {
  description = "AWS region."
  type        = string
}

variable "name_prefix" {
  description = "Prefix used in resource names."
  type        = string
}

variable "cluster_name" {
  description = "EKS cluster name."
  type        = string
}

variable "oidc_provider_arn" {
  description = "IAM OIDC provider ARN for the EKS cluster."
  type        = string
}

variable "oidc_provider_path" {
  description = "OIDC provider host/path without https://."
  type        = string
}

variable "audit_log_group_arn" {
  description = "EKS audit CloudWatch log group ARN."
  type        = string
}

variable "evidence_bucket_name" {
  description = "Optional S3 bucket name."
  type        = string
  default     = null
}

variable "evidence_retention_days" {
  description = "Evidence retention in days."
  type        = number
}

variable "evidence_queue_visibility_seconds" {
  description = "SQS visibility timeout."
  type        = number
}

variable "evidence_queue_retention_seconds" {
  description = "SQS message retention."
  type        = number
}

variable "evidence_queue_receive_wait_seconds" {
  description = "SQS long-poll wait time."
  type        = number
}

variable "falco_namespace" {
  description = "Falco namespace."
  type        = string
}

variable "security_namespace" {
  description = "Security namespace."
  type        = string
}

variable "falco_service_account_name" {
  description = "Falco service account name."
  type        = string
}

variable "data_pipeline_service_account_name" {
  description = "data-pipeline service account name."
  type        = string
}

variable "agent_harness_service_account_name" {
  description = "agent-harness service account name."
  type        = string
}

variable "prowler_service_account_name" {
  description = "Prowler service account name."
  type        = string
}

variable "prowler_aws_managed_policy_arns" {
  description = "AWS managed policy ARNs for Prowler."
  type        = list(string)
}

variable "tags" {
  description = "AWS tags."
  type        = map(string)
  default     = {}
}
