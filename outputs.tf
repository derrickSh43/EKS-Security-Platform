output "evidence_bucket_name" {
  description = "S3 bucket used for evidence, findings, AI responses, and dedupe state."
  value       = module.aws_foundation.evidence_bucket_name
}

output "evidence_queue_url" {
  description = "SQS queue URL for Falcosidekick audit events awaiting agent-harness processing."
  value       = module.aws_foundation.evidence_queue_url
}

output "evidence_queue_arn" {
  description = "SQS queue ARN for Falcosidekick audit events awaiting agent-harness processing."
  value       = module.aws_foundation.evidence_queue_arn
}

output "dead_letter_queue_url" {
  description = "SQS dead-letter queue URL."
  value       = module.aws_foundation.dead_letter_queue_url
}

output "irsa_role_arns" {
  description = "IRSA role ARNs by component."
  value       = module.aws_foundation.irsa_role_arns
}

output "data_pipeline_repository_url" {
  description = "ECR repository URL for the data-pipeline service."
  value       = module.aws_foundation.data_pipeline_repository_url
}

output "agent_harness_repository_url" {
  description = "ECR repository URL for the agent-harness service."
  value       = module.aws_foundation.agent_harness_repository_url
}

output "data_pipeline_image" {
  description = "Default data-pipeline image reference used by the Kubernetes Deployment."
  value       = local.data_pipeline_image
}

output "agent_harness_image" {
  description = "Default agent-harness image reference used by the Kubernetes Deployment."
  value       = local.agent_harness_image
}

output "data_pipeline_url" {
  description = "Internal enrichment URL called by agent-harness."
  value       = local.data_pipeline_url
}

output "service_accounts" {
  description = "Kubernetes service accounts by component."
  value       = module.kubernetes_boundaries.service_accounts
}
