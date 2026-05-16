output "evidence_bucket_name" {
  description = "Evidence S3 bucket name."
  value       = aws_s3_bucket.evidence.bucket
}

output "evidence_bucket_arn" {
  description = "Evidence S3 bucket ARN."
  value       = aws_s3_bucket.evidence.arn
}

output "evidence_queue_url" {
  description = "Evidence SQS queue URL."
  value       = aws_sqs_queue.evidence.url
}

output "evidence_queue_arn" {
  description = "Evidence SQS queue ARN."
  value       = aws_sqs_queue.evidence.arn
}

output "dead_letter_queue_url" {
  description = "Dead-letter queue URL."
  value       = aws_sqs_queue.dead_letter.url
}

output "dead_letter_queue_arn" {
  description = "Dead-letter queue ARN."
  value       = aws_sqs_queue.dead_letter.arn
}

output "irsa_role_arns" {
  description = "IRSA role ARNs by component."
  value       = { for key, role in aws_iam_role.irsa : key => role.arn }
}

output "data_pipeline_repository_url" {
  description = "ECR repository URL for data-pipeline."
  value       = aws_ecr_repository.data_pipeline.repository_url
}

output "agent_harness_repository_url" {
  description = "ECR repository URL for agent-harness."
  value       = aws_ecr_repository.agent_harness.repository_url
}
