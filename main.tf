locals {
  name_prefix = lower(replace("${var.project_name}-${var.environment}", "_", "-"))

  oidc_issuer_url     = data.aws_eks_cluster.this.identity[0].oidc[0].issuer
  oidc_provider_path  = replace(local.oidc_issuer_url, "https://", "")
  oidc_provider_arn   = coalesce(var.oidc_provider_arn, "arn:${data.aws_partition.current.partition}:iam::${data.aws_caller_identity.current.account_id}:oidc-provider/${local.oidc_provider_path}")
  audit_log_group_arn = coalesce(var.audit_log_group_arn, "arn:${data.aws_partition.current.partition}:logs:${var.aws_region}:${data.aws_caller_identity.current.account_id}:log-group:/aws/eks/${var.cluster_name}/cluster")
  data_pipeline_url   = "http://${var.data_pipeline_service_name}.${var.security_namespace}.svc.cluster.local:${var.data_pipeline_service_port}${var.data_pipeline_enrich_path}"

  common_labels = merge(
    var.labels,
    {
      environment = lower(var.environment)
      managed-by  = "terraform"
      project     = lower(replace(var.project_name, "_", "-"))
    }
  )

  data_pipeline_image = coalesce(
    var.data_pipeline_image,
    "${module.aws_foundation.data_pipeline_repository_url}:${var.platform_image_tag}"
  )

  agent_harness_image = coalesce(
    var.agent_harness_image,
    "${module.aws_foundation.agent_harness_repository_url}:${var.platform_image_tag}"
  )
}

module "aws_foundation" {
  source = "./modules/aws-foundation"

  account_id                          = data.aws_caller_identity.current.account_id
  partition                           = data.aws_partition.current.partition
  aws_region                          = var.aws_region
  name_prefix                         = local.name_prefix
  cluster_name                        = var.cluster_name
  oidc_provider_arn                   = local.oidc_provider_arn
  oidc_provider_path                  = local.oidc_provider_path
  audit_log_group_arn                 = local.audit_log_group_arn
  evidence_bucket_name                = var.evidence_bucket_name
  evidence_retention_days             = var.evidence_retention_days
  evidence_queue_visibility_seconds   = var.evidence_queue_visibility_seconds
  evidence_queue_retention_seconds    = var.evidence_queue_retention_seconds
  evidence_queue_receive_wait_seconds = var.evidence_queue_receive_wait_seconds
  falco_namespace                     = var.falco_namespace
  security_namespace                  = var.security_namespace
  falco_service_account_name          = var.falco_service_account_name
  data_pipeline_service_account_name  = var.data_pipeline_service_account_name
  agent_harness_service_account_name  = var.agent_harness_service_account_name
  prowler_service_account_name        = var.prowler_service_account_name
  prowler_aws_managed_policy_arns     = var.prowler_aws_managed_policy_arns
  tags                                = var.tags
}

module "kubernetes_boundaries" {
  source = "./modules/kubernetes-boundaries"

  cluster_name                           = var.cluster_name
  aws_region                             = var.aws_region
  evidence_bucket_name                   = module.aws_foundation.evidence_bucket_name
  evidence_prefix                        = var.evidence_prefix
  prowler_findings_prefix                = var.prowler_findings_prefix
  evidence_queue_url                     = module.aws_foundation.evidence_queue_url
  falco_namespace                        = var.falco_namespace
  security_namespace                     = var.security_namespace
  falco_service_account_name             = var.falco_service_account_name
  data_pipeline_service_account_name     = var.data_pipeline_service_account_name
  agent_harness_service_account_name     = var.agent_harness_service_account_name
  prowler_service_account_name           = var.prowler_service_account_name
  irsa_role_arns                         = module.aws_foundation.irsa_role_arns
  falco_custom_rules                     = var.falco_custom_rules
  enable_falco_default_k8s_audit_rules   = var.enable_falco_default_k8s_audit_rules
  install_falco                          = var.install_falco
  falco_chart_repository                 = var.falco_chart_repository
  falco_chart_name                       = var.falco_chart_name
  falco_chart_version                    = var.falco_chart_version
  falco_helm_values                      = var.falco_helm_values
  data_pipeline_service_name             = var.data_pipeline_service_name
  data_pipeline_service_port             = var.data_pipeline_service_port
  data_pipeline_enrich_path              = var.data_pipeline_enrich_path
  data_pipeline_url                      = local.data_pipeline_url
  deploy_data_pipeline                   = var.deploy_data_pipeline
  data_pipeline_image                    = local.data_pipeline_image
  data_pipeline_image_pull_policy        = var.data_pipeline_image_pull_policy
  data_pipeline_replicas                 = var.data_pipeline_replicas
  deploy_agent_harness                   = var.deploy_agent_harness
  agent_harness_image                    = local.agent_harness_image
  agent_harness_image_pull_policy        = var.agent_harness_image_pull_policy
  agent_harness_replicas                 = var.agent_harness_replicas
  ai_results_prefix                      = var.ai_results_prefix
  agent_harness_model_provider           = var.agent_harness_model_provider
  agent_harness_model_name               = var.agent_harness_model_name
  agent_harness_model_api_url            = var.agent_harness_model_api_url
  agent_harness_model_secret_name        = var.agent_harness_model_secret_name
  agent_harness_model_api_key_secret_key = var.agent_harness_model_api_key_secret_key
  agent_harness_allowed_egress_cidrs     = var.agent_harness_allowed_egress_cidrs
  agent_harness_egress_except_cidrs      = var.agent_harness_egress_except_cidrs
  create_agent_harness_network_policy    = var.create_agent_harness_network_policy
  agent_harness_trigger_prowler_on_event = var.agent_harness_trigger_prowler_on_event
  slack_webhook_secret_name              = var.slack_webhook_secret_name
  slack_webhook_secret_key               = var.slack_webhook_secret_key
  jira_webhook_secret_name               = var.jira_webhook_secret_name
  jira_webhook_secret_key                = var.jira_webhook_secret_key
  enable_prowler_kubernetes_rbac         = var.enable_prowler_kubernetes_rbac
  enable_prowler_cronjob                 = var.enable_prowler_cronjob
  prowler_schedule                       = var.prowler_schedule
  prowler_image                          = var.prowler_image
  prowler_image_pull_policy              = var.prowler_image_pull_policy
  prowler_command                        = var.prowler_command
  prowler_args                           = var.prowler_args
  labels                                 = local.common_labels

  depends_on = [module.aws_foundation]
}
