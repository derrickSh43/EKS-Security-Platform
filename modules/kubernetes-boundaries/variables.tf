variable "cluster_name" {
  description = "EKS cluster name."
  type        = string
}

variable "aws_region" {
  description = "AWS region."
  type        = string
}

variable "evidence_bucket_name" {
  description = "Evidence bucket name."
  type        = string
}

variable "evidence_prefix" {
  description = "Evidence packet S3 prefix."
  type        = string
}

variable "prowler_findings_prefix" {
  description = "Prowler findings S3 prefix."
  type        = string
}

variable "evidence_queue_url" {
  description = "Evidence SQS queue URL."
  type        = string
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

variable "irsa_role_arns" {
  description = "IRSA role ARNs by component."
  type = object({
    falco         = string
    data_pipeline = string
    agent_harness = string
    prowler       = string
  })
}

variable "falco_custom_rules" {
  description = "Falco custom rules YAML."
  type        = string
}

variable "enable_falco_default_k8s_audit_rules" {
  description = "Load Falco's bundled Kubernetes audit rules."
  type        = bool
}

variable "install_falco" {
  description = "Install Falco with Helm."
  type        = bool
}

variable "falco_chart_repository" {
  description = "Falco chart repository."
  type        = string
}

variable "falco_chart_name" {
  description = "Falco chart name."
  type        = string
}

variable "falco_chart_version" {
  description = "Optional Falco chart version."
  type        = string
  default     = null
}

variable "falco_helm_values" {
  description = "Extra Falco Helm values."
  type        = any
  default     = {}
}

variable "data_pipeline_service_name" {
  description = "data-pipeline service name."
  type        = string
}

variable "data_pipeline_service_port" {
  description = "data-pipeline service port."
  type        = number
}

variable "data_pipeline_enrich_path" {
  description = "data-pipeline enrich path."
  type        = string
}

variable "data_pipeline_url" {
  description = "Internal data-pipeline enrichment URL."
  type        = string
}

variable "deploy_data_pipeline" {
  description = "Deploy data-pipeline."
  type        = bool
}

variable "data_pipeline_image" {
  description = "data-pipeline image."
  type        = string
}

variable "data_pipeline_image_pull_policy" {
  description = "data-pipeline image pull policy."
  type        = string
}

variable "data_pipeline_replicas" {
  description = "data-pipeline replicas."
  type        = number
}

variable "deploy_agent_harness" {
  description = "Deploy agent-harness."
  type        = bool
}

variable "agent_harness_image" {
  description = "agent-harness image."
  type        = string
}

variable "agent_harness_image_pull_policy" {
  description = "agent-harness image pull policy."
  type        = string
}

variable "agent_harness_replicas" {
  description = "agent-harness replicas."
  type        = number
}

variable "ai_results_prefix" {
  description = "AI result S3 prefix."
  type        = string
}

variable "agent_harness_model_provider" {
  description = "Model provider for agent-harness."
  type        = string
}

variable "agent_harness_model_name" {
  description = "Model name for agent-harness."
  type        = string
  default     = null
}

variable "agent_harness_model_api_url" {
  description = "Model API URL for agent-harness."
  type        = string
}

variable "agent_harness_model_secret_name" {
  description = "Kubernetes Secret containing model API key."
  type        = string
  default     = null
}

variable "agent_harness_model_api_key_secret_key" {
  description = "Secret key containing the model API key."
  type        = string
}

variable "agent_harness_allowed_egress_cidrs" {
  description = "Allowed agent-harness egress CIDRs."
  type        = list(string)
}

variable "agent_harness_egress_except_cidrs" {
  description = "agent-harness egress CIDR exceptions."
  type        = list(string)
}

variable "create_agent_harness_network_policy" {
  description = "Create agent-harness network policy."
  type        = bool
}

variable "agent_harness_trigger_prowler_on_event" {
  description = "Trigger Prowler on high and critical events."
  type        = bool
}

variable "slack_webhook_secret_name" {
  description = "Slack webhook secret name."
  type        = string
  default     = null
}

variable "slack_webhook_secret_key" {
  description = "Slack webhook secret key."
  type        = string
}

variable "jira_webhook_secret_name" {
  description = "Jira webhook secret name."
  type        = string
  default     = null
}

variable "jira_webhook_secret_key" {
  description = "Jira webhook secret key."
  type        = string
}

variable "enable_prowler_kubernetes_rbac" {
  description = "Create Prowler Kubernetes RBAC."
  type        = bool
}

variable "enable_prowler_cronjob" {
  description = "Deploy Prowler CronJob."
  type        = bool
}

variable "prowler_schedule" {
  description = "Prowler schedule."
  type        = string
}

variable "prowler_image" {
  description = "Prowler image."
  type        = string
}

variable "prowler_image_pull_policy" {
  description = "Prowler image pull policy."
  type        = string
}

variable "prowler_command" {
  description = "Prowler command."
  type        = list(string)
}

variable "prowler_args" {
  description = "Prowler arguments."
  type        = list(string)
}

variable "labels" {
  description = "Kubernetes labels."
  type        = map(string)
  default     = {}
}
