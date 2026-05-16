variable "cluster_name" {
  description = "Existing EKS cluster name to attach this post-cluster stack to."
  type        = string
}

variable "project_name" {
  description = "Short project name used in resource names and labels."
  type        = string
  default     = "platform"
}

variable "environment" {
  description = "Environment name used in resource names and labels."
  type        = string
  default     = "dev"
}

variable "aws_region" {
  description = "AWS region where the EKS cluster and triage resources exist."
  type        = string
  default     = "us-east-1"
}

variable "oidc_provider_arn" {
  description = "Optional existing IAM OIDC provider ARN for the EKS cluster. When null, it is derived from the cluster issuer."
  type        = string
  default     = null
}

variable "audit_log_group_arn" {
  description = "Optional EKS control plane CloudWatch log group ARN. When null, uses /aws/eks/<cluster_name>/cluster."
  type        = string
  default     = null
}

variable "evidence_bucket_name" {
  description = "Optional globally unique S3 bucket name for evidence, findings, results, and dedupe state."
  type        = string
  default     = null
}

variable "evidence_retention_days" {
  description = "Number of days to retain evidence objects in S3."
  type        = number
  default     = 180
}

variable "evidence_prefix" {
  description = "S3 prefix for sanitized evidence packets."
  type        = string
  default     = "evidence"
}

variable "prowler_findings_prefix" {
  description = "S3 prefix for Prowler posture findings."
  type        = string
  default     = "prowler"
}

variable "evidence_queue_visibility_seconds" {
  description = "SQS visibility timeout for AI analysis messages."
  type        = number
  default     = 180
}

variable "evidence_queue_retention_seconds" {
  description = "SQS message retention period."
  type        = number
  default     = 345600
}

variable "evidence_queue_receive_wait_seconds" {
  description = "SQS long-poll wait time."
  type        = number
  default     = 10
}

variable "falco_namespace" {
  description = "Namespace for Falco."
  type        = string
  default     = "falco"
}

variable "security_namespace" {
  description = "Namespace for data-pipeline, agent-harness, and Prowler."
  type        = string
  default     = "security"
}

variable "falco_service_account_name" {
  description = "Kubernetes service account name for Falco."
  type        = string
  default     = "falco"
}

variable "data_pipeline_service_account_name" {
  description = "Kubernetes service account name for the cluster-aware data pipeline."
  type        = string
  default     = "data-pipeline"
}

variable "agent_harness_service_account_name" {
  description = "Kubernetes service account name for the SQS consumer and agent harness."
  type        = string
  default     = "agent-harness"
}

variable "prowler_service_account_name" {
  description = "Kubernetes service account name for Prowler."
  type        = string
  default     = "prowler"
}

variable "prowler_aws_managed_policy_arns" {
  description = "AWS managed policy ARNs to attach to the Prowler IRSA role."
  type        = list(string)
  default     = ["arn:aws:iam::aws:policy/SecurityAudit"]
}

variable "falco_custom_rules" {
  description = "Falco custom rules for high-value Kubernetes audit detections."
  type        = string
  default     = <<-YAML
    - rule: K8s Exec Into Pod
      desc: Detect kubectl exec or API exec into a running pod.
      condition: ka.verb=create and ka.target.resource=pods and ka.target.subresource=exec
      output: Exec into pod by user=%ka.user.name pod=%ka.target.name namespace=%ka.target.namespace verb=%ka.verb
      priority: CRITICAL
      source: k8s_audit
      tags: [k8s, exec, triage]

    - rule: K8s Cluster Admin Binding Changed
      desc: Detect creation or update of cluster role bindings.
      condition: ka.target.resource=clusterrolebindings and ka.verb in (create, update, patch)
      output: ClusterRoleBinding changed by user=%ka.user.name binding=%ka.target.name verb=%ka.verb
      priority: CRITICAL
      source: k8s_audit
      tags: [k8s, rbac, triage]

    - rule: K8s Secrets Listed Or Watched
      desc: Detect broad secret list or watch actions.
      condition: ka.target.resource=secrets and ka.verb in (list, watch)
      output: Secrets listed or watched by user=%ka.user.name namespace=%ka.target.namespace verb=%ka.verb
      priority: WARNING
      source: k8s_audit
      tags: [k8s, secrets, triage]

    - rule: K8s NetworkPolicy Deleted
      desc: Detect NetworkPolicy deletion.
      condition: ka.target.resource=networkpolicies and ka.verb=delete
      output: NetworkPolicy deleted by user=%ka.user.name namespace=%ka.target.namespace name=%ka.target.name
      priority: WARNING
      source: k8s_audit
      tags: [k8s, network, triage]
  YAML
}

variable "enable_falco_default_k8s_audit_rules" {
  description = "Load Falco's bundled Kubernetes audit rules. Disabled by default to avoid noisy EKS-managed user findings."
  type        = bool
  default     = false
}

variable "install_falco" {
  description = "Install Falco with Helm."
  type        = bool
  default     = true
}

variable "falco_chart_repository" {
  description = "Falco Helm chart repository."
  type        = string
  default     = "https://falcosecurity.github.io/charts"
}

variable "falco_chart_name" {
  description = "Falco Helm chart name."
  type        = string
  default     = "falco"
}

variable "falco_chart_version" {
  description = "Optional Falco Helm chart version. Leave null for latest available from the repository."
  type        = string
  default     = null
}

variable "falco_helm_values" {
  description = "Extra Falco Helm values. Use this for k8saudit-eks plugin settings and environment-specific chart options."
  type        = any
  default     = {}
}

variable "data_pipeline_service_name" {
  description = "Service name for the cluster-aware data pipeline."
  type        = string
  default     = "data-pipeline"
}

variable "data_pipeline_service_port" {
  description = "Service port for the cluster-aware data pipeline."
  type        = number
  default     = 8080
}

variable "data_pipeline_enrich_path" {
  description = "HTTP path the agent harness calls to enrich a Falco event."
  type        = string
  default     = "/enrich"
}

variable "deploy_data_pipeline" {
  description = "Deploy the data-pipeline app."
  type        = bool
  default     = true
}

variable "data_pipeline_image" {
  description = "Container image for data-pipeline. When null, the stack uses the managed ECR repository and platform_image_tag."
  type        = string
  default     = null
}

variable "data_pipeline_image_pull_policy" {
  description = "Image pull policy for data-pipeline."
  type        = string
  default     = "IfNotPresent"
}

variable "data_pipeline_replicas" {
  description = "Number of data-pipeline replicas."
  type        = number
  default     = 1
}

variable "deploy_agent_harness" {
  description = "Deploy the agent-harness app."
  type        = bool
  default     = true
}

variable "agent_harness_image" {
  description = "Container image for agent-harness. When null, the stack uses the managed ECR repository and platform_image_tag."
  type        = string
  default     = null
}

variable "agent_harness_image_pull_policy" {
  description = "Image pull policy for agent-harness."
  type        = string
  default     = "IfNotPresent"
}

variable "agent_harness_replicas" {
  description = "Number of agent-harness replicas."
  type        = number
  default     = 1
}

variable "platform_image_tag" {
  description = "Default image tag used with the ECR repositories created by this stack."
  type        = string
  default     = "0.1.0"
}

variable "ai_results_prefix" {
  description = "S3 prefix for AI analysis results."
  type        = string
  default     = "ai-results"
}

variable "agent_harness_model_provider" {
  description = "Model provider for agent-harness. Use dry-run for deterministic local output or openai for OpenAI-compatible analysis."
  type        = string
  default     = "dry-run"

  validation {
    condition     = contains(["dry-run", "openai"], var.agent_harness_model_provider)
    error_message = "agent_harness_model_provider must be dry-run or openai."
  }
}

variable "agent_harness_model_name" {
  description = "Model name passed to the AI provider. Required when agent_harness_model_provider is openai."
  type        = string
  default     = null
}

variable "agent_harness_model_api_url" {
  description = "Model API URL used when agent_harness_model_provider is openai."
  type        = string
  default     = "https://api.openai.com/v1/responses"
}

variable "agent_harness_model_secret_name" {
  description = "Existing Kubernetes Secret in the security namespace containing the model API key. Keep null for dry-run mode."
  type        = string
  default     = null
}

variable "agent_harness_model_api_key_secret_key" {
  description = "Secret key inside agent_harness_model_secret_name that contains the model API key."
  type        = string
  default     = "OPENAI_API_KEY"
}

variable "create_agent_harness_network_policy" {
  description = "Create a restrictive egress NetworkPolicy for agent-harness. Leave false until required private endpoint CIDRs are known."
  type        = bool
  default     = false
}

variable "agent_harness_allowed_egress_cidrs" {
  description = "CIDRs agent-harness may reach on TCP/443. Default allows public internet while excluding private RFC1918 ranges."
  type        = list(string)
  default     = ["0.0.0.0/0"]
}

variable "agent_harness_egress_except_cidrs" {
  description = "CIDR exceptions removed from agent-harness egress ipBlocks."
  type        = list(string)
  default     = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
}

variable "agent_harness_trigger_prowler_on_event" {
  description = "Allow agent-harness to trigger an on-demand Prowler job for high and critical events."
  type        = bool
  default     = true
}

variable "slack_webhook_secret_name" {
  description = "Existing Kubernetes Secret in the security namespace with a Slack webhook URL. Leave null to disable Slack notifications."
  type        = string
  default     = null
}

variable "slack_webhook_secret_key" {
  description = "Secret key for the Slack webhook URL."
  type        = string
  default     = "SLACK_WEBHOOK_URL"
}

variable "jira_webhook_secret_name" {
  description = "Existing Kubernetes Secret in the security namespace with a Jira automation webhook URL. Leave null to disable Jira notifications."
  type        = string
  default     = null
}

variable "jira_webhook_secret_key" {
  description = "Secret key for the Jira webhook URL."
  type        = string
  default     = "JIRA_WEBHOOK_URL"
}

variable "enable_prowler_kubernetes_rbac" {
  description = "Create read-only Kubernetes RBAC for the Prowler service account."
  type        = bool
  default     = true
}

variable "enable_prowler_cronjob" {
  description = "Deploy the Prowler CronJob."
  type        = bool
  default     = true
}

variable "prowler_schedule" {
  description = "Cron schedule for Prowler."
  type        = string
  default     = "0 */6 * * *"
}

variable "prowler_image" {
  description = "Container image for Prowler."
  type        = string
  default     = "public.ecr.aws/prowler-cloud/prowler:latest"
}

variable "prowler_image_pull_policy" {
  description = "Image pull policy for Prowler."
  type        = string
  default     = "IfNotPresent"
}

variable "prowler_command" {
  description = "Optional command override for the Prowler CronJob."
  type        = list(string)
  default     = []
}

variable "prowler_args" {
  description = "Optional arguments for the Prowler CronJob. When empty, the module writes json-ocsf output to the evidence bucket."
  type        = list(string)
  default     = []
}

variable "labels" {
  description = "Additional Kubernetes labels for supported resources."
  type        = map(string)
  default     = {}
}

variable "tags" {
  description = "Additional AWS tags."
  type        = map(string)
  default     = {}
}
