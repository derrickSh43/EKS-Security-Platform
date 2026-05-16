output "service_accounts" {
  description = "Service accounts by component."
  value = {
    falco         = "${kubernetes_namespace_v1.falco.metadata[0].name}/${kubernetes_service_account_v1.falco.metadata[0].name}"
    data_pipeline = "${kubernetes_namespace_v1.security.metadata[0].name}/${kubernetes_service_account_v1.data_pipeline.metadata[0].name}"
    agent_harness = "${kubernetes_namespace_v1.security.metadata[0].name}/${kubernetes_service_account_v1.agent_harness.metadata[0].name}"
    prowler       = "${kubernetes_namespace_v1.security.metadata[0].name}/${kubernetes_service_account_v1.prowler.metadata[0].name}"
  }
}

output "falco_namespace" {
  description = "Falco namespace."
  value       = kubernetes_namespace_v1.falco.metadata[0].name
}

output "security_namespace" {
  description = "Security namespace."
  value       = kubernetes_namespace_v1.security.metadata[0].name
}
