locals {
  common_labels = merge(
    {
      "app.kubernetes.io/part-of"    = "eks-security-platform"
      "app.kubernetes.io/managed-by" = "terraform"
    },
    var.labels
  )

  data_pipeline_labels = merge(local.common_labels, {
    "app.kubernetes.io/name" = "data-pipeline"
  })

  agent_harness_labels = merge(local.common_labels, {
    "app.kubernetes.io/name" = "agent-harness"
  })

  prowler_labels = merge(local.common_labels, {
    "app.kubernetes.io/name" = "prowler"
  })

  prowler_command = length(var.prowler_command) > 0 ? var.prowler_command : ["/bin/sh", "-c"]
  prowler_script  = <<-SCRIPT
    set -eu

    OUTPUT_DIR="/tmp/prowler-output"
    PROWLER_NAMESPACE="$${PROWLER_NAMESPACE:-}"
    PROWLER_SCAN_ID="$${PROWLER_SCAN_ID:-$(date -u +%Y%m%dT%H%M%SZ)}"

    rm -rf "$OUTPUT_DIR"
    mkdir -p "$OUTPUT_DIR"

    if [ -n "$PROWLER_NAMESPACE" ]; then
      set -- --namespace "$PROWLER_NAMESPACE"
    else
      set --
    fi

    prowler kubernetes "$@" -M json-ocsf -o "$OUTPUT_DIR"

    python - <<'PY'
    import datetime
    import os
    import pathlib

    import boto3

    bucket = os.environ["EVIDENCE_BUCKET"]
    prefix = os.environ.get("PROWLER_FINDINGS_PREFIX", "prowler").strip("/")
    scan_id = os.environ.get("PROWLER_SCAN_ID") or datetime.datetime.utcnow().strftime("%Y%m%dT%H%M%SZ")
    base = pathlib.Path("/tmp/prowler-output")
    s3 = boto3.client("s3")
    uploaded = 0

    for path in base.rglob("*.json"):
        rel = path.relative_to(base).as_posix()
        key = "/".join(part for part in [prefix, scan_id, rel] if part)
        s3.upload_file(str(path), bucket, key)
        uploaded += 1

    print(f"uploaded {uploaded} prowler report file(s) to s3://{bucket}/{prefix}/{scan_id}")
    PY
  SCRIPT
  prowler_args    = length(var.prowler_args) > 0 ? var.prowler_args : [local.prowler_script]
  falco_rule_refs = var.enable_falco_default_k8s_audit_rules ? ["k8saudit-rules:0"] : []

  falco_values = {
    serviceAccount = {
      create = false
      name   = var.falco_service_account_name
      annotations = {
        "eks.amazonaws.com/role-arn" = var.irsa_role_arns.falco
      }
    }
    driver = {
      enabled = false
    }
    collectors = {
      enabled = false
      containerEngine = {
        enabled = false
      }
      kubernetes = {
        enabled = false
      }
    }
    falco = {
      config_files     = []
      plugins_hostinfo = false
      rules_files = concat(
        var.enable_falco_default_k8s_audit_rules ? ["/etc/falco/k8s_audit_rules.yaml"] : [],
        ["/etc/falco/rules.d"]
      )
      json_output = true
      http_output = {
        enabled = true
        url     = "http://falco-falcosidekick.${var.falco_namespace}.svc.cluster.local:2801/"
      }
      plugins = [
        {
          name         = "k8saudit-eks"
          library_path = "libk8saudit-eks.so"
          init_config = {
            region           = var.aws_region
            shift            = 10
            polling_interval = 10
            use_async        = false
            buffer_size      = 500
          }
          open_params = var.cluster_name
        },
        {
          name         = "json"
          library_path = "libjson.so"
          init_config  = ""
        }
      ]
      load_plugins = ["k8saudit-eks", "json"]
    }
    falcoctl = {
      indexes = [
        {
          name = "falcosecurity"
          url  = "https://falcosecurity.github.io/falcoctl/index.yaml"
        }
      ]
      artifact = {
        install = {
          enabled = true
        }
        follow = {
          enabled = var.enable_falco_default_k8s_audit_rules
        }
      }
      config = {
        artifact = {
          allowedTypes = var.enable_falco_default_k8s_audit_rules ? ["plugin", "rulesfile"] : ["plugin"]
          install = {
            resolveDeps = false
            refs        = concat(local.falco_rule_refs, ["k8saudit-eks:0", "json:0"])
          }
          follow = {
            enabled = var.enable_falco_default_k8s_audit_rules
            refs    = local.falco_rule_refs
          }
        }
      }
    }
    controller = {
      kind = "deployment"
      deployment = {
        replicas = 1
      }
    }
    customRules = {
      "security-platform-rules.yaml" = var.falco_custom_rules
    }
    falcosidekick = {
      enabled = true
      image = {
        tag = "2.28.0"
      }
      serviceAccount = {
        create = false
        name   = "falco-falcosidekick"
      }
      extraEnv = [
        {
          name  = "AWS_REGION"
          value = var.aws_region
        },
        {
          name  = "AWS_DEFAULT_REGION"
          value = var.aws_region
        }
      ]
      config = {
        aws = {
          region        = var.aws_region
          useirsa       = false
          checkidentity = false
          sqs = {
            url             = var.evidence_queue_url
            minimumpriority = "warning"
          }
        }
        customfields = {
          cluster_name = var.cluster_name
          aws_region   = var.aws_region
        }
      }
      webui = {
        enabled = false
      }
    }
  }
}

resource "kubernetes_namespace_v1" "falco" {
  metadata {
    name = var.falco_namespace
    labels = merge(local.common_labels, {
      "app.kubernetes.io/name" = "falco"
    })
  }
}

resource "kubernetes_namespace_v1" "security" {
  metadata {
    name = var.security_namespace
    labels = merge(local.common_labels, {
      "app.kubernetes.io/name" = "security"
    })
  }
}

resource "kubernetes_service_account_v1" "falco" {
  metadata {
    name      = var.falco_service_account_name
    namespace = kubernetes_namespace_v1.falco.metadata[0].name
    labels    = local.common_labels
    annotations = {
      "eks.amazonaws.com/role-arn" = var.irsa_role_arns.falco
    }
  }

  automount_service_account_token = true
}

resource "kubernetes_service_account_v1" "falcosidekick" {
  metadata {
    name      = "falco-falcosidekick"
    namespace = kubernetes_namespace_v1.falco.metadata[0].name
    labels    = local.common_labels
    annotations = {
      "eks.amazonaws.com/role-arn" = var.irsa_role_arns.falco
    }
  }

  automount_service_account_token = true
}

resource "kubernetes_service_account_v1" "data_pipeline" {
  metadata {
    name      = var.data_pipeline_service_account_name
    namespace = kubernetes_namespace_v1.security.metadata[0].name
    labels    = local.data_pipeline_labels
    annotations = {
      "eks.amazonaws.com/role-arn" = var.irsa_role_arns.data_pipeline
    }
  }

  automount_service_account_token = true
}

resource "kubernetes_service_account_v1" "agent_harness" {
  metadata {
    name      = var.agent_harness_service_account_name
    namespace = kubernetes_namespace_v1.security.metadata[0].name
    labels    = local.agent_harness_labels
    annotations = {
      "eks.amazonaws.com/role-arn" = var.irsa_role_arns.agent_harness
    }
  }

  automount_service_account_token = true
}

resource "kubernetes_service_account_v1" "prowler" {
  metadata {
    name      = var.prowler_service_account_name
    namespace = kubernetes_namespace_v1.security.metadata[0].name
    labels    = local.prowler_labels
    annotations = {
      "eks.amazonaws.com/role-arn" = var.irsa_role_arns.prowler
    }
  }

  automount_service_account_token = true
}

resource "kubernetes_cluster_role_v1" "data_pipeline_readonly" {
  metadata {
    name   = "${var.cluster_name}-data-pipeline-readonly"
    labels = local.data_pipeline_labels
  }

  rule {
    api_groups = [""]
    resources  = ["pods", "services", "serviceaccounts", "namespaces", "nodes", "configmaps"]
    verbs      = ["get", "list", "watch"]
  }

  rule {
    api_groups = ["apps"]
    resources  = ["deployments", "daemonsets", "statefulsets", "replicasets"]
    verbs      = ["get", "list", "watch"]
  }

  rule {
    api_groups = ["networking.k8s.io"]
    resources  = ["ingresses", "networkpolicies"]
    verbs      = ["get", "list", "watch"]
  }

  rule {
    api_groups = ["rbac.authorization.k8s.io"]
    resources  = ["roles", "rolebindings", "clusterroles", "clusterrolebindings"]
    verbs      = ["get", "list", "watch"]
  }
}

resource "kubernetes_cluster_role_binding_v1" "data_pipeline_readonly" {
  metadata {
    name   = "${var.cluster_name}-data-pipeline-readonly"
    labels = local.data_pipeline_labels
  }

  role_ref {
    api_group = "rbac.authorization.k8s.io"
    kind      = "ClusterRole"
    name      = kubernetes_cluster_role_v1.data_pipeline_readonly.metadata[0].name
  }

  subject {
    kind      = "ServiceAccount"
    name      = kubernetes_service_account_v1.data_pipeline.metadata[0].name
    namespace = kubernetes_namespace_v1.security.metadata[0].name
  }
}

resource "kubernetes_role_v1" "agent_harness_orchestrator" {
  metadata {
    name      = "agent-harness-orchestrator"
    namespace = kubernetes_namespace_v1.security.metadata[0].name
    labels    = local.agent_harness_labels
  }

  rule {
    api_groups = ["batch"]
    resources  = ["jobs"]
    verbs      = ["create", "get", "list", "watch"]
  }

  rule {
    api_groups = ["batch"]
    resources  = ["cronjobs"]
    verbs      = ["get", "list"]
  }
}

resource "kubernetes_role_binding_v1" "agent_harness_orchestrator" {
  metadata {
    name      = "agent-harness-orchestrator"
    namespace = kubernetes_namespace_v1.security.metadata[0].name
    labels    = local.agent_harness_labels
  }

  role_ref {
    api_group = "rbac.authorization.k8s.io"
    kind      = "Role"
    name      = kubernetes_role_v1.agent_harness_orchestrator.metadata[0].name
  }

  subject {
    kind      = "ServiceAccount"
    name      = kubernetes_service_account_v1.agent_harness.metadata[0].name
    namespace = kubernetes_namespace_v1.security.metadata[0].name
  }
}

resource "kubernetes_cluster_role_v1" "prowler_readonly" {
  count = var.enable_prowler_kubernetes_rbac ? 1 : 0

  metadata {
    name   = "${var.cluster_name}-prowler-readonly"
    labels = local.prowler_labels
  }

  rule {
    api_groups = ["", "apps", "batch", "networking.k8s.io", "rbac.authorization.k8s.io"]
    resources  = ["*"]
    verbs      = ["get", "list"]
  }
}

resource "kubernetes_cluster_role_binding_v1" "prowler_readonly" {
  count = var.enable_prowler_kubernetes_rbac ? 1 : 0

  metadata {
    name   = "${var.cluster_name}-prowler-readonly"
    labels = local.prowler_labels
  }

  role_ref {
    api_group = "rbac.authorization.k8s.io"
    kind      = "ClusterRole"
    name      = kubernetes_cluster_role_v1.prowler_readonly[0].metadata[0].name
  }

  subject {
    kind      = "ServiceAccount"
    name      = kubernetes_service_account_v1.prowler.metadata[0].name
    namespace = kubernetes_namespace_v1.security.metadata[0].name
  }
}

resource "kubernetes_config_map_v1" "falco_custom_rules" {
  metadata {
    name      = "falco-custom-rules"
    namespace = kubernetes_namespace_v1.falco.metadata[0].name
    labels    = local.common_labels
  }

  data = {
    "security-platform-rules.yaml" = var.falco_custom_rules
  }
}

resource "helm_release" "falco" {
  count = var.install_falco ? 1 : 0

  name             = "falco"
  repository       = var.falco_chart_repository
  chart            = var.falco_chart_name
  version          = var.falco_chart_version
  namespace        = kubernetes_namespace_v1.falco.metadata[0].name
  create_namespace = false

  values = [
    yamlencode(merge(local.falco_values, var.falco_helm_values))
  ]

  depends_on = [
    kubernetes_config_map_v1.falco_custom_rules,
    kubernetes_service_account_v1.falco,
    kubernetes_service_account_v1.falcosidekick
  ]
}

resource "kubernetes_config_map_v1" "runtime" {
  metadata {
    name      = "security-platform-runtime"
    namespace = kubernetes_namespace_v1.security.metadata[0].name
    labels    = local.common_labels
  }

  data = {
    AWS_REGION               = var.aws_region
    CLUSTER_NAME             = var.cluster_name
    EVIDENCE_BUCKET          = var.evidence_bucket_name
    EVIDENCE_PREFIX          = var.evidence_prefix
    EVIDENCE_QUEUE_URL       = var.evidence_queue_url
    AI_RESULTS_PREFIX        = var.ai_results_prefix
    DATA_PIPELINE_URL        = var.data_pipeline_url
    MODEL_PROVIDER           = var.agent_harness_model_provider
    MODEL_NAME               = var.agent_harness_model_name == null ? "" : var.agent_harness_model_name
    MODEL_API_URL            = var.agent_harness_model_api_url
    PROWLER_FINDINGS_PREFIX  = var.prowler_findings_prefix
    PROWLER_CRONJOB_NAME     = "prowler"
    TRIGGER_PROWLER_ON_EVENT = tostring(var.agent_harness_trigger_prowler_on_event)
  }
}

resource "kubernetes_service_v1" "data_pipeline" {
  metadata {
    name      = var.data_pipeline_service_name
    namespace = kubernetes_namespace_v1.security.metadata[0].name
    labels    = local.data_pipeline_labels
  }

  spec {
    selector = local.data_pipeline_labels

    port {
      name        = "http"
      port        = var.data_pipeline_service_port
      target_port = "http"
    }
  }
}

resource "kubernetes_deployment_v1" "data_pipeline" {
  count = var.deploy_data_pipeline ? 1 : 0

  metadata {
    name      = "data-pipeline"
    namespace = kubernetes_namespace_v1.security.metadata[0].name
    labels    = local.data_pipeline_labels
  }

  spec {
    replicas = var.data_pipeline_replicas

    selector {
      match_labels = local.data_pipeline_labels
    }

    template {
      metadata {
        labels = local.data_pipeline_labels
      }

      spec {
        service_account_name            = kubernetes_service_account_v1.data_pipeline.metadata[0].name
        automount_service_account_token = true

        security_context {
          run_as_non_root = true
          run_as_user     = 1000
          run_as_group    = 1000
          seccomp_profile {
            type = "RuntimeDefault"
          }
        }

        container {
          name              = "data-pipeline"
          image             = var.data_pipeline_image
          image_pull_policy = var.data_pipeline_image_pull_policy

          port {
            name           = "http"
            container_port = 8080
          }

          env {
            name = "AWS_REGION"
            value_from {
              config_map_key_ref {
                name = kubernetes_config_map_v1.runtime.metadata[0].name
                key  = "AWS_REGION"
              }
            }
          }

          env {
            name = "CLUSTER_NAME"
            value_from {
              config_map_key_ref {
                name = kubernetes_config_map_v1.runtime.metadata[0].name
                key  = "CLUSTER_NAME"
              }
            }
          }

          env {
            name = "EVIDENCE_BUCKET"
            value_from {
              config_map_key_ref {
                name = kubernetes_config_map_v1.runtime.metadata[0].name
                key  = "EVIDENCE_BUCKET"
              }
            }
          }

          env {
            name = "EVIDENCE_PREFIX"
            value_from {
              config_map_key_ref {
                name = kubernetes_config_map_v1.runtime.metadata[0].name
                key  = "EVIDENCE_PREFIX"
              }
            }
          }

          env {
            name = "PROWLER_FINDINGS_PREFIX"
            value_from {
              config_map_key_ref {
                name = kubernetes_config_map_v1.runtime.metadata[0].name
                key  = "PROWLER_FINDINGS_PREFIX"
              }
            }
          }

          env {
            name  = "ENRICH_PATH"
            value = var.data_pipeline_enrich_path
          }

          liveness_probe {
            http_get {
              path = "/healthz"
              port = "http"
            }
          }

          readiness_probe {
            http_get {
              path = "/readyz"
              port = "http"
            }
          }

          resources {
            requests = {
              cpu    = "100m"
              memory = "128Mi"
            }
            limits = {
              cpu    = "500m"
              memory = "512Mi"
            }
          }

          security_context {
            allow_privilege_escalation = false
            read_only_root_filesystem  = true
            run_as_non_root            = true
            run_as_user                = 1000
            run_as_group               = 1000

            capabilities {
              drop = ["ALL"]
            }
          }
        }
      }
    }
  }
}

resource "kubernetes_deployment_v1" "agent_harness" {
  count = var.deploy_agent_harness ? 1 : 0

  metadata {
    name      = "agent-harness"
    namespace = kubernetes_namespace_v1.security.metadata[0].name
    labels    = local.agent_harness_labels
  }

  spec {
    replicas = var.agent_harness_replicas

    selector {
      match_labels = local.agent_harness_labels
    }

    template {
      metadata {
        labels = local.agent_harness_labels
      }

      spec {
        service_account_name            = kubernetes_service_account_v1.agent_harness.metadata[0].name
        automount_service_account_token = true

        security_context {
          run_as_non_root = true
          run_as_user     = 1000
          run_as_group    = 1000
          seccomp_profile {
            type = "RuntimeDefault"
          }
        }

        container {
          name              = "agent-harness"
          image             = var.agent_harness_image
          image_pull_policy = var.agent_harness_image_pull_policy

          env {
            name = "AWS_REGION"
            value_from {
              config_map_key_ref {
                name = kubernetes_config_map_v1.runtime.metadata[0].name
                key  = "AWS_REGION"
              }
            }
          }

          env {
            name = "CLUSTER_NAME"
            value_from {
              config_map_key_ref {
                name = kubernetes_config_map_v1.runtime.metadata[0].name
                key  = "CLUSTER_NAME"
              }
            }
          }

          env {
            name = "EVIDENCE_BUCKET"
            value_from {
              config_map_key_ref {
                name = kubernetes_config_map_v1.runtime.metadata[0].name
                key  = "EVIDENCE_BUCKET"
              }
            }
          }

          env {
            name = "EVIDENCE_QUEUE_URL"
            value_from {
              config_map_key_ref {
                name = kubernetes_config_map_v1.runtime.metadata[0].name
                key  = "EVIDENCE_QUEUE_URL"
              }
            }
          }

          env {
            name = "AI_RESULTS_PREFIX"
            value_from {
              config_map_key_ref {
                name = kubernetes_config_map_v1.runtime.metadata[0].name
                key  = "AI_RESULTS_PREFIX"
              }
            }
          }

          env {
            name = "DATA_PIPELINE_URL"
            value_from {
              config_map_key_ref {
                name = kubernetes_config_map_v1.runtime.metadata[0].name
                key  = "DATA_PIPELINE_URL"
              }
            }
          }

          env {
            name = "MODEL_PROVIDER"
            value_from {
              config_map_key_ref {
                name = kubernetes_config_map_v1.runtime.metadata[0].name
                key  = "MODEL_PROVIDER"
              }
            }
          }

          env {
            name = "MODEL_NAME"
            value_from {
              config_map_key_ref {
                name = kubernetes_config_map_v1.runtime.metadata[0].name
                key  = "MODEL_NAME"
              }
            }
          }

          env {
            name = "MODEL_API_URL"
            value_from {
              config_map_key_ref {
                name = kubernetes_config_map_v1.runtime.metadata[0].name
                key  = "MODEL_API_URL"
              }
            }
          }

          env {
            name = "TRIGGER_PROWLER_ON_EVENT"
            value_from {
              config_map_key_ref {
                name = kubernetes_config_map_v1.runtime.metadata[0].name
                key  = "TRIGGER_PROWLER_ON_EVENT"
              }
            }
          }

          env {
            name = "PROWLER_CRONJOB_NAME"
            value_from {
              config_map_key_ref {
                name = kubernetes_config_map_v1.runtime.metadata[0].name
                key  = "PROWLER_CRONJOB_NAME"
              }
            }
          }

          env {
            name = "POD_NAMESPACE"
            value_from {
              field_ref {
                field_path = "metadata.namespace"
              }
            }
          }

          dynamic "env" {
            for_each = var.agent_harness_model_secret_name == null ? [] : [1]

            content {
              name = "OPENAI_API_KEY"
              value_from {
                secret_key_ref {
                  name = var.agent_harness_model_secret_name
                  key  = var.agent_harness_model_api_key_secret_key
                }
              }
            }
          }

          dynamic "env" {
            for_each = var.slack_webhook_secret_name == null ? [] : [1]

            content {
              name = "SLACK_WEBHOOK_URL"
              value_from {
                secret_key_ref {
                  name = var.slack_webhook_secret_name
                  key  = var.slack_webhook_secret_key
                }
              }
            }
          }

          dynamic "env" {
            for_each = var.jira_webhook_secret_name == null ? [] : [1]

            content {
              name = "JIRA_WEBHOOK_URL"
              value_from {
                secret_key_ref {
                  name = var.jira_webhook_secret_name
                  key  = var.jira_webhook_secret_key
                }
              }
            }
          }

          resources {
            requests = {
              cpu    = "100m"
              memory = "128Mi"
            }
            limits = {
              cpu    = "500m"
              memory = "512Mi"
            }
          }

          security_context {
            allow_privilege_escalation = false
            read_only_root_filesystem  = true
            run_as_non_root            = true
            run_as_user                = 1000
            run_as_group               = 1000

            capabilities {
              drop = ["ALL"]
            }
          }
        }
      }
    }
  }
}

resource "kubernetes_cron_job_v1" "prowler" {
  count = var.enable_prowler_cronjob ? 1 : 0

  metadata {
    name      = "prowler"
    namespace = kubernetes_namespace_v1.security.metadata[0].name
    labels    = local.prowler_labels
  }

  spec {
    schedule                      = var.prowler_schedule
    concurrency_policy            = "Forbid"
    failed_jobs_history_limit     = 3
    successful_jobs_history_limit = 3

    job_template {
      metadata {
        labels = local.prowler_labels
      }

      spec {
        backoff_limit = 1

        template {
          metadata {
            labels = local.prowler_labels
          }

          spec {
            restart_policy                  = "Never"
            service_account_name            = kubernetes_service_account_v1.prowler.metadata[0].name
            automount_service_account_token = true

            security_context {
              run_as_non_root = true
              run_as_user     = 1000
              run_as_group    = 1000
              seccomp_profile {
                type = "RuntimeDefault"
              }
            }

            container {
              name              = "prowler"
              image             = var.prowler_image
              image_pull_policy = var.prowler_image_pull_policy
              command           = local.prowler_command
              args              = local.prowler_args

              env {
                name = "AWS_REGION"
                value_from {
                  config_map_key_ref {
                    name = kubernetes_config_map_v1.runtime.metadata[0].name
                    key  = "AWS_REGION"
                  }
                }
              }

              env {
                name = "EVIDENCE_BUCKET"
                value_from {
                  config_map_key_ref {
                    name = kubernetes_config_map_v1.runtime.metadata[0].name
                    key  = "EVIDENCE_BUCKET"
                  }
                }
              }

              env {
                name = "PROWLER_FINDINGS_PREFIX"
                value_from {
                  config_map_key_ref {
                    name = kubernetes_config_map_v1.runtime.metadata[0].name
                    key  = "PROWLER_FINDINGS_PREFIX"
                  }
                }
              }

              resources {
                requests = {
                  cpu    = "250m"
                  memory = "512Mi"
                }
                limits = {
                  cpu    = "1000m"
                  memory = "1Gi"
                }
              }

              security_context {
                allow_privilege_escalation = false
                read_only_root_filesystem  = false
                run_as_non_root            = true
                run_as_user                = 1000
                run_as_group               = 1000

                capabilities {
                  drop = ["ALL"]
                }
              }
            }
          }
        }
      }
    }
  }
}

resource "kubernetes_network_policy_v1" "agent_to_data_pipeline" {
  metadata {
    name      = "allow-agent-harness-to-data-pipeline"
    namespace = kubernetes_namespace_v1.security.metadata[0].name
    labels    = local.data_pipeline_labels
  }

  spec {
    pod_selector {
      match_labels = local.data_pipeline_labels
    }

    policy_types = ["Ingress"]

    ingress {
      from {
        pod_selector {
          match_labels = local.agent_harness_labels
        }
      }

      ports {
        port     = var.data_pipeline_service_port
        protocol = "TCP"
      }
    }
  }
}

resource "kubernetes_network_policy_v1" "agent_harness" {
  count = var.create_agent_harness_network_policy ? 1 : 0

  metadata {
    name      = "restrict-agent-harness"
    namespace = kubernetes_namespace_v1.security.metadata[0].name
    labels    = local.agent_harness_labels
  }

  spec {
    pod_selector {
      match_labels = local.agent_harness_labels
    }

    policy_types = ["Ingress", "Egress"]

    egress {
      to {
        namespace_selector {
          match_labels = {
            "kubernetes.io/metadata.name" = "kube-system"
          }
        }

        pod_selector {
          match_labels = {
            "k8s-app" = "kube-dns"
          }
        }
      }

      ports {
        port     = 53
        protocol = "UDP"
      }

      ports {
        port     = 53
        protocol = "TCP"
      }
    }

    egress {
      to {
        pod_selector {
          match_labels = local.data_pipeline_labels
        }
      }

      ports {
        port     = var.data_pipeline_service_port
        protocol = "TCP"
      }
    }

    dynamic "egress" {
      for_each = var.agent_harness_allowed_egress_cidrs

      content {
        to {
          ip_block {
            cidr   = egress.value
            except = var.agent_harness_egress_except_cidrs
          }
        }

        ports {
          port     = 443
          protocol = "TCP"
        }
      }
    }
  }
}
