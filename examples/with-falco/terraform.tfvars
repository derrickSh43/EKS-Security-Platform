cluster_name = "platform-dev-eks"
aws_region   = "us-east-1"

project_name = "platform"
environment  = "dev"

install_falco = true

# Optional: pin a chart version for repeatable installs.
falco_chart_version = null

# Optional: merge environment-specific chart overrides into the base values.
falco_helm_values = {}
