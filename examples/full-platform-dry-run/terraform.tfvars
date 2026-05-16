cluster_name = "platform-dev-eks"
aws_region   = "us-east-1"

project_name = "platform"
environment  = "dev"

install_falco          = true
deploy_data_pipeline   = true
deploy_agent_harness   = true
enable_prowler_cronjob = true
platform_image_tag     = "0.1.0"

# Dry-run mode produces deterministic JSON analysis and does not call a model API.
agent_harness_model_provider = "dry-run"
