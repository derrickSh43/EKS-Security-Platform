cluster_name = "platform-dev-eks"
aws_region   = "us-east-1"

project_name = "platform"
environment  = "dev"

install_falco          = true
deploy_data_pipeline   = true
deploy_agent_harness   = true
enable_prowler_cronjob = true
platform_image_tag     = "0.1.0"

agent_harness_model_provider    = "openai"
agent_harness_model_name        = "set-a-current-model-name"
agent_harness_model_secret_name = "model-api"
