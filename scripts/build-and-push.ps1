param(
  [string]$Tag = "0.1.0",
  [string]$Region = $env:AWS_REGION
)

$ErrorActionPreference = "Stop"

if (-not $Region) {
  throw "Set AWS_REGION or pass -Region."
}

docker version | Out-Null
if ($LASTEXITCODE -ne 0) {
  throw "Docker is not running. Start Docker Desktop, wait until it is ready, then rerun this script."
}

$root = Split-Path -Parent $PSScriptRoot
Push-Location $root
try {
  $dataPipelineRepo = terraform output -raw data_pipeline_repository_url
  $agentHarnessRepo = terraform output -raw agent_harness_repository_url

  $registry = ($dataPipelineRepo -split "/")[0]

  aws ecr get-login-password --region $Region | docker login --username AWS --password-stdin $registry
  if ($LASTEXITCODE -ne 0) {
    throw "Docker login to ECR failed."
  }

  docker build -t "${dataPipelineRepo}:${Tag}" .\apps\data-pipeline
  if ($LASTEXITCODE -ne 0) {
    throw "Docker build failed for data-pipeline."
  }

  docker push "${dataPipelineRepo}:${Tag}"
  if ($LASTEXITCODE -ne 0) {
    throw "Docker push failed for data-pipeline."
  }

  docker build -t "${agentHarnessRepo}:${Tag}" .\apps\agent-harness
  if ($LASTEXITCODE -ne 0) {
    throw "Docker build failed for agent-harness."
  }

  docker push "${agentHarnessRepo}:${Tag}"
  if ($LASTEXITCODE -ne 0) {
    throw "Docker push failed for agent-harness."
  }

  Write-Host "Pushed:"
  Write-Host "  data_pipeline_image = `"${dataPipelineRepo}:${Tag}`""
  Write-Host "  agent_harness_image = `"${agentHarnessRepo}:${Tag}`""
}
finally {
  Pop-Location
}
