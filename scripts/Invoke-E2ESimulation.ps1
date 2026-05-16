param(
  [ValidateSet("SyntheticQueue", "FalcoAudit")]
  [string]$Mode = "FalcoAudit",

  [ValidateSet("ExecIntoPod", "ListSecrets")]
  [string]$AuditScenario = "ListSecrets",

  [string]$Namespace = "",

  [string]$PodName = "e2e-target",

  [string]$TargetImage = "",

  [int]$TimeoutSeconds = 600,

  [string]$ReportPath = "",

  [switch]$AllowNotifications,

  [switch]$KeepResources
)

$ErrorActionPreference = "Stop"

function Invoke-External {
  param(
    [Parameter(Mandatory = $true)]
    [string]$Command,

    [Parameter(Mandatory = $true)]
    [string[]]$Arguments
  )

  $output = & $Command @Arguments 2>&1
  $exitCode = $LASTEXITCODE
  if ($exitCode -ne 0) {
    throw "$Command $($Arguments -join ' ') failed with exit code $exitCode.`n$output"
  }
  return ($output | Out-String).Trim()
}

function Get-ConfigMapValue {
  param(
    [Parameter(Mandatory = $true)]
    [string]$SecurityNamespace,

    [Parameter(Mandatory = $true)]
    [string]$Key
  )

  return (Invoke-External "kubectl" @(
      "-n", $SecurityNamespace,
      "get", "configmap", "security-platform-runtime",
      "-o", "jsonpath={.data.$Key}"
    )).Trim()
}

function Test-AgentNotificationsConfigured {
  param(
    [Parameter(Mandatory = $true)]
    [string]$SecurityNamespace
  )

  $deploymentJson = Invoke-External "kubectl" @(
    "-n", $SecurityNamespace,
    "get", "deployment", "agent-harness",
    "-o", "json"
  )
  $deployment = $deploymentJson | ConvertFrom-Json
  $container = @($deployment.spec.template.spec.containers | Where-Object { $_.name -eq "agent-harness" } | Select-Object -First 1)[0]
  $envNames = @($container.env | ForEach-Object { $_.name })
  return ($envNames -contains "SLACK_WEBHOOK_URL") -or ($envNames -contains "JIRA_WEBHOOK_URL")
}

function New-TargetManifest {
  param(
    [Parameter(Mandatory = $true)]
    [string]$Namespace,

    [Parameter(Mandatory = $true)]
    [string]$PodName,

    [Parameter(Mandatory = $true)]
    [string]$TargetImage
  )

  return @"
apiVersion: v1
kind: Secret
metadata:
  name: e2e-app-secret
  namespace: $Namespace
  labels:
    app.kubernetes.io/name: e2e-security-simulation
stringData:
  api-token: dummy-e2e-token
---
apiVersion: v1
kind: Pod
metadata:
  name: $PodName
  namespace: $Namespace
  labels:
    app.kubernetes.io/name: e2e-security-simulation
spec:
  restartPolicy: Never
  containers:
    - name: target
      image: $TargetImage
      command: ["sh", "-c", "sleep 3600"]
      env:
        - name: E2E_TOKEN
          valueFrom:
            secretKeyRef:
              name: e2e-app-secret
              key: api-token
"@
}

function Send-SyntheticFalcoEvent {
  param(
    [Parameter(Mandatory = $true)]
    [string]$QueueUrl,

    [Parameter(Mandatory = $true)]
    [string]$Namespace,

    [Parameter(Mandatory = $true)]
    [string]$PodName
  )

  $eventTime = (Get-Date).ToUniversalTime().ToString("o")
  $event = @{
    rule = "K8s Exec Into Pod"
    priority = "CRITICAL"
    time = $eventTime
    output = "Exec into pod by user=e2e-simulator pod=$PodName namespace=$Namespace verb=create"
    output_fields = @{
      "ka.user.name" = "e2e-simulator"
      "ka.verb" = "create"
      "ka.target.resource" = "pods"
      "ka.target.subresource" = "exec"
      "ka.target.namespace" = $Namespace
      "ka.target.name" = $PodName
    }
  }

  $body = $event | ConvertTo-Json -Depth 12 -Compress
  $tempFile = Join-Path $env:TEMP ("eks-security-e2e-message-" + [guid]::NewGuid().ToString() + ".json")
  try {
    $utf8NoBom = New-Object System.Text.UTF8Encoding $false
    [System.IO.File]::WriteAllText($tempFile, $body, $utf8NoBom)
    Invoke-External "aws" @(
      "sqs", "send-message",
      "--queue-url", $QueueUrl,
      "--message-body", "file://$tempFile"
    ) | Out-Null
  }
  finally {
    Remove-Item -Path $tempFile -ErrorAction SilentlyContinue
  }
}

function Get-S3JsonObject {
  param(
    [Parameter(Mandatory = $true)]
    [string]$Bucket,

    [Parameter(Mandatory = $true)]
    [string]$Key
  )

  $tempFile = Join-Path $env:TEMP ("eks-security-e2e-" + [guid]::NewGuid().ToString() + ".json")
  try {
    Invoke-External "aws" @(
      "s3api", "get-object",
      "--bucket", $Bucket,
      "--key", $Key,
      $tempFile
    ) | Out-Null

    return (Get-Content -Path $tempFile -Raw | ConvertFrom-Json)
  }
  finally {
    Remove-Item -Path $tempFile -ErrorAction SilentlyContinue
  }
}

function Find-MatchingResult {
  param(
    [Parameter(Mandatory = $true)]
    [string]$Bucket,

    [Parameter(Mandatory = $true)]
    [string]$Prefix,

    [Parameter(Mandatory = $true)]
    [datetime]$StartedAfterUtc,

    [Parameter(Mandatory = $true)]
    [string]$ExpectedRule,

    [Parameter(Mandatory = $true)]
    [string]$ExpectedNamespace,

    [string]$ExpectedResourceName = ""
  )

  $listedJson = Invoke-External "aws" @(
    "s3api", "list-objects-v2",
    "--bucket", $Bucket,
    "--prefix", $Prefix,
    "--output", "json"
  )

  if ([string]::IsNullOrWhiteSpace($listedJson)) {
    return $null
  }

  $listed = $listedJson | ConvertFrom-Json
  $candidates = @($listed.Contents | Where-Object {
      $_.Key -and $_.LastModified -and ([datetime]$_.LastModified).ToUniversalTime() -ge $StartedAfterUtc
    } | Sort-Object LastModified -Descending)

  foreach ($candidate in $candidates) {
    $result = Get-S3JsonObject -Bucket $Bucket -Key $candidate.Key
    $resourceMatches = [string]::IsNullOrWhiteSpace($ExpectedResourceName) -or $result.event.resource.name -eq $ExpectedResourceName
    if ($result.event.rule -eq $ExpectedRule -and $result.event.resource.namespace -eq $ExpectedNamespace -and $resourceMatches) {
      return @{
        Key = $candidate.Key
        Result = $result
      }
    }
  }

  return $null
}

foreach ($tool in @("terraform", "aws", "kubectl")) {
  if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) {
    throw "Missing required tool: $tool"
  }
}

$root = Split-Path -Parent $PSScriptRoot
Push-Location $root

$createdNamespace = $false
$createdTarget = $false

try {
  $serviceAccounts = Invoke-External "terraform" @("output", "-json", "service_accounts") | ConvertFrom-Json
  $securityNamespace = (($serviceAccounts.data_pipeline -split "/")[0]).Trim()
  if (-not $securityNamespace) {
    throw "Could not resolve the security namespace from Terraform output service_accounts.data_pipeline."
  }

  $bucket = Invoke-External "terraform" @("output", "-raw", "evidence_bucket_name")
  $queueUrl = Invoke-External "terraform" @("output", "-raw", "evidence_queue_url")
  if ([string]::IsNullOrWhiteSpace($TargetImage)) {
    $TargetImage = Invoke-External "terraform" @("output", "-raw", "data_pipeline_image")
  }
  $clusterName = Get-ConfigMapValue -SecurityNamespace $securityNamespace -Key "CLUSTER_NAME"
  $evidencePrefix = Get-ConfigMapValue -SecurityNamespace $securityNamespace -Key "EVIDENCE_PREFIX"
  $resultsPrefix = Get-ConfigMapValue -SecurityNamespace $securityNamespace -Key "AI_RESULTS_PREFIX"
  $modelProvider = Get-ConfigMapValue -SecurityNamespace $securityNamespace -Key "MODEL_PROVIDER"

  if ([string]::IsNullOrWhiteSpace($evidencePrefix)) {
    $evidencePrefix = "evidence"
  }
  if ([string]::IsNullOrWhiteSpace($resultsPrefix)) {
    $resultsPrefix = "ai-results"
  }

  Invoke-External "kubectl" @("-n", $securityNamespace, "rollout", "status", "deployment/data-pipeline", "--timeout=120s") | Out-Null
  Invoke-External "kubectl" @("-n", $securityNamespace, "rollout", "status", "deployment/agent-harness", "--timeout=120s") | Out-Null

  if ((Test-AgentNotificationsConfigured -SecurityNamespace $securityNamespace) -and -not $AllowNotifications) {
    throw "agent-harness has Slack or Jira webhooks configured. This test can create Slack or Jira notifications. Rerun with -AllowNotifications if that is intentional."
  }

  if ([string]::IsNullOrWhiteSpace($Namespace)) {
    $Namespace = "security-e2e-" + (Get-Date).ToUniversalTime().ToString("yyyyMMddHHmmss")
  }

  $namespaceLookup = & kubectl get namespace $Namespace --ignore-not-found -o name 2>&1
  if ($LASTEXITCODE -ne 0) {
    throw "kubectl get namespace failed.`n$namespaceLookup"
  }

  if ([string]::IsNullOrWhiteSpace(($namespaceLookup | Out-String).Trim())) {
    Invoke-External "kubectl" @("create", "namespace", $Namespace) | Out-Null
    $createdNamespace = $true
  }

  $existingPod = & kubectl -n $Namespace get pod $PodName --ignore-not-found -o name 2>&1
  if ($LASTEXITCODE -ne 0) {
    throw "kubectl get pod failed.`n$existingPod"
  }
  if (-not [string]::IsNullOrWhiteSpace(($existingPod | Out-String).Trim())) {
    throw "Pod $Namespace/$PodName already exists. Pass a different -PodName or remove the existing pod."
  }

  New-TargetManifest -Namespace $Namespace -PodName $PodName -TargetImage $TargetImage | kubectl apply -f - | Out-Null
  if ($LASTEXITCODE -ne 0) {
    throw "kubectl apply failed while creating the target workload."
  }
  $createdTarget = $true

  Invoke-External "kubectl" @("-n", $Namespace, "wait", "--for=condition=Ready", "pod/$PodName", "--timeout=180s") | Out-Null

  $startedAfterUtc = (Get-Date).ToUniversalTime().AddSeconds(-10)
  $today = (Get-Date).ToUniversalTime().ToString("yyyy-MM-dd")
  $resultPrefix = "$($resultsPrefix.Trim('/'))/$clusterName/$today/"
  $expectedRule = "K8s Exec Into Pod"
  $expectedResourceName = $PodName
  $scenarioLabel = "SyntheticExecIntoPod"

  if ($Mode -eq "SyntheticQueue") {
    Write-Host "Sending one synthetic Falco exec event to SQS."
    Send-SyntheticFalcoEvent -QueueUrl $queueUrl -Namespace $Namespace -PodName $PodName
  }
  else {
    $scenarioLabel = $AuditScenario
    if ($AuditScenario -eq "ListSecrets") {
      $expectedRule = "K8s Secrets Listed Or Watched"
      $expectedResourceName = ""
      Write-Host "Running kubectl get secrets to generate a real Kubernetes audit event for Falco."
      Invoke-External "kubectl" @("-n", $Namespace, "get", "secrets") | Out-Null
    }
    else {
      Write-Host "Running kubectl exec to generate a real Kubernetes audit event for Falco."
      Invoke-External "kubectl" @("-n", $Namespace, "exec", $PodName, "--", "sh", "-c", "true") | Out-Null
    }
  }

  Write-Host "Polling s3://$bucket/$resultPrefix for the agent analysis result."
  $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
  $match = $null

  while ((Get-Date) -lt $deadline) {
    Start-Sleep -Seconds 10
    $match = Find-MatchingResult `
      -Bucket $bucket `
      -Prefix $resultPrefix `
      -StartedAfterUtc $startedAfterUtc `
      -ExpectedRule $expectedRule `
      -ExpectedNamespace $Namespace `
      -ExpectedResourceName $expectedResourceName

    if ($match) {
      break
    }
  }

  if (-not $match) {
    throw "Timed out waiting for a matching analysis result in s3://$bucket/$resultPrefix."
  }

  $result = $match.Result
  $evidenceId = [string]$result.evidence_id
  $dedupe = $evidenceId -replace "^falco-", ""
  $evidenceKey = "$($evidencePrefix.Trim('/'))/$clusterName/$today/$dedupe.json"
  $evidence = Get-S3JsonObject -Bucket $bucket -Key $evidenceKey
  $severity = [string]$result.analysis.severity_verdict
  $summary = [string]$result.analysis.summary
  $attackPaths = @($result.analysis.attack_paths)
  $findings = @($evidence.findings | ForEach-Object {
      [ordered]@{
        id = $_.id
        severity = $_.severity
        summary = $_.summary
      }
    })
  $missingEvidence = @($result.analysis.missing_evidence)

  if ($modelProvider -eq "dry-run") {
    if ($expectedRule -eq "K8s Exec Into Pod") {
      if ($severity -ne "high") {
        throw "Expected dry-run severity 'high' but got '$severity'. Result key: $($match.Key)"
      }
      if (-not (@($attackPaths | Where-Object { $_.name -eq "exec-to-secret-access" }).Count -gt 0)) {
        throw "Expected dry-run attack path 'exec-to-secret-access' but it was not present. Result key: $($match.Key)"
      }
    }
    elseif ($severity -ne "medium") {
      throw "Expected dry-run severity 'medium' but got '$severity'. Result key: $($match.Key)"
    }
  }
  else {
    Write-Warning "MODEL_PROVIDER is '$modelProvider', so the script validated result existence but skipped deterministic dry-run assertions."
  }

  $report = [ordered]@{
    status = "passed"
    mode = $Mode
    scenario = $scenarioLabel
    audit_scenario = if ($Mode -eq "FalcoAudit") { $AuditScenario } else { $null }
    cluster = $clusterName
    namespace = $Namespace
    bucket = $bucket
    evidence_key = $evidenceKey
    result_key = $match.Key
    evidence_s3_uri = "s3://$bucket/$evidenceKey"
    result_s3_uri = "s3://$bucket/$($match.Key)"
    evidence_id = $evidenceId
    event = [ordered]@{
      rule = $result.event.rule
      severity = $result.event.severity
      actor = $result.event.actor
      action = $result.event.action
      resource_kind = $result.event.resource.kind
      resource_namespace = $result.event.resource.namespace
      resource_name = $result.event.resource.name
    }
    analysis = [ordered]@{
      severity = $severity
      summary = $summary
      attack_paths = @($attackPaths | ForEach-Object { $_.name })
      missing_evidence = $missingEvidence
      slack_message = $result.analysis.slack_message
      jira_ticket = $result.analysis.jira_ticket
    }
    findings = $findings
  }

  if (-not [string]::IsNullOrWhiteSpace($ReportPath)) {
    $reportJson = $report | ConvertTo-Json -Depth 12
    $reportDirectory = Split-Path -Parent $ReportPath
    if (-not [string]::IsNullOrWhiteSpace($reportDirectory) -and -not (Test-Path -Path $reportDirectory)) {
      New-Item -ItemType Directory -Path $reportDirectory | Out-Null
    }
    Set-Content -Path $ReportPath -Value $reportJson -Encoding utf8
  }

  Write-Host ""
  Write-Host "E2E simulation passed."
  Write-Host "Mode: $Mode"
  Write-Host "Scenario: $scenarioLabel"
  Write-Host "Result: s3://$bucket/$($match.Key)"
  Write-Host "Evidence: s3://$bucket/$evidenceKey"
  Write-Host "Severity: $severity"
  Write-Host "Summary: $summary"
  Write-Host "Slack message: $($result.analysis.slack_message)"
  if (-not [string]::IsNullOrWhiteSpace($ReportPath)) {
    Write-Host "Report: $ReportPath"
  }
}
finally {
  if (-not $KeepResources) {
    if ($createdNamespace) {
      & kubectl delete namespace $Namespace --wait=false | Out-Null
    }
    elseif ($createdTarget) {
      & kubectl -n $Namespace delete pod $PodName --ignore-not-found | Out-Null
      & kubectl -n $Namespace delete secret e2e-app-secret --ignore-not-found | Out-Null
    }
  }
  Pop-Location
}
