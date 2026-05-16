#Requires -Version 5.1
<#
.SYNOPSIS
    Health check for the EKS Security Platform.
    Run from the repo root after: kubectl context is set and AWS CLI is authenticated.
#>

$CLUSTER      = "platform-dev-eks"
$REGION       = "us-east-1"
$FALCO_NS     = "falco"
$SECURITY_NS  = "security"

$pass  = 0
$fail  = 0
$warn  = 0

function Write-Pass  { param($msg) Write-Host "  [PASS] $msg" -ForegroundColor Green;  $script:pass++ }
function Write-Fail  { param($msg) Write-Host "  [FAIL] $msg" -ForegroundColor Red;    $script:fail++ }
function Write-Warn  { param($msg) Write-Host "  [WARN] $msg" -ForegroundColor Yellow; $script:warn++ }
function Section     { param($title) Write-Host "`n== $title ==" -ForegroundColor Cyan }

# ---------------------------------------------------------------------------
Section "Kubernetes pods"

$pods = kubectl get pods -A -o json | ConvertFrom-Json
function Check-Pod {
    param($ns, $label, $name)
    $p = $pods.items | Where-Object {
        $_.metadata.namespace -eq $ns -and
        $_.metadata.labels.'app.kubernetes.io/name' -eq $label
    }
    if (-not $p) { Write-Fail "$name — no pods found"; return }
    foreach ($pod in $p) {
        $phase = $pod.status.phase
        $ready = ($pod.status.conditions | Where-Object { $_.type -eq "Ready" }).status
        if ($phase -eq "Running" -and $ready -eq "True") {
            Write-Pass "$name ($($pod.metadata.name)) — Running/Ready"
        } else {
            Write-Fail "$name ($($pod.metadata.name)) — phase=$phase ready=$ready"
        }
    }
}

Check-Pod $FALCO_NS     "falco"          "Falco"
Check-Pod $FALCO_NS     "falcosidekick"  "Falcosidekick"
Check-Pod $SECURITY_NS  "data-pipeline"  "Data-pipeline"
Check-Pod $SECURITY_NS  "agent-harness"  "Agent-harness"

# ---------------------------------------------------------------------------
Section "Falco — detecting events"

$falcoPod = kubectl -n $FALCO_NS get pods -l app.kubernetes.io/name=falco `
    -o jsonpath='{.items[0].metadata.name}' 2>$null
if ($falcoPod) {
    $recentEvents = kubectl -n $FALCO_NS logs $falcoPod -c falco --since=5m 2>$null |
        Where-Object { $_ -match '"rule"' }
    if ($recentEvents.Count -gt 0) {
        Write-Pass "Falco emitted $($recentEvents.Count) rule event(s) in the last 5 min"
    } else {
        Write-Warn "No Falco rule events in the last 5 min (cluster may be quiet)"
    }
} else {
    Write-Fail "Cannot find Falco pod"
}

# ---------------------------------------------------------------------------
Section "Falcosidekick — SQS forwarding"

$sidekickLogs = kubectl -n $FALCO_NS logs -l app.kubernetes.io/name=falcosidekick `
    --since=10m 2>$null
$sqsOk  = ($sidekickLogs | Where-Object { $_ -match "Send Message OK" }).Count
$sqsErr = ($sidekickLogs | Where-Object { $_ -match "\[ERROR\].*SQS" }).Count

if ($sqsOk -gt 0 -and $sqsErr -eq 0) {
    Write-Pass "Falcosidekick sent $sqsOk message(s) to SQS, 0 errors"
} elseif ($sqsOk -gt 0 -and $sqsErr -gt 0) {
    Write-Warn "Falcosidekick sent $sqsOk OK, $sqsErr errors (last 10 min)"
} elseif ($sqsErr -gt 0) {
    Write-Fail "Falcosidekick SQS errors: $sqsErr (last 10 min, 0 successes)"
} else {
    Write-Warn "No SQS activity in last 10 min (cluster may be quiet — trigger a kubectl exec to generate an event)"
}

# ---------------------------------------------------------------------------
Section "SQS queue"

$sqsUrl = kubectl -n $SECURITY_NS get configmap security-platform-runtime `
    -o jsonpath='{.data.EVIDENCE_QUEUE_URL}' 2>$null

if ($sqsUrl) {
    try {
        $attrs = aws sqs get-queue-attributes `
            --queue-url $sqsUrl `
            --attribute-names ApproximateNumberOfMessages NumberOfMessagesSent `
            --region $REGION 2>$null | ConvertFrom-Json
        $visible  = $attrs.Attributes.ApproximateNumberOfMessages
        $sentStat = $attrs.Attributes.NumberOfMessagesSent
        Write-Pass "SQS queue reachable — visible=$visible totalSent=$sentStat"
    } catch {
        Write-Fail "Cannot query SQS queue: $_"
    }
} else {
    Write-Fail "Cannot read EVIDENCE_QUEUE_URL from runtime ConfigMap"
}

# ---------------------------------------------------------------------------
Section "Agent-harness — processing"

$ahPod = kubectl -n $SECURITY_NS get pods -l app.kubernetes.io/name=agent-harness `
    -o jsonpath='{.items[0].metadata.name}' 2>$null
if ($ahPod) {
    $ahLogs = kubectl -n $SECURITY_NS logs $ahPod --since=10m 2>$null
    $completed = ($ahLogs | Where-Object { $_ -match '"analysis completed"' }).Count
    $ahErrors  = ($ahLogs | Where-Object { $_ -match '"level":50' }).Count
    if ($completed -gt 0) {
        Write-Pass "Agent-harness completed $completed analysis/analyses (last 10 min)"
    } else {
        Write-Warn "No completed analyses in last 10 min (no events in flight)"
    }
    if ($ahErrors -gt 0) {
        Write-Warn "Agent-harness logged $ahErrors error(s) — check: kubectl -n $SECURITY_NS logs $ahPod"
    }
} else {
    Write-Fail "Cannot find agent-harness pod"
}

# ---------------------------------------------------------------------------
Section "S3 evidence bucket"

$bucket = kubectl -n $SECURITY_NS get configmap security-platform-runtime `
    -o jsonpath='{.data.EVIDENCE_BUCKET}' 2>$null

if ($bucket) {
    try {
        $objects = aws s3api list-objects-v2 --bucket $bucket --region $REGION `
            --query 'length(Contents)' --output text 2>$null
        if ($objects -and [int]$objects -gt 0) {
            Write-Pass "S3 bucket $bucket — $objects object(s) present"

            $evidenceCount = aws s3api list-objects-v2 --bucket $bucket `
                --prefix "evidence/" --region $REGION `
                --query 'length(Contents)' --output text 2>$null
            $aiCount = aws s3api list-objects-v2 --bucket $bucket `
                --prefix "ai-results/" --region $REGION `
                --query 'length(Contents)' --output text 2>$null

            Write-Pass "  evidence/  : $evidenceCount file(s)"
            Write-Pass "  ai-results/: $aiCount file(s)"
        } else {
            Write-Warn "S3 bucket $bucket is empty — no events processed yet"
        }
    } catch {
        Write-Fail "Cannot list S3 bucket: $_"
    }
} else {
    Write-Fail "Cannot read EVIDENCE_BUCKET from runtime ConfigMap"
}

# ---------------------------------------------------------------------------
Section "IRSA — service account annotations"

function Check-IRSA {
    param($ns, $sa)
    $ann = kubectl -n $ns get sa $sa -o jsonpath='{.metadata.annotations.eks\.amazonaws\.com/role-arn}' 2>$null
    if ($ann -match "arn:aws:iam") {
        Write-Pass "SA $ns/$sa has IRSA annotation"
    } else {
        Write-Fail "SA $ns/$sa is MISSING eks.amazonaws.com/role-arn annotation"
    }
}

Check-IRSA $FALCO_NS    "falco"
Check-IRSA $FALCO_NS    "falco-falcosidekick"
Check-IRSA $SECURITY_NS "data-pipeline"
Check-IRSA $SECURITY_NS "agent-harness"
Check-IRSA $SECURITY_NS "prowler"

# ---------------------------------------------------------------------------
Section "Prowler CronJob"

$prowlerCron = kubectl -n $SECURITY_NS get cronjob prowler -o json 2>$null | ConvertFrom-Json
if ($prowlerCron) {
    $schedule = $prowlerCron.spec.schedule
    $lastRun  = $prowlerCron.status.lastScheduleTime
    Write-Pass "Prowler CronJob exists — schedule=$schedule lastRun=$lastRun"

    $prowlerJobs = kubectl -n $SECURITY_NS get jobs -l app.kubernetes.io/name=prowler `
        -o json 2>$null | ConvertFrom-Json
    if ($prowlerJobs.items.Count -gt 0) {
        $latest = $prowlerJobs.items | Sort-Object { $_.metadata.creationTimestamp } | Select-Object -Last 1
        $succeeded = $latest.status.succeeded
        $failed    = $latest.status.failed
        if ($succeeded -ge 1) {
            Write-Pass "Latest Prowler job succeeded"
        } elseif ($failed -ge 1) {
            Write-Fail "Latest Prowler job failed — check: kubectl -n $SECURITY_NS logs -l app.kubernetes.io/name=prowler"
        } else {
            Write-Warn "Latest Prowler job still running or pending"
        }
    } else {
        Write-Warn "No Prowler jobs run yet (next at scheduled time: $schedule)"
    }
} else {
    Write-Fail "Prowler CronJob not found in namespace $SECURITY_NS"
}

# ---------------------------------------------------------------------------
Section "End-to-end smoke test"

Write-Host "  Triggering a kubectl exec to generate a Falco event..." -ForegroundColor Gray
$fsPod = kubectl -n $FALCO_NS get pods -l app.kubernetes.io/name=falcosidekick `
    -o jsonpath='{.items[0].metadata.name}' 2>$null
if ($fsPod) {
    kubectl -n $FALCO_NS exec $fsPod -- ls /tmp 2>$null | Out-Null
    Write-Host "  Waiting 25s for event → Falco → Falcosidekick → SQS → agent-harness..." -ForegroundColor Gray
    Start-Sleep -Seconds 25
    $newLogs = kubectl -n $FALCO_NS logs -l app.kubernetes.io/name=falcosidekick --since=30s 2>$null
    $newOk = ($newLogs | Where-Object { $_ -match "Send Message OK" }).Count
    if ($newOk -gt 0) {
        Write-Pass "Smoke test: $newOk SQS message(s) sent after exec trigger"
    } else {
        Write-Warn "Smoke test: no new SQS messages in 25s (exec rule may have warning priority — check Falco logs)"
    }
}

# ---------------------------------------------------------------------------
Write-Host ""
Write-Host "=== Summary ===" -ForegroundColor Cyan
Write-Host "  PASS: $pass" -ForegroundColor Green
if ($warn -gt 0)  { Write-Host "  WARN: $warn" -ForegroundColor Yellow }
if ($fail -gt 0)  { Write-Host "  FAIL: $fail" -ForegroundColor Red }

if ($fail -eq 0 -and $warn -eq 0) {
    Write-Host "`n  Platform is fully operational." -ForegroundColor Green
} elseif ($fail -eq 0) {
    Write-Host "`n  Platform is operational with warnings. Review WARNs above." -ForegroundColor Yellow
} else {
    Write-Host "`n  Platform has failures. Review FAILs above." -ForegroundColor Red
    exit 1
}
