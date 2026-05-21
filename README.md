# EKS Security Platform

An evidence-driven security triage platform for an existing Amazon EKS cluster.

The platform connects Kubernetes audit detections, live cluster context, posture findings, deterministic or model-backed analysis, and notification workflows into one repeatable incident pipeline. It collects the data a responder needs, turns it into ticket-ready context, and provides remediation recommendations a human can review and act on.

## Why

Kubernetes security tooling often stops at alert delivery. That creates noise without enough context for fast decisions. A security event such as secret enumeration, RBAC modification, NetworkPolicy deletion, or interactive pod access is only useful when responders can quickly see:

- which workload or namespace was involved
- which identity performed the action
- whether the target has risky exposure, RBAC, or secret dependencies
- what evidence was preserved
- which containment steps are appropriate
- what long-term fix should be assigned to an owner

This project turns EKS audit signals into structured evidence, AI-assisted recommendations, and ticket-ready triage output instead of treating them as raw telemetry.

## Goal

The goal is to provide a deployable EKS security workflow that:

- detects high-value Kubernetes audit activity with Falco
- forwards events through SQS for buffering and retry behavior
- enriches events with safe Kubernetes context
- stores evidence packets and analysis results in S3
- runs deterministic dry-run analysis by default
- optionally uses an OpenAI-compatible Responses API for model-backed analysis
- optionally sends Slack and Jira notifications
- produces ticket content with summary, severity, blast radius, missing evidence, containment guidance, and remediation recommendations
- can trigger Prowler scans for deeper follow-up

## What This Solves

- Alert fatigue from broad default Kubernetes audit rules
- Missing context during Kubernetes incident response
- Manual evidence collection after a security event
- Tickets that only say "an alert fired" without enough information to fix anything
- Fragile workers that crash on one bad message
- Unsafe or over-broad cloud/Kubernetes permissions
- Lack of a repeatable end-to-end validation test

By default, this platform loads only the custom Falco audit rules defined in Terraform. Falco's broad bundled Kubernetes audit rules are disabled because they can generate repeated findings for normal EKS-managed users such as `eks:az-poller` and `eks:coredns-autoscaler`. Set `enable_falco_default_k8s_audit_rules = true` only when you are ready to tune that wider rule set.

## Architecture

```mermaid
flowchart LR
  CW["EKS control plane audit logs<br/>CloudWatch Logs"] --> F["Falco<br/>k8saudit-eks plugin"]
  F --> FS["Falcosidekick"]
  FS --> Q["SQS evidence queue<br/>DLQ enabled"]
  Q --> AH["agent-harness<br/>worker and orchestrator"]
  AH --> DP["data-pipeline<br/>cluster context enrichment"]
  DP --> S3E["S3 evidence packets"]
  AH --> A["dry-run or model analysis"]
  A --> S3R["S3 analysis results"]
  AH --> PJ["on-demand Prowler Job"]
  P["Prowler CronJob<br/>baseline scans"] --> S3P["S3 posture findings"]
  PJ --> S3P
  S3P --> DP
  AH --> SL["Slack<br/>critical/high"]
  AH --> JI["Jira<br/>medium+"]
```

Terraform installs:

- S3 bucket for evidence packets, Prowler findings, AI results, and retained artifacts
- SQS queue and dead-letter queue for Falcosidekick events
- ECR repositories for `data-pipeline` and `agent-harness`
- IRSA roles for Falco/Falcosidekick, Prowler, `data-pipeline`, and `agent-harness`
- Falco with `k8saudit-eks` and Falcosidekick wired to SQS
- Prowler CronJob running every 6 hours by default
- `data-pipeline` Deployment and Service
- `agent-harness` Deployment with SQS consumption, Prowler Job trigger, analysis, and Slack/Jira webhook support

## Components

| Component | Main Job |
| --- | --- |
| Falco | Reads EKS audit events through the `k8saudit-eks` plugin and evaluates custom rules |
| Falcosidekick | Sends matching Falco events to SQS |
| SQS | Buffers evidence events and supports retry/DLQ behavior |
| data-pipeline | Builds sanitized evidence packets from live Kubernetes context |
| agent-harness | Consumes SQS events, calls enrichment, runs analysis, writes results, notifies, and can trigger Prowler |
| Prowler | Runs baseline and on-demand Kubernetes posture scans |
| S3 | Stores evidence packets, Prowler findings, and analysis results |

## Ticket-Ready Output

The platform is designed to produce an investigation artifact that can be attached to a ticket or sent to a responder. Each processed event can include:

- event summary and severity
- actor, action, namespace, and affected resource
- preserved S3 evidence packet
- S3 analysis result
- relevant Kubernetes context such as pod metadata, owner, service account, RBAC, exposure, NetworkPolicy coverage, and secret references
- recent Prowler findings when available
- candidate attack paths
- immediate containment recommendations
- long-term remediation recommendations
- missing evidence that a human should collect before closing the incident
- Slack message text and Jira ticket text

`agent-harness` writes a `ticket` object into each S3 analysis result and includes the same object in the Jira webhook payload. That object contains both machine-readable fields and a human-readable description so the receiving system can either render the full ticket body or map individual fields into custom ticket fields.

The AI or deterministic analyzer does not make changes to the cluster. It gives the human responder enough context and recommended next steps to fix the issue deliberately.

## Custom Detections

The default custom rule set focuses on high-value Kubernetes audit events:

- `K8s Exec Into Pod`
- `K8s Cluster Admin Binding Changed`
- `K8s Secrets Listed Or Watched`
- `K8s NetworkPolicy Deleted`

The secret-list rule has been validated end to end. The downstream pipeline also validates a synthetic exec event. The live Falco-backed `kubectl exec` rule still needs rule tuning against the raw EKS audit event shape before relying on that specific detection in production.

## Tunable Rules And Enrichment

The platform is intentionally adjustable. The default rules are a starting point, not a fixed detection catalog. Teams can change the Falco rule set to catch the actions that matter in their environment, such as RBAC changes, secret access patterns, workload mutation, NetworkPolicy deletion, or break-glass activity.

The output can also be expanded. `data-pipeline` controls what context is collected for an event, and `agent-harness` controls how that context is converted into ticket fields, summaries, containment steps, and remediation recommendations. If engineers need more detail to fix issues, the enrichment and ticket shape can be changed without replacing the whole platform.

Examples of tunable output include:

- adding owner/team labels from workloads or namespaces
- including deployment, ReplicaSet, pod, service account, and RBAC details
- adding ingress, service, and NetworkPolicy context
- adding recent Prowler findings or other scanner output
- changing Jira/Slack payload fields to match an organization's workflow
- adding rule-specific remediation text for common Kubernetes misconfigurations

## Evidence That It Produces Triage Output

Validation was run on May 16, 2026 against a dev EKS environment.

Full Falco-backed path:

```powershell
.\scripts\Invoke-E2ESimulation.ps1 -Mode FalcoAudit -AuditScenario ListSecrets -TimeoutSeconds 300
```

Result:

```text
E2E simulation passed.
Mode: FalcoAudit
Scenario: ListSecrets
Result: s3://<evidence-bucket>/ai-results/platform-dev-eks/2026-05-16/falco-dccb601280d8ded452ceed93.json
Evidence: s3://<evidence-bucket>/evidence/platform-dev-eks/2026-05-16/dccb601280d8ded452ceed93.json
Severity: medium
Summary: K8s Secrets Listed Or Watched against security-e2e-20260516201042/unknown.
```

What this means for a responder: a real Kubernetes audit action was detected, enriched, stored as evidence, and converted into a medium-severity triage result that can be used to open an investigation ticket.

Captured documentation fields:

| Field | Value |
| --- | --- |
| Evidence ID | `falco-dccb601280d8ded452ceed93` |
| Rule | `K8s Secrets Listed Or Watched` |
| Action | `list` |
| Namespace | `security-e2e-20260516201042` |
| Analysis severity | `medium` |
| Findings | `missing-ingress-isolation`, `missing-egress-isolation` |
| Missing evidence | `pod context`, `service account RBAC details`, `recent Prowler findings` |

Example ticket content from the generated result:

```text
Title: [MEDIUM] K8s Secrets Listed Or Watched - security-e2e-20260516201042/Secret/*
Summary: K8s Secrets Listed Or Watched against security-e2e-20260516201042/Secret/*.
Severity: medium
Rule: K8s Secrets Listed Or Watched
Location: security-e2e-20260516201042/Secret/*
Actor: arn:aws:iam::<account-id>:user/<user-name>
Action: list
Cluster: platform-dev-eks
Evidence ID: falco-dccb601280d8ded452ceed93
Evidence S3 key: evidence/platform-dev-eks/2026-05-16/dccb601280d8ded452ceed93.json
Analysis S3 key: ai-results/platform-dev-eks/2026-05-16/falco-dccb601280d8ded452ceed93.json

Affected context:
- Owner: unknown
- Workload: unknown
- Pod: unknown
- Service account: unknown
- Public exposure: no
- Ingress isolated: no
- Egress isolated: no
- Referenced secrets: none observed

Findings:
- [medium] missing-ingress-isolation: No NetworkPolicy was found selecting this pod for ingress isolation.
- [medium] missing-egress-isolation: No NetworkPolicy was found selecting this pod for egress isolation.

Blast radius:
Limited blast radius based on the provided evidence, but evidence is incomplete.

Immediate containment:
- Validate the actor and change window before taking action.
- If unauthorized, review the actor's permissions, rotate any exposed credentials, and preserve audit evidence.
- Check whether this secret enumeration was part of approved maintenance or deployment automation.

Long-term remediation:
- Reduce service account and human permissions to least privilege.
- Add ingress and egress NetworkPolicies for sensitive workloads.
- Review Falco and Prowler findings for recurring posture gaps.

Missing evidence:
- pod context
- service account RBAC details
- recent Prowler findings
```

The actual S3 analysis object also includes a structured `ticket` object:

```json
{
  "ticket": {
    "title": "[MEDIUM] K8s Secrets Listed Or Watched - security-e2e-20260516201042/Secret/*",
    "severity": "medium",
    "evidence_s3_key": "evidence/platform-dev-eks/2026-05-16/dccb601280d8ded452ceed93.json",
    "result_s3_key": "ai-results/platform-dev-eks/2026-05-16/falco-dccb601280d8ded452ceed93.json",
    "event": {
      "rule": "K8s Secrets Listed Or Watched",
      "actor": "arn:aws:iam::<account-id>:user/<user-name>",
      "action": "list",
      "resource": {
        "kind": "Secret",
        "namespace": "security-e2e-20260516201042",
        "name": null,
        "location": "security-e2e-20260516201042/Secret/*"
      }
    },
    "affected_context": {
      "service_account": null,
      "public_exposure": false,
      "ingress_isolated": false,
      "egress_isolated": false,
      "referenced_secrets": []
    }
  }
}
```

Downstream app pipeline:

```powershell
.\scripts\Invoke-E2ESimulation.ps1 -Mode SyntheticQueue -TimeoutSeconds 120
```

Result:

```text
E2E simulation passed.
Mode: SyntheticQueue
Scenario: SyntheticExecIntoPod
Result: s3://<evidence-bucket>/ai-results/platform-dev-eks/2026-05-16/falco-521213b7e0eb805f4dc99f07.json
Severity: high
Summary: K8s Exec Into Pod against security-e2e-20260516194524/e2e-target.
```

The synthetic queue test verifies `SQS -> agent-harness -> data-pipeline -> S3 evidence -> analysis -> S3 result`. The Falco audit test verifies `EKS audit logs -> Falco -> Falcosidekick -> SQS -> agent-harness -> data-pipeline -> S3 result`.

## Prerequisites

- An existing EKS cluster
- kubeconfig pointing at that EKS cluster
- EKS control plane audit logs enabled in CloudWatch
- IAM OIDC provider configured for IRSA
- Local tools: `terraform`, `aws`, `kubectl`, `docker`

## Install

The install uses two Terraform applies because private ECR repositories must exist before the local Docker images can be pushed.

If you used the default cluster values in `terraform.tfvars.example`, the defaults are:

- `cluster_name = "platform-dev-eks"`
- `aws_region = "us-east-1"`
- `project_name = "platform"`
- `environment = "dev"`

### 1. Create terraform.tfvars

```powershell
Copy-Item terraform.tfvars.example terraform.tfvars
```

For the first apply, keep these flags false:

```hcl
install_falco          = false
deploy_data_pipeline   = false
deploy_agent_harness   = false
enable_prowler_cronjob = false
```

### 2. Bootstrap AWS and Kubernetes Boundaries

```powershell
terraform init
terraform plan -out bootstrap.tfplan
terraform apply bootstrap.tfplan
```

This creates S3, SQS, ECR, IRSA, namespaces, service accounts, and RBAC. It does not install Falco, Prowler, `data-pipeline`, or `agent-harness` yet.

### 3. Build and Push App Images

```powershell
.\scripts\build-and-push.ps1 -Region us-east-1 -Tag 0.1.0
```

The script reads `data_pipeline_repository_url` and `agent_harness_repository_url` from Terraform outputs, then builds and pushes:

- `apps\data-pipeline`
- `apps\agent-harness`

### 4. Optional Model and Notification Secrets

Skip this step if you are starting with dry-run mode.

For model-backed analysis:

```powershell
kubectl -n security create secret generic model-api --from-literal=OPENAI_API_KEY="your-api-key"
```

For notifications:

```powershell
kubectl -n security create secret generic slack-webhook --from-literal=SLACK_WEBHOOK_URL="https://hooks.slack.com/services/..."
kubectl -n security create secret generic jira-webhook --from-literal=JIRA_WEBHOOK_URL="https://automation.atlassian.com/..."
```

### 5. Install the Running Platform

After images are pushed, set the platform flags to true:

```hcl
install_falco          = true
deploy_data_pipeline   = true
deploy_agent_harness   = true
enable_prowler_cronjob = true
platform_image_tag     = "0.1.0"

agent_harness_model_provider = "dry-run"
```

If you created optional secrets, add their names:

```hcl
agent_harness_model_provider    = "openai"
agent_harness_model_name        = "your-model-name"
agent_harness_model_secret_name = "model-api"

slack_webhook_secret_name = "slack-webhook"
jira_webhook_secret_name  = "jira-webhook"
```

Run the platform apply:

```powershell
terraform plan -out platform.tfplan
terraform apply platform.tfplan
```

### 6. Confirm It Is Running

```powershell
kubectl -n falco get pods
kubectl -n security get deploy,svc,cronjob
```

## Verification

Run the default full-platform E2E check:

```powershell
.\scripts\Invoke-E2ESimulation.ps1 -ReportPath .\e2e-report.json
```

By default, this creates a temporary namespace and pod, runs `kubectl get secrets`, and validates the full audit-to-result path. The report file contains the S3 evidence key, S3 result key, event fields, findings, and analysis summary for documentation.

Run the downstream-only synthetic queue check:

```powershell
.\scripts\Invoke-E2ESimulation.ps1 -Mode SyntheticQueue -TimeoutSeconds 120 -ReportPath .\e2e-synthetic-report.json
```

Run a rule-specific Falco audit check:

```powershell
.\scripts\Invoke-E2ESimulation.ps1 -Mode FalcoAudit -AuditScenario ExecIntoPod -TimeoutSeconds 900
```

If Slack or Jira webhooks are configured, the script stops before sending events unless you pass `-AllowNotifications`.

Check Prowler output:

```powershell
kubectl -n security create job --from=cronjob/prowler prowler-manual-test
$bucket = terraform output -raw evidence_bucket_name
aws s3 ls "s3://$bucket/prowler/" --recursive
```

Check queue wiring:

```powershell
$queue = terraform output -raw evidence_queue_url
aws sqs get-queue-attributes --queue-url $queue --attribute-names ApproximateNumberOfMessages ApproximateNumberOfMessagesNotVisible
```

## Access Boundaries

| Component | Kubernetes Access | AWS Access |
| --- | --- | --- |
| Falco/Falcosidekick | Reads EKS audit events through CloudWatch plugin | CloudWatch read, SQS send |
| Prowler | Read-only Kubernetes RBAC | S3 write, optional SecurityAudit policy |
| data-pipeline | Read-only selected Kubernetes resources | S3 read/write |
| agent-harness | Namespaced Job/CronJob orchestration | SQS consume, S3 read/write |

IRSA trust uses exact service account subjects. Falco includes an explicit second subject for Falcosidekick. The app containers and Prowler are pinned to numeric UID/GID `1000` for non-root Kubernetes admission.

## Current Follow-Ups

- Tune and re-test the live Falco `K8s Exec Into Pod` rule against raw EKS audit log fields.
- Add rule-specific E2E scenarios for ClusterRoleBinding changes and NetworkPolicy deletion.
- Decide whether Slack/Jira test notifications should be isolated behind dedicated test webhooks.

## State Separation

Run cluster creation or modification commands from the cluster Terraform directory.

Run security platform commands from this directory.

Do not point the EKS cluster Terraform and this security platform Terraform at the same state file or backend key.


Future update path(not done)
```mermaid
flowchart TD
  subgraph C["Cluster Fleet"]
    C1["EKS Cluster 1"]
    C2["EKS Cluster 2"]
    CN["EKS Cluster N"]

    F["Falco k8saudit rules<br/>control-plane events"]
    P["Prowler<br/>posture checks"]
    V["Vulnerability scanners<br/>Inspector / Trivy / Grype"]
    I["Inventory collectors<br/>K8s, AWS, IAM, assets"]
  end

  subgraph L["Local Cluster Processing"]
    NF["Normalize events/findings"]
    FIL["Filter noisy data"]
    ENR0["Attach cluster/account/region identity"]
  end

  subgraph A["Central Security Account"]
    S3["S3 evidence lake<br/>raw + normalized evidence"]
    Q1["SQS raw-events"]
    Q2["SQS normalized-findings"]
    Q3["SQS enrichment-jobs"]
    Q4["SQS ai-candidates"]
    Q5["SQS notification-tickets"]

    DDB["DynamoDB<br/>dedupe, finding state,<br/>identity state, TTL scratch"]
    IDX["Search / Analytics<br/>OpenSearch or Athena"]
  end

  subgraph E["Enrichment + Validation"]
    ID["Identity resolver<br/>IAM, STS, RBAC, IRSA,<br/>EKS access entries"]
    CTX["Context enricher<br/>workloads, secrets, exposure,<br/>network policies, owners"]
    RISK["Deterministic risk engine<br/>rules, scoring, grouping"]
    VAL["Validator<br/>confirms AI-derived findings<br/>against exact evidence"]
  end

  subgraph AI["AI Pattern Discovery"]
    BATCH["Candidate bundler<br/>compact clean facts"]
    MODEL["OpenAI analysis<br/>pattern matching + derived issues"]
    HYP["AI-derived findings<br/>proposed / validated / rejected"]
  end

  subgraph O["Human Output"]
    FIND["Normalized Finding objects"]
    MD["Human-readable markdown"]
    TIX["Jira / ServiceNow tickets"]
    SLK["Slack alerts"]
    DASH["Dashboards / reports"]
  end

  C1 --> F
  C2 --> F
  CN --> F
  C1 --> P
  C2 --> P
  CN --> P
  C1 --> V
  C2 --> V
  CN --> V
  C1 --> I
  C2 --> I
  CN --> I

  F --> NF
  P --> NF
  V --> NF
  I --> NF
  NF --> FIL
  FIL --> ENR0

  ENR0 --> S3
  ENR0 --> Q1

  Q1 --> Q2
  Q2 --> Q3
  Q3 --> ID
  Q3 --> CTX

  ID --> DDB
  CTX --> DDB
  ID --> RISK
  CTX --> RISK
  S3 --> RISK
  DDB --> RISK

  RISK --> FIND
  RISK --> BATCH
  BATCH --> Q4
  Q4 --> MODEL
  MODEL --> HYP
  HYP --> VAL
  VAL --> FIND

  FIND --> DDB
  FIND --> S3
  FIND --> IDX
  FIND --> Q5

  Q5 --> MD
  Q5 --> TIX
  Q5 --> SLK
  IDX --> DASH
```
