# Platform Apps

This directory contains the custom containers Terraform deploys into the existing EKS cluster.

## data-pipeline

`data-pipeline` is the cluster-aware enrichment service.

It:

- accepts Falco event payloads from `agent-harness`
- reads live Kubernetes context through read-only RBAC
- avoids reading Secret data
- loads the latest Prowler JSON findings from S3
- builds a sanitized evidence packet
- writes the evidence packet to S3

## agent-harness

`agent-harness` is the SQS consumer, orchestrator, AI worker, and notifier.

It:

- consumes Falco/Falcosidekick messages from SQS
- calls `data-pipeline` for enrichment
- can trigger an on-demand Prowler Job from the managed Prowler CronJob template
- runs deterministic dry-run analysis or calls an OpenAI-compatible Responses API
- writes analysis results to S3
- routes critical/high events to Slack and medium-or-higher events to Jira when webhook secrets are configured

## Build

After Terraform creates the ECR repositories:

```powershell
cd C:\Users\derri\Downloads\Kubernetes\EKS-Security-Platform
.\scripts\build-and-push.ps1 -Region us-east-1 -Tag 0.1.0
```
