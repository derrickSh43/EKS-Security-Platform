"use strict";

const crypto = require("node:crypto");
const pino = require("pino");
const k8s = require("@kubernetes/client-node");
const {
  GetObjectCommand,
  PutObjectCommand,
  S3Client
} = require("@aws-sdk/client-s3");
const {
  DeleteMessageCommand,
  ReceiveMessageCommand,
  SQSClient
} = require("@aws-sdk/client-sqs");

const log = pino({ level: process.env.LOG_LEVEL || "info" });

const config = {
  awsRegion: requiredEnv("AWS_REGION"),
  clusterName: requiredEnv("CLUSTER_NAME"),
  evidenceBucket: requiredEnv("EVIDENCE_BUCKET"),
  evidenceQueueUrl: requiredEnv("EVIDENCE_QUEUE_URL"),
  resultsPrefix: process.env.AI_RESULTS_PREFIX || "ai-results",
  dataPipelineUrl: requiredEnv("DATA_PIPELINE_URL"),
  modelProvider: process.env.MODEL_PROVIDER || "dry-run",
  modelName: process.env.MODEL_NAME || "",
  modelApiUrl: process.env.MODEL_API_URL || "https://api.openai.com/v1/responses",
  openAiApiKey: process.env.OPENAI_API_KEY || "",
  slackWebhookUrl: process.env.SLACK_WEBHOOK_URL || "",
  jiraWebhookUrl: process.env.JIRA_WEBHOOK_URL || "",
  triggerProwlerOnEvent: process.env.TRIGGER_PROWLER_ON_EVENT !== "false",
  prowlerCronJobName: process.env.PROWLER_CRONJOB_NAME || "prowler",
  namespace: process.env.POD_NAMESPACE || "security",
  pollWaitSeconds: Number(process.env.SQS_WAIT_SECONDS || 10)
};

const s3 = new S3Client({ region: config.awsRegion });
const sqs = new SQSClient({ region: config.awsRegion });
const kc = new k8s.KubeConfig();
try {
  kc.loadFromCluster();
} catch (error) {
  kc.loadFromDefault();
}
const batch = kc.makeApiClient(k8s.BatchV1Api);

main().catch((error) => {
  log.error({ err: error }, "agent-harness crashed");
  process.exit(1);
});

async function main() {
  log.info({
    queue: config.evidenceQueueUrl,
    provider: config.modelProvider,
    model: config.modelName || "unset"
  }, "agent-harness worker started");

  while (true) {
    let response;
    try {
      response = await sqs.send(new ReceiveMessageCommand({
        QueueUrl: config.evidenceQueueUrl,
        MaxNumberOfMessages: 1,
        WaitTimeSeconds: config.pollWaitSeconds,
        VisibilityTimeout: 180
      }));
    } catch (error) {
      log.error({ err: error }, "failed to receive SQS messages");
      await sleep(5000);
      continue;
    }

    for (const message of response.Messages || []) {
      try {
        await processMessage(message);
      } catch (error) {
        log.error({
          err: error,
          messageId: message.MessageId
        }, "message processing failed");
      }
    }
  }
}

async function processMessage(message) {
  const body = JSON.parse(message.Body || "{}");
  const enrichment = await enrichEvent(body);
  const evidence = enrichment.evidence_packet;
  const analysis = await analyzeEvidence(evidence);
  const resultKey = await writeResult(evidence, analysis, enrichment.evidence_s3_key);
  await maybeTriggerProwlerJob(evidence, analysis);
  await notify(evidence, analysis, resultKey, enrichment.evidence_s3_key);

  await sqs.send(new DeleteMessageCommand({
    QueueUrl: config.evidenceQueueUrl,
    ReceiptHandle: message.ReceiptHandle
  }));

  log.info({
    evidenceKey: enrichment.evidence_s3_key,
    resultKey,
    severity: analysis.severity_verdict
  }, "analysis completed");
}

async function enrichEvent(event) {
  if (event.evidence_s3_key || event.evidence_packet_id) {
    const key = event.evidence_s3_key || event.evidence_packet_id;
    return {
      evidence_s3_bucket: event.evidence_s3_bucket || config.evidenceBucket,
      evidence_s3_key: key,
      evidence_packet: await readJson(event.evidence_s3_bucket || config.evidenceBucket, key)
    };
  }

  const response = await fetch(config.dataPipelineUrl, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ event })
  });

  if (!response.ok) {
    throw new Error(`Data pipeline failed with ${response.status}: ${await response.text()}`);
  }

  return response.json();
}

async function analyzeEvidence(evidence) {
  if (config.modelProvider === "dry-run") {
    return deterministicAnalysis(evidence);
  }
  if (config.modelProvider === "openai") {
    return openAiAnalysis(evidence);
  }
  throw new Error(`Unsupported MODEL_PROVIDER: ${config.modelProvider}`);
}

async function openAiAnalysis(evidence) {
  if (!config.openAiApiKey) {
    throw new Error("OPENAI_API_KEY is required when MODEL_PROVIDER=openai");
  }
  if (!config.modelName) {
    throw new Error("MODEL_NAME is required when MODEL_PROVIDER=openai");
  }

  const response = await fetch(config.modelApiUrl, {
    method: "POST",
    headers: {
      "Authorization": `Bearer ${config.openAiApiKey}`,
      "Content-Type": "application/json"
    },
    body: JSON.stringify({
      model: config.modelName,
      input: [
        {
          role: "system",
          content: [
            {
              type: "input_text",
              text: systemPrompt()
            }
          ]
        },
        {
          role: "user",
          content: [
            {
              type: "input_text",
              text: JSON.stringify(evidence, null, 2)
            }
          ]
        }
      ],
      text: {
        format: {
          type: "json_schema",
          name: "eks_security_analysis",
          strict: true,
          schema: analysisSchema()
        }
      }
    })
  });

  if (!response.ok) {
    const text = await response.text();
    throw new Error(`Model API failed with ${response.status}: ${text}`);
  }

  const payload = await response.json();
  const text = extractResponseText(payload);
  return JSON.parse(text);
}

function deterministicAnalysis(evidence) {
  const findings = evidence.findings || [];
  const critical = findings.filter((item) => item.severity === "critical");
  const high = findings.filter((item) => item.severity === "high");
  const severity = critical.length > 0 ? "critical" : high.length > 0 ? "high" : findings.length > 0 ? "medium" : "low";
  const target = evidence.event?.resource;

  return {
    summary: `${evidence.event?.rule || "Security event"} against ${describeResource(target)}.`,
    severity_verdict: severity,
    attack_paths: evidence.candidate_attack_paths || [],
    blast_radius: summarizeBlastRadius(evidence),
    immediate_containment: [
      "Validate the actor and change window before taking action.",
      "If unauthorized, isolate the workload with a deny-all NetworkPolicy and rotate credentials referenced by the pod.",
      "Preserve the evidence packet and related audit logs."
    ],
    long_term_remediation: [
      "Reduce service account permissions to least privilege.",
      "Add ingress and egress NetworkPolicies for sensitive workloads.",
      "Review Falco and Prowler findings for recurring posture gaps."
    ],
    prevention_controls: [
      "Require break-glass approval for pod exec in production.",
      "Alert on secret list/watch and cluster-admin binding changes.",
      "Keep workload identity and RBAC review in deployment pipelines."
    ],
    slack_message: `[${severity.toUpperCase()}] ${evidence.event?.rule || "Kubernetes security event"} on ${describeResource(target)}`,
    jira_ticket: buildJiraDescription(evidence, {
      summary: `${evidence.event?.rule || "Security event"} against ${describeResource(target)}.`,
      severity_verdict: severity,
      attack_paths: evidence.candidate_attack_paths || [],
      blast_radius: summarizeBlastRadius(evidence),
      immediate_containment: [
        "Validate the actor and change window before taking action.",
        "If unauthorized, isolate the workload with a deny-all NetworkPolicy and rotate credentials referenced by the pod.",
        "Preserve the evidence packet and related audit logs."
      ],
      long_term_remediation: [
        "Reduce service account permissions to least privilege.",
        "Add ingress and egress NetworkPolicies for sensitive workloads.",
        "Review Falco and Prowler findings for recurring posture gaps."
      ],
      missing_evidence: findMissingEvidence(evidence)
    }),
    missing_evidence: findMissingEvidence(evidence)
  };
}

async function readJson(bucket, key) {
  const object = await s3.send(new GetObjectCommand({ Bucket: bucket, Key: key }));
  return JSON.parse(await object.Body.transformToString());
}

async function writeResult(evidence, analysis, evidenceKey) {
  const day = new Date().toISOString().slice(0, 10);
  const id = evidence.id || crypto.createHash("sha256").update(JSON.stringify(evidence)).digest("hex").slice(0, 24);
  const key = `${trimSlashes(config.resultsPrefix)}/${config.clusterName}/${day}/${id}.json`;
  const ticket = buildTicket(evidence, analysis, {
    evidenceKey,
    resultKey: key
  });
  await s3.send(new PutObjectCommand({
    Bucket: config.evidenceBucket,
    Key: key,
    Body: JSON.stringify({
      evidence_id: evidence.id,
      evidence_s3_key: evidenceKey,
      cluster: evidence.cluster,
      event: evidence.event,
      analysis,
      ticket,
      created_at: new Date().toISOString()
    }, null, 2),
    ContentType: "application/json"
  }));
  return key;
}

async function notify(evidence, analysis, resultKey, evidenceKey) {
  const severity = analysis.severity_verdict || "low";
  const ticket = buildTicket(evidence, analysis, {
    evidenceKey,
    resultKey
  });
  const payload = {
    severity,
    cluster: config.clusterName,
    evidence_id: evidence.id,
    evidence_s3_key: evidenceKey,
    result_s3_key: resultKey,
    summary: analysis.summary,
    slack_message: analysis.slack_message,
    jira_ticket: ticket.description,
    ticket
  };

  if (config.slackWebhookUrl && ["critical", "high"].includes(severity)) {
    await postWebhook(config.slackWebhookUrl, {
      text: analysis.slack_message || `[${severity.toUpperCase()}] ${analysis.summary}`,
      payload
    });
  }

  if (config.jiraWebhookUrl && ["critical", "high", "medium"].includes(severity)) {
    await postWebhook(config.jiraWebhookUrl, payload);
  }
}

function buildTicket(evidence, analysis, refs = {}) {
  const context = evidence.target_context || {};
  const event = evidence.event || {};
  const resource = event.resource || {};
  const severity = analysis.severity_verdict || "low";
  const findings = summarizeFindings(evidence);

  return {
    title: `[${severity.toUpperCase()}] ${event.rule || "Kubernetes security event"} - ${describeResource(resource)}`,
    severity,
    cluster: evidence.cluster?.name || config.clusterName,
    evidence_id: evidence.id || null,
    evidence_s3_key: refs.evidenceKey || null,
    result_s3_key: refs.resultKey || null,
    event: {
      rule: event.rule || "unknown",
      actor: event.actor || "unknown",
      action: event.action || "unknown",
      time: event.time || null,
      resource: {
        kind: resource.kind || "Unknown",
        namespace: resource.namespace || null,
        name: resource.name || null,
        location: describeResource(resource)
      }
    },
    affected_context: {
      owner: describeObjectRef(context.owner),
      workload: describeObjectRef(context.workload),
      pod: describeObjectRef(context.pod),
      service_account: context.identity?.serviceAccount || null,
      rbac_bindings: (context.identity?.rbac || []).map((binding) => binding.binding || binding.roleRef?.name).filter(Boolean),
      public_exposure: Boolean(context.exposure?.public),
      exposure_paths: context.exposure?.via || [],
      ingress_isolated: Boolean(context.network?.ingressIsolated),
      egress_isolated: Boolean(context.network?.egressIsolated),
      network_policies: context.network?.policies || [],
      referenced_secrets: (context.sensitive_dependencies || []).map((item) => `${item.namespace || "unknown"}/${item.name || "unknown"}`),
      security_flags: summarizeSecurityFlags(context.security)
    },
    findings,
    analysis: {
      summary: analysis.summary,
      blast_radius: analysis.blast_radius,
      attack_paths: (analysis.attack_paths || []).map((path) => path.name || "unnamed attack path"),
      immediate_containment: analysis.immediate_containment || [],
      long_term_remediation: analysis.long_term_remediation || [],
      prevention_controls: analysis.prevention_controls || [],
      missing_evidence: analysis.missing_evidence || []
    },
    description: buildJiraDescription(evidence, analysis, refs)
  };
}

function buildJiraDescription(evidence, analysis, refs = {}) {
  const event = evidence.event || {};
  const resource = event.resource || {};
  const context = evidence.target_context || {};
  const lines = [
    `Summary: ${analysis.summary || "Kubernetes security event requires investigation."}`,
    `Severity: ${analysis.severity_verdict || "low"}`,
    `Rule: ${event.rule || "unknown"}`,
    `Location: ${describeResource(resource)}`,
    `Actor: ${event.actor || "unknown"}`,
    `Action: ${event.action || "unknown"}`,
    `Cluster: ${evidence.cluster?.name || config.clusterName}`,
    `Evidence ID: ${evidence.id || "unknown"}`
  ];

  if (refs.evidenceKey) {
    lines.push(`Evidence S3 key: ${refs.evidenceKey}`);
  }
  if (refs.resultKey) {
    lines.push(`Analysis S3 key: ${refs.resultKey}`);
  }

  lines.push(
    "",
    "Affected context:",
    `- Owner: ${describeObjectRef(context.owner) || "unknown"}`,
    `- Workload: ${describeObjectRef(context.workload) || "unknown"}`,
    `- Pod: ${describeObjectRef(context.pod) || "unknown"}`,
    `- Service account: ${context.identity?.serviceAccount || "unknown"}`,
    `- Public exposure: ${context.exposure?.public ? "yes" : "no"}`,
    `- Ingress isolated: ${context.network?.ingressIsolated ? "yes" : "no"}`,
    `- Egress isolated: ${context.network?.egressIsolated ? "yes" : "no"}`,
    `- Referenced secrets: ${formatInlineList((context.sensitive_dependencies || []).map((item) => `${item.namespace || "unknown"}/${item.name || "unknown"}`))}`,
    "",
    "Findings:",
    formatBulletList(summarizeFindings(evidence).map((finding) => `[${finding.severity}] ${finding.id}: ${finding.summary}`)),
    "",
    "Blast radius:",
    analysis.blast_radius || "Not enough evidence to summarize blast radius.",
    "",
    "Immediate containment:",
    formatBulletList(analysis.immediate_containment || []),
    "",
    "Long-term remediation:",
    formatBulletList(analysis.long_term_remediation || []),
    "",
    "Missing evidence:",
    formatBulletList(analysis.missing_evidence || [])
  );

  return lines.join("\n");
}

async function postWebhook(url, payload) {
  const response = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload)
  });

  if (!response.ok) {
    throw new Error(`Webhook failed with ${response.status}: ${await response.text()}`);
  }
}

async function maybeTriggerProwlerJob(evidence, analysis) {
  if (!config.triggerProwlerOnEvent || !["critical", "high"].includes(analysis.severity_verdict)) {
    return;
  }

  const jobName = `${config.prowlerCronJobName}-ondemand-${Date.now()}`;
  const eventNamespace = evidence.event?.resource?.namespace || "";
  const labels = {
    "app.kubernetes.io/name": "prowler",
    "app.kubernetes.io/part-of": "eks-security-platform",
    "security-platform/trigger": "agent-harness"
  };
  const annotations = {
    "security-platform/evidence-id": String(evidence.id || "")
  };

  try {
    const cronJob = bodyOf(await k8sCall(
      batch,
      "readNamespacedCronJob",
      [config.prowlerCronJobName, config.namespace],
      { name: config.prowlerCronJobName, namespace: config.namespace }
    ));

    if (!cronJob?.spec?.jobTemplate?.spec) {
      throw new Error(`CronJob ${config.namespace}/${config.prowlerCronJobName} does not have a job template`);
    }

    const jobSpec = deepClone(cronJob.spec.jobTemplate.spec);
    jobSpec.template = jobSpec.template || {};
    jobSpec.template.metadata = mergeMetadata(jobSpec.template.metadata, labels, annotations);
    jobSpec.template.spec = jobSpec.template.spec || {};
    jobSpec.template.spec.restartPolicy = jobSpec.template.spec.restartPolicy || "Never";
    injectProwlerEnv(jobSpec.template.spec.containers || [], {
      PROWLER_SCAN_ID: jobName,
      PROWLER_TRIGGER_EVIDENCE_ID: String(evidence.id || ""),
      PROWLER_NAMESPACE: eventNamespace
    });

    const jobBody = {
      apiVersion: "batch/v1",
      kind: "Job",
      metadata: {
        name: jobName,
        namespace: config.namespace,
        labels,
        annotations
      },
      spec: jobSpec
    };

    await k8sCall(batch, "createNamespacedJob", [config.namespace, jobBody], {
      namespace: config.namespace,
      body: jobBody
    });
    log.info({ jobName, namespace: eventNamespace || "cluster" }, "created on-demand prowler job");
  } catch (error) {
    log.warn({ error: error.message }, "could not create on-demand prowler job");
  }
}

function injectProwlerEnv(containers, envByName) {
  const container = containers.find((item) => item.name === "prowler") || containers[0];
  if (!container) {
    return;
  }

  const env = new Map((container.env || []).map((item) => [item.name, item]));
  for (const [name, value] of Object.entries(envByName)) {
    if (value) {
      env.set(name, { name, value });
    }
  }
  container.env = Array.from(env.values());
}

function mergeMetadata(metadata = {}, labels = {}, annotations = {}) {
  return {
    ...metadata,
    labels: {
      ...(metadata.labels || {}),
      ...labels
    },
    annotations: {
      ...(metadata.annotations || {}),
      ...annotations
    }
  };
}

async function k8sCall(api, method, positionalArgs, objectArg) {
  try {
    return await api[method](objectArg);
  } catch (firstError) {
    try {
      return await api[method](...positionalArgs);
    } catch (secondError) {
      throw secondError || firstError;
    }
  }
}

function bodyOf(response) {
  return response?.body || response || null;
}

function deepClone(value) {
  return JSON.parse(JSON.stringify(value));
}

function systemPrompt() {
  return [
    "You analyze Kubernetes security events using only the provided sanitized evidence.",
    "Do not invent resources, secrets, commands, or facts.",
    "Do not ask for cluster access.",
    "Separate containment from long-term remediation.",
    "Do not include secret values.",
    "Make jira_ticket specific enough for an engineer to locate the issue, including actor, namespace/resource, evidence, risk, containment, and remediation.",
    "Return only structured JSON matching the requested schema."
  ].join(" ");
}

function analysisSchema() {
  return {
    type: "object",
    additionalProperties: false,
    required: [
      "summary",
      "severity_verdict",
      "attack_paths",
      "blast_radius",
      "immediate_containment",
      "long_term_remediation",
      "prevention_controls",
      "slack_message",
      "jira_ticket",
      "missing_evidence"
    ],
    properties: {
      summary: { type: "string" },
      severity_verdict: { type: "string", enum: ["low", "medium", "high", "critical"] },
      attack_paths: {
        type: "array",
        items: {
          type: "object",
          additionalProperties: false,
          required: ["name", "steps"],
          properties: {
            name: { type: "string" },
            steps: { type: "array", items: { type: "string" } }
          }
        }
      },
      blast_radius: { type: "string" },
      immediate_containment: { type: "array", items: { type: "string" } },
      long_term_remediation: { type: "array", items: { type: "string" } },
      prevention_controls: { type: "array", items: { type: "string" } },
      slack_message: { type: "string" },
      jira_ticket: { type: "string" },
      missing_evidence: { type: "array", items: { type: "string" } }
    }
  };
}

function extractResponseText(payload) {
  if (payload.output_text) {
    return payload.output_text;
  }
  for (const item of payload.output || []) {
    for (const content of item.content || []) {
      if (content.type === "output_text" && content.text) {
        return content.text;
      }
    }
  }
  throw new Error("Model response did not contain output text");
}

function summarizeBlastRadius(evidence) {
  const context = evidence.target_context || {};
  const parts = [];
  if (context.exposure?.public) {
    parts.push("public ingress exposure");
  }
  if (context.identity?.rbac?.length) {
    parts.push(`${context.identity.rbac.length} RBAC binding(s) for the service account`);
  }
  if (context.sensitive_dependencies?.length) {
    parts.push(`${context.sensitive_dependencies.length} referenced secret(s)`);
  }
  if (!parts.length) {
    return "Limited blast radius based on the provided evidence, but evidence is incomplete.";
  }
  return `Potential blast radius includes ${parts.join(", ")}.`;
}

function summarizeFindings(evidence) {
  return (evidence.findings || []).map((finding) => ({
    id: finding.id || "unknown-finding",
    severity: finding.severity || "unknown",
    summary: finding.summary || "No finding summary provided."
  }));
}

function describeResource(resource = {}) {
  const kind = resource?.kind || "Unknown";
  const namespace = resource?.namespace || "cluster";
  const name = resource?.name || "*";
  return resource?.namespace ? `${namespace}/${kind}/${name}` : `${kind}/${name}`;
}

function describeObjectRef(value) {
  if (!value) {
    return null;
  }
  const kind = value.kind || "Unknown";
  const namespace = value.namespace || null;
  const name = value.name || "unknown";
  return namespace ? `${namespace}/${kind}/${name}` : `${kind}/${name}`;
}

function summarizeSecurityFlags(security = {}) {
  const flags = [];
  if (security.privileged) {
    flags.push("privileged-container");
  }
  if (security.runsAsRoot) {
    flags.push("runs-as-root");
  }
  if (security.hostNetwork) {
    flags.push("host-network");
  }
  if (security.hostPID) {
    flags.push("host-pid");
  }
  if (security.hostPathMounts?.length) {
    flags.push("hostpath-mounted");
  }
  return flags;
}

function formatInlineList(items) {
  const values = (items || []).filter(Boolean);
  return values.length ? values.join(", ") : "none observed";
}

function formatBulletList(items) {
  const values = (items || []).filter(Boolean);
  if (!values.length) {
    return "- none observed";
  }
  return values.map((item) => `- ${item}`).join("\n");
}

function findMissingEvidence(evidence) {
  const missing = [];
  if (!evidence.target_context?.pod) {
    missing.push("pod context");
  }
  if (!evidence.target_context?.identity?.rbac?.length) {
    missing.push("service account RBAC details");
  }
  if (!evidence.target_context?.prowler_findings?.length) {
    missing.push("recent Prowler findings");
  }
  return missing;
}

function requiredEnv(name) {
  const value = process.env[name];
  if (!value) {
    throw new Error(`Missing required environment variable ${name}`);
  }
  return value;
}

function trimSlashes(value) {
  return String(value || "").replace(/^\/+|\/+$/g, "");
}

function sleep(ms) {
  return new Promise((resolve) => {
    setTimeout(resolve, ms);
  });
}
