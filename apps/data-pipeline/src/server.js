"use strict";

const crypto = require("node:crypto");
const express = require("express");
const pino = require("pino");
const k8s = require("@kubernetes/client-node");
const {
  GetObjectCommand,
  ListObjectsV2Command,
  PutObjectCommand,
  S3Client
} = require("@aws-sdk/client-s3");

const log = pino({ level: process.env.LOG_LEVEL || "info" });

const config = {
  awsRegion: requiredEnv("AWS_REGION"),
  clusterName: requiredEnv("CLUSTER_NAME"),
  evidenceBucket: requiredEnv("EVIDENCE_BUCKET"),
  evidencePrefix: process.env.EVIDENCE_PREFIX || "evidence",
  prowlerFindingsPrefix: process.env.PROWLER_FINDINGS_PREFIX || "prowler",
  enrichPath: process.env.ENRICH_PATH || "/enrich",
  port: Number(process.env.PORT || 8080)
};

const s3 = new S3Client({ region: config.awsRegion });

const kc = new k8s.KubeConfig();
try {
  kc.loadFromCluster();
} catch (error) {
  kc.loadFromDefault();
}

const core = kc.makeApiClient(k8s.CoreV1Api);
const appsApi = kc.makeApiClient(k8s.AppsV1Api);
const networking = kc.makeApiClient(k8s.NetworkingV1Api);
const rbac = kc.makeApiClient(k8s.RbacAuthorizationV1Api);

const app = express();
app.use(express.json({ limit: "1mb" }));

app.get("/healthz", (_req, res) => res.status(200).json({ ok: true }));
app.get("/readyz", (_req, res) => res.status(200).json({ ok: true }));

app.post(config.enrichPath, async (req, res, next) => {
  try {
    const alert = normalizeFalcoAlert(req.body.event || req.body);
    const targetContext = await collectTargetContext(alert);
    const deterministicFindings = buildDeterministicFindings(alert, targetContext);
    const candidateAttackPaths = buildAttackPaths(alert, targetContext, deterministicFindings);
    const evidencePacket = buildEvidencePacket(alert, targetContext, deterministicFindings, candidateAttackPaths);
    const evidenceKey = await writeEvidencePacket(evidencePacket);

    const response = {
      evidence_packet_id: evidencePacket.id,
      evidence_s3_bucket: config.evidenceBucket,
      evidence_s3_key: evidenceKey,
      cluster: config.clusterName,
      severity: evidencePacket.event.severity,
      dedupe_key: evidencePacket.dedupe_key,
      evidence_packet: evidencePacket
    };

    log.info({ evidenceKey, rule: alert.rule, severity: alert.severity }, "evidence packet written");
    res.status(200).json(response);
  } catch (error) {
    next(error);
  }
});

app.use((error, _req, res, _next) => {
  log.error({ error }, "request failed");
  res.status(500).json({ error: "data-pipeline failed to process alert" });
});

app.listen(config.port, () => {
  log.info({ port: config.port, path: config.enrichPath }, "data-pipeline listening");
});

function requiredEnv(name) {
  const value = process.env[name];
  if (!value) {
    throw new Error(`Missing required environment variable ${name}`);
  }
  return value;
}

function normalizeFalcoAlert(body) {
  const fields = body.output_fields || body.fields || {};
  const time = body.time || body.timestamp || new Date().toISOString();
  const resourceKind = normalizeResourceKind(first(
    fields["ka.target.resource"],
    fields["k8s.resource"],
    fields.resource,
    body.resource
  ));
  const resourceName = first(
    fields["ka.target.name"],
    fields["k8s.pod.name"],
    fields["k8s.ns.name"],
    fields.resource_name,
    body.resource_name,
    body.resource?.name
  );
  const namespace = first(
    fields["ka.target.namespace"],
    fields["k8s.ns.name"],
    fields.namespace,
    body.namespace,
    body.resource?.namespace
  );
  const actor = first(
    fields["ka.user.name"],
    fields.user,
    body.user,
    body.actor,
    "unknown"
  );
  const action = [fields["ka.verb"], fields["ka.target.resource"], fields["ka.target.subresource"]]
    .filter(Boolean)
    .join(" ") || body.output || "unknown";
  const severity = normalizeSeverity(body.priority || body.severity || "notice");
  const rule = body.rule || body.rule_name || "unknown falco rule";
  const dedupeKey = hashParts(config.clusterName, rule, namespace || "cluster", resourceKind || "unknown", resourceName || "unknown", String(time).slice(0, 16));

  return {
    id: `falco-${dedupeKey}`,
    source: "falco",
    rule,
    severity,
    actor,
    action,
    resource: {
      kind: resourceKind,
      namespace: namespace || null,
      name: resourceName || null
    },
    time,
    output: body.output || null,
    fields: sanitizeObject(fields),
    raw: sanitizeObject(body),
    dedupeKey
  };
}

async function collectTargetContext(alert) {
  const context = {
    owner: null,
    workload: null,
    pod: null,
    identity: {
      serviceAccount: null,
      rbac: []
    },
    exposure: {
      public: false,
      via: [],
      hosts: [],
      tls: false
    },
    network: {
      ingressIsolated: false,
      egressIsolated: false,
      policies: []
    },
    sensitive_dependencies: [],
    security: {
      privileged: false,
      runsAsRoot: null,
      hostNetwork: false,
      hostPID: false,
      hostPathMounts: []
    },
    prowler_findings: []
  };

  if (!alert.resource.namespace || !alert.resource.name) {
    return context;
  }

  const pod = alert.resource.kind === "Pod"
    ? await readPod(alert.resource.namespace, alert.resource.name)
    : null;

  if (!pod) {
    return context;
  }

  context.pod = summarizePod(pod);
  context.owner = summarizeOwner(pod);
  context.workload = await findWorkloadOwner(alert.resource.namespace, context.owner);
  context.identity.serviceAccount = `${alert.resource.namespace}/${pod.spec?.serviceAccountName || "default"}`;
  context.identity.rbac = await collectServiceAccountRbac(alert.resource.namespace, pod.spec?.serviceAccountName || "default");
  context.sensitive_dependencies = collectSecretReferences(pod);
  context.security = collectPodSecurity(pod);
  context.exposure = await collectExposure(alert.resource.namespace, pod);
  context.network = await collectNetworkPolicyContext(alert.resource.namespace, pod);
  context.prowler_findings = await loadLatestProwlerFindings();

  return sanitizeObject(context);
}

async function readPod(namespace, name) {
  return bodyOf(await k8sCall(core, "readNamespacedPod", [name, namespace], { name, namespace }));
}

async function findWorkloadOwner(namespace, owner) {
  if (!owner) {
    return null;
  }
  if (owner.kind === "ReplicaSet") {
    const replicaSet = bodyOf(await k8sCall(appsApi, "readNamespacedReplicaSet", [owner.name, namespace], { name: owner.name, namespace }));
    const deploymentOwner = summarizeOwner(replicaSet);
    if (deploymentOwner?.kind === "Deployment") {
      const deployment = bodyOf(await k8sCall(appsApi, "readNamespacedDeployment", [deploymentOwner.name, namespace], { name: deploymentOwner.name, namespace }));
      return summarizeWorkload(deployment, "Deployment");
    }
    return summarizeWorkload(replicaSet, "ReplicaSet");
  }
  if (owner.kind === "Deployment") {
    return summarizeWorkload(bodyOf(await k8sCall(appsApi, "readNamespacedDeployment", [owner.name, namespace], { name: owner.name, namespace })), "Deployment");
  }
  if (owner.kind === "DaemonSet") {
    return summarizeWorkload(bodyOf(await k8sCall(appsApi, "readNamespacedDaemonSet", [owner.name, namespace], { name: owner.name, namespace })), "DaemonSet");
  }
  if (owner.kind === "StatefulSet") {
    return summarizeWorkload(bodyOf(await k8sCall(appsApi, "readNamespacedStatefulSet", [owner.name, namespace], { name: owner.name, namespace })), "StatefulSet");
  }
  return owner;
}

async function collectServiceAccountRbac(namespace, serviceAccountName) {
  const roleBindings = bodyOf(await k8sCall(rbac, "listNamespacedRoleBinding", [namespace], { namespace }))?.items || [];
  const clusterRoleBindings = bodyOf(await k8sCall(rbac, "listClusterRoleBinding", [], {}))?.items || [];
  const matches = [];

  for (const binding of roleBindings) {
    if (subjectsIncludeServiceAccount(binding.subjects, namespace, serviceAccountName)) {
      matches.push({
        scope: "namespace",
        namespace,
        binding: binding.metadata?.name,
        roleRef: binding.roleRef,
        rules: await readRulesForRoleRef(namespace, binding.roleRef)
      });
    }
  }

  for (const binding of clusterRoleBindings) {
    if (subjectsIncludeServiceAccount(binding.subjects, namespace, serviceAccountName)) {
      matches.push({
        scope: "cluster",
        binding: binding.metadata?.name,
        roleRef: binding.roleRef,
        rules: await readRulesForRoleRef(namespace, binding.roleRef)
      });
    }
  }

  return matches;
}

async function readRulesForRoleRef(namespace, roleRef) {
  if (!roleRef) {
    return [];
  }
  if (roleRef.kind === "ClusterRole") {
    const role = bodyOf(await k8sCall(rbac, "readClusterRole", [roleRef.name], { name: roleRef.name }));
    return summarizeRules(role?.rules || []);
  }
  if (roleRef.kind === "Role") {
    const role = bodyOf(await k8sCall(rbac, "readNamespacedRole", [roleRef.name, namespace], { name: roleRef.name, namespace }));
    return summarizeRules(role?.rules || []);
  }
  return [];
}

async function collectExposure(namespace, pod) {
  const services = bodyOf(await k8sCall(core, "listNamespacedService", [namespace], { namespace }))?.items || [];
  const ingresses = bodyOf(await k8sCall(networking, "listNamespacedIngress", [namespace], { namespace }))?.items || [];
  const labels = pod.metadata?.labels || {};
  const selectedServices = services.filter((service) => selectorMatches(service.spec?.selector || {}, labels));
  const selectedServiceNames = new Set(selectedServices.map((service) => service.metadata?.name));
  const via = selectedServices.map((service) => `Service:${namespace}/${service.metadata?.name}`);
  const hosts = [];
  let tls = false;

  for (const ingress of ingresses) {
    const referenced = ingressReferencesServices(ingress, selectedServiceNames);
    if (referenced) {
      via.push(`Ingress:${namespace}/${ingress.metadata?.name}`);
      for (const rule of ingress.spec?.rules || []) {
        if (rule.host) {
          hosts.push(rule.host);
        }
      }
      tls = tls || Boolean(ingress.spec?.tls?.length);
    }
  }

  return {
    public: hosts.length > 0,
    via,
    hosts,
    tls
  };
}

async function collectNetworkPolicyContext(namespace, pod) {
  const policies = bodyOf(await k8sCall(networking, "listNamespacedNetworkPolicy", [namespace], { namespace }))?.items || [];
  const labels = pod.metadata?.labels || {};
  const selected = policies.filter((policy) => selectorMatches(policy.spec?.podSelector?.matchLabels || {}, labels));
  return {
    ingressIsolated: selected.some((policy) => (policy.spec?.policyTypes || []).includes("Ingress")),
    egressIsolated: selected.some((policy) => (policy.spec?.policyTypes || []).includes("Egress")),
    policies: selected.map((policy) => `${namespace}/${policy.metadata?.name}`)
  };
}

async function loadLatestProwlerFindings() {
  try {
    const prefix = trimSlashes(config.prowlerFindingsPrefix);
    const listed = await s3.send(new ListObjectsV2Command({
      Bucket: config.evidenceBucket,
      Prefix: prefix ? `${prefix}/` : undefined,
      MaxKeys: 50
    }));
    const latest = (listed.Contents || [])
      .filter((item) => item.Key && item.Key.endsWith(".json"))
      .sort((a, b) => new Date(b.LastModified || 0) - new Date(a.LastModified || 0))[0];

    if (!latest?.Key) {
      return [];
    }

    const object = await s3.send(new GetObjectCommand({ Bucket: config.evidenceBucket, Key: latest.Key }));
    const text = await object.Body.transformToString();
    const parsed = JSON.parse(text);
    return Array.isArray(parsed) ? parsed.slice(0, 25) : [parsed].slice(0, 25);
  } catch (error) {
    log.warn({ error: error.message }, "could not load latest Prowler findings");
    return [];
  }
}

function buildDeterministicFindings(alert, context) {
  const findings = [];
  const rbacText = JSON.stringify(context.identity?.rbac || []).toLowerCase();

  if (context.exposure?.public) {
    findings.push(finding("public-exposure", "high", "Target workload appears reachable through an Ingress.", context.exposure));
  }
  if (!context.network?.ingressIsolated) {
    findings.push(finding("missing-ingress-isolation", "medium", "No NetworkPolicy was found selecting this pod for ingress isolation.", context.network));
  }
  if (!context.network?.egressIsolated) {
    findings.push(finding("missing-egress-isolation", "medium", "No NetworkPolicy was found selecting this pod for egress isolation.", context.network));
  }
  if (context.security?.privileged) {
    findings.push(finding("privileged-container", "critical", "At least one container is privileged.", context.security));
  }
  if (context.security?.hostNetwork || context.security?.hostPID) {
    findings.push(finding("host-namespace-use", "high", "The pod uses host network or host PID namespace.", context.security));
  }
  if (context.security?.hostPathMounts?.length) {
    findings.push(finding("hostpath-mounted", "high", "The pod mounts hostPath volumes.", context.security.hostPathMounts));
  }
  if (context.sensitive_dependencies?.length) {
    findings.push(finding("secret-references", "medium", "The pod references Kubernetes Secrets by name and key.", context.sensitive_dependencies));
  }
  if (rbacText.includes("cluster-admin")) {
    findings.push(finding("cluster-admin-binding", "critical", "The pod service account appears bound to cluster-admin.", context.identity.rbac));
  }
  if (alert.rule.toLowerCase().includes("exec")) {
    findings.push(finding("interactive-exec", "high", "The triggering event was an interactive exec into a running container.", alert.resource));
  }

  return findings;
}

function buildAttackPaths(alert, context, findings) {
  const paths = [];
  if (alert.rule.toLowerCase().includes("exec") && context.sensitive_dependencies?.length) {
    paths.push({
      name: "exec-to-secret-access",
      steps: [
        "Actor execs into the target pod.",
        "Actor inspects mounted environment or filesystem references.",
        "Actor identifies referenced Kubernetes Secret names and keys.",
        "Actor uses workload permissions or in-pod credentials to attempt lateral movement."
      ]
    });
  }
  if (findings.some((item) => item.id === "cluster-admin-binding")) {
    paths.push({
      name: "service-account-to-cluster-admin",
      steps: [
        "Actor reaches workload identity from the running pod.",
        "Workload service account is bound to cluster-admin.",
        "Actor can enumerate or mutate cluster-wide resources if credentials are available."
      ]
    });
  }
  if (context.exposure?.public && !context.network?.ingressIsolated) {
    paths.push({
      name: "public-workload-without-network-isolation",
      steps: [
        "Workload is reachable through public ingress.",
        "No ingress NetworkPolicy selects the pod.",
        "Compromise has fewer in-cluster network controls limiting follow-on movement."
      ]
    });
  }
  return paths;
}

function buildEvidencePacket(alert, targetContext, findings, attackPaths) {
  return sanitizeObject({
    id: alert.id,
    task: "Analyze this Kubernetes security event using only the provided evidence.",
    cluster: {
      name: config.clusterName,
      environment: process.env.ENVIRONMENT || null,
      region: config.awsRegion
    },
    event: {
      source: alert.source,
      rule: alert.rule,
      severity: alert.severity,
      actor: alert.actor,
      action: alert.action,
      resource: alert.resource,
      time: alert.time,
      output: alert.output
    },
    target_context: targetContext,
    findings,
    candidate_attack_paths: attackPaths,
    dedupe_key: alert.dedupeKey,
    created_at: new Date().toISOString()
  });
}

async function writeEvidencePacket(packet) {
  const day = new Date().toISOString().slice(0, 10);
  const key = `${trimSlashes(config.evidencePrefix)}/${config.clusterName}/${day}/${packet.dedupe_key}.json`;
  await s3.send(new PutObjectCommand({
    Bucket: config.evidenceBucket,
    Key: key,
    Body: JSON.stringify(packet, null, 2),
    ContentType: "application/json"
  }));
  return key;
}

function collectSecretReferences(pod) {
  const refs = [];
  for (const volume of pod.spec?.volumes || []) {
    if (volume.secret?.secretName) {
      refs.push({
        kind: "Secret",
        namespace: pod.metadata?.namespace,
        name: volume.secret.secretName,
        keys: (volume.secret.items || []).map((item) => item.key).filter(Boolean),
        via: `volume:${volume.name}`
      });
    }
  }
  for (const container of [...(pod.spec?.containers || []), ...(pod.spec?.initContainers || [])]) {
    for (const env of container.env || []) {
      if (env.valueFrom?.secretKeyRef?.name) {
        refs.push({
          kind: "Secret",
          namespace: pod.metadata?.namespace,
          name: env.valueFrom.secretKeyRef.name,
          keys: [env.valueFrom.secretKeyRef.key].filter(Boolean),
          via: `env:${container.name}/${env.name}`
        });
      }
    }
    for (const envFrom of container.envFrom || []) {
      if (envFrom.secretRef?.name) {
        refs.push({
          kind: "Secret",
          namespace: pod.metadata?.namespace,
          name: envFrom.secretRef.name,
          keys: [],
          via: `envFrom:${container.name}`
        });
      }
    }
  }
  return refs;
}

function collectPodSecurity(pod) {
  const containers = [...(pod.spec?.containers || []), ...(pod.spec?.initContainers || [])];
  return {
    privileged: containers.some((container) => container.securityContext?.privileged === true),
    runsAsRoot: pod.spec?.securityContext?.runAsUser === 0 || containers.some((container) => container.securityContext?.runAsUser === 0),
    hostNetwork: Boolean(pod.spec?.hostNetwork),
    hostPID: Boolean(pod.spec?.hostPID),
    hostPathMounts: (pod.spec?.volumes || [])
      .filter((volume) => volume.hostPath)
      .map((volume) => ({ name: volume.name, path: volume.hostPath.path, type: volume.hostPath.type || null }))
  };
}

function summarizePod(pod) {
  return {
    kind: "Pod",
    namespace: pod.metadata?.namespace,
    name: pod.metadata?.name,
    labels: pod.metadata?.labels || {},
    annotations: keepSafeAnnotations(pod.metadata?.annotations || {}),
    nodeName: pod.spec?.nodeName || null,
    serviceAccountName: pod.spec?.serviceAccountName || "default",
    containers: (pod.spec?.containers || []).map((container) => ({
      name: container.name,
      image: container.image,
      securityContext: container.securityContext || {}
    })),
    phase: pod.status?.phase || null
  };
}

function summarizeOwner(resource) {
  const owner = resource?.metadata?.ownerReferences?.[0];
  if (!owner) {
    return null;
  }
  return {
    kind: owner.kind,
    name: owner.name
  };
}

function summarizeWorkload(workload, fallbackKind) {
  if (!workload) {
    return null;
  }
  return {
    kind: workload.kind || fallbackKind,
    namespace: workload.metadata?.namespace,
    name: workload.metadata?.name,
    labels: workload.metadata?.labels || {},
    annotations: keepSafeAnnotations(workload.metadata?.annotations || {}),
    replicas: workload.spec?.replicas || null
  };
}

function summarizeRules(rules) {
  return rules.map((rule) => ({
    apiGroups: rule.apiGroups || [],
    resources: rule.resources || [],
    verbs: rule.verbs || [],
    resourceNames: rule.resourceNames || []
  }));
}

function subjectsIncludeServiceAccount(subjects = [], namespace, name) {
  return subjects.some((subject) => {
    if (subject.kind !== "ServiceAccount") {
      return false;
    }
    return subject.name === name && (subject.namespace || namespace) === namespace;
  });
}

function selectorMatches(selector, labels) {
  const entries = Object.entries(selector || {});
  if (entries.length === 0) {
    return false;
  }
  return entries.every(([key, value]) => labels[key] === value);
}

function ingressReferencesServices(ingress, serviceNames) {
  for (const rule of ingress.spec?.rules || []) {
    for (const path of rule.http?.paths || []) {
      if (serviceNames.has(path.backend?.service?.name)) {
        return true;
      }
    }
  }
  return serviceNames.has(ingress.spec?.defaultBackend?.service?.name);
}

async function k8sCall(api, method, positionalArgs, objectArg) {
  try {
    return await api[method](objectArg);
  } catch (firstError) {
    if (isNotFound(firstError)) {
      return null;
    }
    try {
      return await api[method](...positionalArgs);
    } catch (secondError) {
      if (isNotFound(secondError)) {
        return null;
      }
      throw secondError;
    }
  }
}

function bodyOf(response) {
  return response?.body || response || null;
}

function isNotFound(error) {
  return error?.statusCode === 404 || error?.response?.statusCode === 404 || error?.body?.code === 404;
}

function sanitizeObject(value) {
  if (Array.isArray(value)) {
    return value.map(sanitizeObject);
  }
  if (!value || typeof value !== "object") {
    return value;
  }
  const result = {};
  for (const [key, nested] of Object.entries(value)) {
    if (["managedFields", "resourceVersion", "uid", "selfLink"].includes(key)) {
      continue;
    }
    if (/token|secret|password|passwd|authorization|cookie|private.?key|certificate|connection.?string|stringData/i.test(key)) {
      result[key] = "[REDACTED]";
      continue;
    }
    if (key === "data" && value.kind === "Secret") {
      result[key] = "[REDACTED]";
      continue;
    }
    result[key] = sanitizeObject(nested);
  }
  return result;
}

function keepSafeAnnotations(annotations) {
  const safe = {};
  for (const [key, value] of Object.entries(annotations || {})) {
    if (key.includes("kubectl.kubernetes.io/last-applied-configuration")) {
      continue;
    }
    if (key.includes("eks.amazonaws.com/role-arn") || key.includes("kubernetes.io/ingress")) {
      safe[key] = value;
    }
  }
  return safe;
}

function finding(id, severity, summary, evidence) {
  return { id, severity, summary, evidence: sanitizeObject(evidence) };
}

function normalizeResourceKind(value) {
  const normalized = String(value || "").toLowerCase();
  if (normalized === "pods" || normalized === "pod") {
    return "Pod";
  }
  if (normalized === "deployments" || normalized === "deployment") {
    return "Deployment";
  }
  if (normalized === "clusterrolebindings") {
    return "ClusterRoleBinding";
  }
  if (normalized === "secrets") {
    return "Secret";
  }
  if (normalized === "networkpolicies") {
    return "NetworkPolicy";
  }
  return value || "Unknown";
}

function normalizeSeverity(value) {
  const normalized = String(value || "").toLowerCase();
  if (["emergency", "alert", "critical", "crit"].includes(normalized)) {
    return "critical";
  }
  if (["error", "err", "high"].includes(normalized)) {
    return "high";
  }
  if (["warning", "warn", "medium"].includes(normalized)) {
    return "medium";
  }
  return "low";
}

function hashParts(...parts) {
  return crypto.createHash("sha256").update(parts.join("|")).digest("hex").slice(0, 24);
}

function first(...values) {
  return values.find((value) => value !== undefined && value !== null && value !== "");
}

function trimSlashes(value) {
  return String(value || "").replace(/^\/+|\/+$/g, "");
}
