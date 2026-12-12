{{/* ---------- names and labels ---------- */}}
{{- define "agentos.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "agentos.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "agentos.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
app.kubernetes.io/name: {{ include "agentos.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/part-of: agentos
{{- end -}}

{{/* selector labels; call with (dict "ctx" . "component" "api") */}}
{{- define "agentos.selectorLabels" -}}
app.kubernetes.io/name: {{ include "agentos.name" .ctx }}
app.kubernetes.io/instance: {{ .ctx.Release.Name }}
app.kubernetes.io/component: {{ .component }}
{{- end -}}

{{- define "agentos.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "agentos.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{- define "agentos.image" -}}
{{- if .Values.image.digest -}}
{{- printf "%s@%s" .Values.image.repository .Values.image.digest -}}
{{- else -}}
{{- printf "%s:%s" .Values.image.repository (default .Chart.AppVersion .Values.image.tag) -}}
{{- end -}}
{{- end -}}

{{/* non-empty when the pods need the local master key from the Secret */}}
{{- define "agentos.needsMasterKey" -}}
{{- if or (eq .Values.kms.provider "local") .Values.kms.fallbackLocal -}}true{{- end -}}
{{- end -}}

{{/* ---------- validation: fail the render instead of deploying something unsafe ---------- */}}
{{- define "agentos.validate" -}}
{{- if not .Values.secrets.existingSecret -}}
{{- fail "secrets.existingSecret is required: create a Secret (mongo-uri, redis-url, api-token, master-key) and name it here. The chart never creates secret values." -}}
{{- end -}}
{{- if not (has .Values.kms.provider (list "local" "aws" "gcp" "azure" "vault")) -}}
{{- fail (printf "kms.provider must be one of local, aws, gcp, azure, vault (got %q)" .Values.kms.provider) -}}
{{- end -}}
{{- if and (ne .Values.kms.provider "local") (not .Values.kms.keyId) -}}
{{- fail "kms.keyId is required when kms.provider is not local" -}}
{{- end -}}
{{- if le (int .Values.securityContext.runAsUser) 0 -}}
{{- fail "securityContext.runAsUser must be a non-root uid (> 0)" -}}
{{- end -}}
{{- if le (int .Values.securityContext.runAsGroup) 0 -}}
{{- fail "securityContext.runAsGroup must be > 0" -}}
{{- end -}}
{{- if .Values.config.mockLlm -}}
{{- if not (has "mock-llm-test-only" (default (list) .Values.acknowledge)) -}}
{{- fail "config.mockLlm=true is TEST ONLY: also set acknowledge={mock-llm-test-only}" -}}
{{- end -}}
{{- end -}}
{{- if .Values.ingress.enabled -}}
{{- if not .Values.ingress.host -}}
{{- fail "ingress.host is required when ingress.enabled=true" -}}
{{- end -}}
{{- if not .Values.ingress.tls.secretName -}}
{{- fail "ingress.tls.secretName is required when ingress.enabled=true (TLS only; the chart does not create certificates)" -}}
{{- end -}}
{{- if not .Values.ingress.trustedProxies -}}
{{- fail "ingress.trustedProxies is required when ingress.enabled=true (the ingress controller addresses, used for AGENTOS_TRUSTED_PROXIES)" -}}
{{- end -}}
{{- if or (contains "://" .Values.ingress.host) (contains "/" .Values.ingress.host) (contains ":" .Values.ingress.host) (contains "*" .Values.ingress.host) -}}
{{- fail "ingress.host must be a bare hostname (no scheme, port, path or wildcard)" -}}
{{- end -}}
{{- range .Values.ingress.trustedProxies -}}
{{- if or (eq . "0.0.0.0/0") (eq . "::/0") -}}
{{- fail "ingress.trustedProxies must not trust every address (0.0.0.0/0 or ::/0)" -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- if .Values.networkPolicy.enabled -}}
{{- if not .Values.networkPolicy.mongo.peers -}}
{{- fail "networkPolicy.mongo.peers is required when networkPolicy.enabled=true (where Mongo is: pod selectors or ipBlock CIDRs)" -}}
{{- end -}}
{{- if not .Values.networkPolicy.redis.peers -}}
{{- fail "networkPolicy.redis.peers is required when networkPolicy.enabled=true (where Redis is: pod selectors or ipBlock CIDRs)" -}}
{{- end -}}
{{- end -}}
{{- if ge (int .Values.worker.graceSeconds) (int .Values.worker.terminationGracePeriodSeconds) -}}
{{- fail "worker.graceSeconds must be smaller than worker.terminationGracePeriodSeconds (the worker needs time to release its lease)" -}}
{{- end -}}
{{- if eq .Values.autoscaling.mode "keda" -}}
{{- if not .Values.autoscaling.keda.redisAddress -}}
{{- fail "autoscaling.keda.redisAddress is required when autoscaling.mode=keda" -}}
{{- end -}}
{{- else if not (has .Values.autoscaling.mode (list "none" "cpu")) -}}
{{- fail (printf "autoscaling.mode must be keda, cpu or none (got %q)" .Values.autoscaling.mode) -}}
{{- end -}}
{{- end -}}

{{/* ---------- fixed hardening (not configurable) ---------- */}}
{{- define "agentos.podSecurityContext" -}}
runAsNonRoot: true
runAsUser: {{ int .Values.securityContext.runAsUser }}
runAsGroup: {{ int .Values.securityContext.runAsGroup }}
fsGroup: {{ int .Values.securityContext.fsGroup }}
seccompProfile:
  type: RuntimeDefault
{{- end -}}

{{- define "agentos.containerSecurityContext" -}}
runAsNonRoot: true
runAsUser: {{ int .Values.securityContext.runAsUser }}
runAsGroup: {{ int .Values.securityContext.runAsGroup }}
readOnlyRootFilesystem: true
allowPrivilegeEscalation: false
privileged: false
capabilities:
  drop: ["ALL"]
seccompProfile:
  type: RuntimeDefault
{{- end -}}

{{/* ---------- environment: non-secret from the ConfigMap, secret from the existing Secret ---------- */}}
{{- define "agentos.env" -}}
- name: AGENTOS_MONGO_URI
  valueFrom:
    secretKeyRef:
      name: {{ .Values.secrets.existingSecret }}
      key: {{ .Values.secrets.keys.mongoUri }}
- name: AGENTOS_REDIS_URL
  valueFrom:
    secretKeyRef:
      name: {{ .Values.secrets.existingSecret }}
      key: {{ .Values.secrets.keys.redisUrl }}
- name: AGENTOS_API_TOKEN
  valueFrom:
    secretKeyRef:
      name: {{ .Values.secrets.existingSecret }}
      key: {{ .Values.secrets.keys.apiToken }}
{{- end -}}

{{/* non-secret settings: the ConfigMap data and the migration Job's inline env */}}
{{- define "agentos.configData" -}}
# Paths: everything writable lives in the per-pod emptyDir at /data/agentos (read-only root filesystem).
HOME: /data/agentos
AGENTOS_PROJECT: /data/agentos/project
AGENTOS_DATA_DIR: /data/agentos/data
AGENTOS_VAULT_PATH: /data/agentos/vault.json
AGENTOS_PORT: {{ .Values.api.port | quote }}
# Master key: read-only file from the existing Secret. In KMS mode without local fallback the file is
# absent and the mount is read-only, so no pod can create a key of its own.
AGENTOS_MASTER_KEY_FILE: /var/run/agentos/secrets/master.key
AGENTOS_KMS_PROVIDER: {{ .Values.kms.provider | quote }}
{{- with .Values.kms.keyId }}
AGENTOS_KMS_KEY_ID: {{ . | quote }}
{{- end }}
AGENTOS_KMS_FALLBACK_LOCAL: {{ ternary "1" "0" (.Values.kms.fallbackLocal | default false) | quote }}
{{- with .Values.kms.cacheTtlS }}
AGENTOS_KMS_CACHE_TTL_S: {{ . | quote }}
{{- end }}
{{- with .Values.kms.awsEndpoint }}
AGENTOS_KMS_AWS_ENDPOINT: {{ . | quote }}
{{- end }}
{{- with .Values.kms.vaultMount }}
AGENTOS_KMS_VAULT_MOUNT: {{ . | quote }}
{{- end }}
{{- if eq .Values.kms.provider "vault" }}
AGENTOS_KMS_VAULT_TOKEN_FILE: /var/run/agentos/secrets/kms-vault.token
{{- end }}
{{- if .Values.ingress.enabled }}
AGENTOS_TRUSTED_PROXIES: {{ join "," .Values.ingress.trustedProxies | quote }}
AGENTOS_PUBLIC_HOSTS: {{ .Values.ingress.host | quote }}
{{- if .Values.ingress.serverMode }}
# Server mode (6.6-pre): exactly this host on every route; callbacks are built from this URL.
AGENTOS_PUBLIC_URL: {{ printf "https://%s" .Values.ingress.host | quote }}
{{- else }}
# Ingress serves /hooks (and /api/v2/scim when enabled) only; those accept AGENTOS_PUBLIC_HOSTS.
{{- end }}
{{- end }}
{{- with .Values.config.internalDomains }}
AGENTOS_INTERNAL_DOMAINS: {{ . | quote }}
{{- end }}
{{- if .Values.config.mockLlm }}
AGENTOS_MOCK_LLM: "1"
{{- end }}
{{- with .Values.otel.endpoint }}
OTEL_EXPORTER_OTLP_ENDPOINT: {{ . | quote }}
{{- end }}
OTEL_SERVICE_NAME: {{ .Values.otel.serviceName | quote }}
{{- with .Values.otel.resourceAttributes }}
OTEL_RESOURCE_ATTRIBUTES: {{ . | quote }}
{{- end }}
{{- range $k, $v := .Values.config.extraEnv }}
{{ $k }}: {{ $v | quote }}
{{- end }}
{{- end -}}

{{- define "agentos.envFrom" -}}
- configMapRef:
    name: {{ include "agentos.fullname" . }}
{{- end -}}

{{- define "agentos.volumeMounts" -}}
- name: scratch
  mountPath: /data/agentos
- name: tmp
  mountPath: /tmp
- name: secret-files
  mountPath: /var/run/agentos/secrets
  readOnly: true
{{- end -}}

{{- define "agentos.volumes" -}}
{{- $items := list -}}
{{- if include "agentos.needsMasterKey" . -}}
{{- $items = append $items (dict "key" .Values.secrets.keys.masterKey "path" "master.key") -}}
{{- end -}}
{{- if eq .Values.kms.provider "vault" -}}
{{- $items = append $items (dict "key" .Values.secrets.keys.kmsVaultToken "path" "kms-vault.token") -}}
{{- end -}}
- name: scratch
  emptyDir:
    sizeLimit: {{ .Values.scratch.sizeLimit }}
- name: tmp
  emptyDir:
    sizeLimit: {{ .Values.scratch.sizeLimit }}
- name: secret-files
{{- if $items }}
  secret:
    secretName: {{ .Values.secrets.existingSecret }}
    defaultMode: 0440
    items:
{{- range $items }}
      - key: {{ .key }}
        path: {{ .path }}
{{- end }}
{{- else }}
  emptyDir:
    medium: Memory
    sizeLimit: 1Mi
{{- end }}
{{- end -}}

{{/* worker: no HTTP port; exec probes check that the heartbeat file is fresh */}}
{{- define "agentos.workerProbes" -}}
{{- $check := printf "import os, sys, time; sys.exit(0 if time.time() - os.path.getmtime('/tmp/agentos-worker-heartbeat') < %d else 1)" (int .Values.worker.heartbeatMaxAgeSeconds) -}}
startupProbe:
  exec: { command: ["python", "-c", {{ $check | quote }}] }
  periodSeconds: {{ .Values.probes.startup.periodSeconds }}
  failureThreshold: {{ .Values.probes.startup.failureThreshold }}
  timeoutSeconds: {{ .Values.probes.startup.timeoutSeconds }}
readinessProbe:
  exec: { command: ["python", "-c", {{ $check | quote }}] }
  periodSeconds: {{ .Values.probes.readiness.periodSeconds }}
  failureThreshold: {{ .Values.probes.readiness.failureThreshold }}
  timeoutSeconds: {{ .Values.probes.readiness.timeoutSeconds }}
livenessProbe:
  exec: { command: ["python", "-c", {{ $check | quote }}] }
  periodSeconds: {{ .Values.probes.liveness.periodSeconds }}
  failureThreshold: {{ .Values.probes.liveness.failureThreshold }}
  timeoutSeconds: {{ .Values.probes.liveness.timeoutSeconds }}
{{- end -}}

{{/* API probes always send Host: localhost (accepted in local and in server mode) */}}
{{- define "agentos.probes" -}}
startupProbe:
  httpGet: { path: /api/health, port: http, httpHeaders: [{ name: Host, value: localhost }] }
  periodSeconds: {{ .Values.probes.startup.periodSeconds }}
  failureThreshold: {{ .Values.probes.startup.failureThreshold }}
  timeoutSeconds: {{ .Values.probes.startup.timeoutSeconds }}
readinessProbe:
  httpGet: { path: /api/health, port: http, httpHeaders: [{ name: Host, value: localhost }] }
  periodSeconds: {{ .Values.probes.readiness.periodSeconds }}
  failureThreshold: {{ .Values.probes.readiness.failureThreshold }}
  timeoutSeconds: {{ .Values.probes.readiness.timeoutSeconds }}
livenessProbe:
  httpGet: { path: /api/health, port: http, httpHeaders: [{ name: Host, value: localhost }] }
  periodSeconds: {{ .Values.probes.liveness.periodSeconds }}
  failureThreshold: {{ .Values.probes.liveness.failureThreshold }}
  timeoutSeconds: {{ .Values.probes.liveness.timeoutSeconds }}
{{- end -}}
