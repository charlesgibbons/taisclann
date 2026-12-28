{{- define "taisclann.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "taisclann.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else if contains (include "taisclann.name" .) .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name (include "taisclann.name" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "taisclann.labels" -}}
app.kubernetes.io/name: {{ include "taisclann.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version }}
{{- end -}}

{{- define "taisclann.selector" -}}
app.kubernetes.io/name: {{ include "taisclann.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: server
{{- end -}}

{{- define "taisclann.image" -}}
{{ .Values.image.repository }}:{{ .Values.image.tag | default .Chart.AppVersion }}
{{- end -}}

{{- define "taisclann.host" -}}
{{- if .Values.ingress.host -}}
{{- .Values.ingress.host -}}
{{- else -}}
{{- (urlParse (required "publicUrl is required, such as https://taisclann.example.org" .Values.publicUrl)).host | splitList ":" | first -}}
{{- end -}}
{{- end -}}

{{- define "taisclann.dbKeySecret" -}}
{{- .Values.dbKey.existingSecret | default (printf "%s-db-key" (include "taisclann.fullname" .)) -}}
{{- end -}}

{{- define "taisclann.wrappedKeySecret" -}}
{{- .Values.keyProvider.existingSecret | default (printf "%s-db-key-wrapped" (include "taisclann.fullname" .)) -}}
{{- end -}}

{{- define "taisclann.keySecret" -}}
{{- if eq .Values.keyProvider.name "env" -}}
{{- include "taisclann.dbKeySecret" . -}}
{{- else -}}
{{- include "taisclann.wrappedKeySecret" . -}}
{{- end -}}
{{- end -}}

{{- define "taisclann.serviceAccount" -}}
{{- if .Values.serviceAccount.create -}}
{{- .Values.serviceAccount.name | default (include "taisclann.fullname" .) -}}
{{- else -}}
{{- .Values.serviceAccount.name | default "default" -}}
{{- end -}}
{{- end -}}

{{- define "taisclann.setupTokenSecret" -}}
{{- .Values.setupToken.existingSecret | default (printf "%s-setup-token" (include "taisclann.fullname" .)) -}}
{{- end -}}

{{/* A hardened container: no root, read-only root file system, no capabilities. */}}
{{- define "taisclann.containerSecurity" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
runAsNonRoot: true
runAsUser: 65532
runAsGroup: 65532
capabilities:
  drop: [ALL]
seccompProfile:
  type: RuntimeDefault
{{- end -}}

{{- define "taisclann.pullSecrets" -}}
{{- $s := .Values.imagePullSecrets | default list -}}
{{- if .Values.imageCredentials.password -}}
{{- $s = append $s (dict "name" (printf "%s-registry" (include "taisclann.fullname" .))) -}}
{{- end -}}
{{- with $s }}
imagePullSecrets: {{- toYaml . | nindent 2 }}
{{- end -}}
{{- end -}}
