{{/* These labels say nothing about Busybody, because attackers may read them. */}}
{{- define "agent.selector" -}}
app.kubernetes.io/name: agent
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{- define "agent.labels" -}}
{{ include "agent.selector" . }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{/* The digest is only right for the image it was made for. A copy in another registry can have another one. */}}
{{- define "agent.image" -}}
{{ .Values.image.repository }}:{{ .Values.image.tag | default .Chart.AppVersion }}
{{- if and .Chart.Annotations.imageDigest (not .Values.image.tag) (eq .Values.image.repository "ghcr.io/busybody-dev/agent") -}}
@{{ .Chart.Annotations.imageDigest }}
{{- end }}
{{- end }}
