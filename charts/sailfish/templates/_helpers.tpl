{{- define "sailfish.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "sailfish.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{- define "sailfish.selectorLabels" -}}
app.kubernetes.io/name: {{ include "sailfish.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{- define "sailfish.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{ include "sailfish.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{- define "sailfish.image" -}}
{{- if .Values.image.digest }}
{{- printf "%s@%s" .Values.image.repository .Values.image.digest }}
{{- else }}
{{- printf "%s:%s" .Values.image.repository (.Values.image.tag | default .Chart.AppVersion) }}
{{- end }}
{{- end }}

{{/* Which volumes the pod gets (SPEC H). */}}
{{- define "sailfish.localStorage" -}}
{{- if and .Values.cache.enabled (eq .Values.cache.storage.type "local") }}true{{ end }}
{{- end }}
{{- define "sailfish.s3" -}}
{{- if and .Values.cache.enabled (eq .Values.cache.storage.type "s3") }}true{{ end }}
{{- end }}
{{- define "sailfish.sqlite" -}}
{{- if and .Values.cache.enabled (eq .Values.cache.database.type "sqlite") }}true{{ end }}
{{- end }}
{{- define "sailfish.postgres" -}}
{{- if and .Values.cache.enabled (eq .Values.cache.database.type "postgres") }}true{{ end }}
{{- end }}
{{- define "sailfish.userConfig" -}}
{{- if or .Values.config .Values.existingConfigSecret }}true{{ end }}
{{- end }}
{{- define "sailfish.tokenSecretName" -}}
{{- .Values.tokenSecret.existingSecret | default (printf "%s-token" (include "sailfish.fullname" .)) }}
{{- end }}

{{/* Refuse configurations that cannot work (SPEC H1). */}}
{{- define "sailfish.validate" -}}
{{- $c := .Values.cache }}
{{- if not (has $c.storage.type (list "local" "s3")) }}
{{- fail (printf "cache.storage.type must be local or s3, got %q" $c.storage.type) }}
{{- end }}
{{- if not (has $c.database.type (list "sqlite" "postgres")) }}
{{- fail (printf "cache.database.type must be sqlite or postgres, got %q" $c.database.type) }}
{{- end }}
{{- if and $c.enabled (gt (int .Values.replicaCount) 1) (not (and (eq $c.storage.type "s3") (eq $c.database.type "postgres"))) }}
{{- fail "replicaCount > 1 needs cache.storage.type=s3 and cache.database.type=postgres (local volumes and SQLite belong to one pod), or cache.enabled=false" }}
{{- end }}
{{- if and .Values.config .Values.existingConfigSecret }}
{{- fail "set either config or existingConfigSecret, not both" }}
{{- end }}
{{- range $k := list "listen" "cache" "token_secret" "token_secret_file" }}
{{- if hasKey ($.Values.config | default dict) $k }}
{{- fail (printf "config.%s is set by the chart; remove it (see tokenSecret and cache in values.yaml)" $k) }}
{{- end }}
{{- end }}
{{- if include "sailfish.s3" . }}
{{- if not $c.storage.s3.existingSecret }}{{ fail "cache.storage.s3.existingSecret is required (a Secret with the access and secret key)" }}{{ end }}
{{- if not $c.storage.s3.bucket }}{{ fail "cache.storage.s3.bucket is required" }}{{ end }}
{{- if not $c.storage.s3.region }}{{ fail "cache.storage.s3.region is required" }}{{ end }}
{{- end }}
{{- if and (include "sailfish.postgres" .) (not $c.database.postgres.existingSecret) }}
{{- fail "cache.database.postgres.existingSecret is required (a Secret with the connection URL)" }}
{{- end }}
{{- end }}
