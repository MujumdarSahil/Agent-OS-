// src/api/compliance.ts — 6.3 compliance API client (/api/v2/compliance)

import { api } from './client'

export interface DataMapEntry {
  flow_id: string
  flow_name: string
  version: number
  environment: string
  in_production: boolean
  sink_node_id: string
  sink_type: string
  side_effect: string
  destination: string
  data_sources: string[]
  label_integrity: string
  label_confidentiality: string
  label_sources: string[]
  pii_types: string[]
  pii_note?: string | null
  models: { node_id: string; node_type: string; model: string }[]
  approval_required: boolean
  approvals: { node_id: string; sink_node?: string | null; args: string[]; approvers?: Record<string, unknown> }[]
  declassifiers: { node_id: string; node_type: string }[]
}

export interface FlowDataMap {
  flow_id: string
  flow_name: string
  version: number
  environment: string
  in_production: boolean
  published_at?: string | null
  published_by?: string | null
  data_sources: Record<string, unknown>[]
  entries: DataMapEntry[]
  warnings: string[]
}

export interface OrgDataMap {
  generated_at: string
  flow_count: number
  entry_count: number
  flows: FlowDataMap[]
  entries: DataMapEntry[]
}

export interface RetentionPolicy {
  runs_days: number | null
  run_data_days: number | null
  kb_documents_days: number | null
  inbox_messages_days: number | null
  backups_days: number | null
}

export interface FlowRetentionOverride {
  runs_days: number | null
  run_data_days: number | null
  kb_documents_days: number | null
  inbox_messages_days: number | null
}

export interface RetentionSettings {
  id: 'global'
  enabled: boolean
  sweep_interval_seconds: number
  global_policy: RetentionPolicy
  per_flow: Record<string, FlowRetentionOverride>
  last_sweep_at: number | null
  updated_at: number
  updated_by?: string | null
}

export interface RetentionSweepResult {
  ran_at: string
  runs_deleted: number
  run_data_purged: number
  inbox_purged: number
  kb_documents_deleted: number
  total_affected: number
  audit_seq: number | null
}

export interface ErasureMatch {
  store: 'runs' | 'inbox' | 'kb' | 'pack_data'
  record_type: string
  record_id: string
  flow_id?: string | null
  kb_id?: string | null
  location: string
  action: 'delete' | 'redact'
  match_count: number
}

export interface ErasurePreview {
  identifier_sha256: string
  total_matches: number
  by_store: Record<string, number>
  matches: ErasureMatch[]
  backup_notice: string
}

export interface ErasureResult {
  identifier_sha256: string
  items_erased: number
  by_store: Record<string, number>
  audit_seq: number | null
  audit_message: string
  backup_notice: string
}

export interface ComplianceReportData {
  disclaimer: string
  period: {
    since: string
    until: string
    generated_at: string
    mode: string
    agentos_version: string
  }
  flows_in_production: Record<string, unknown>[]
  approvals: Record<string, unknown>[]
  blocked_attempts_by_rule: { rule: string; source: string; count: number; flows: string[]; last_ts?: string }[]
  blocked_attempts_total: number
  policy_and_rule_changes: Record<string, unknown>[]
  company_rule_note: string
  user_and_role_changes: Record<string, unknown>[]
  user_inventory: Record<string, unknown>[]
  audit_verification: Record<string, unknown>
  backups_done: Record<string, unknown>[]
  security_settings_snapshot: Record<string, unknown>
  retention_summary: Record<string, unknown>
  erasure_summary: Record<string, unknown>
  data_map_summary: Record<string, unknown>
  frameworks: Record<string, unknown>
}

export const getDataMap = (flowId?: string) =>
  api.get<OrgDataMap>('/v2/compliance/data-map', { params: flowId ? { flow_id: flowId } : {} }).then(r => r.data)

export const exportDataMap = (format: 'json' | 'csv', flowId?: string) =>
  api.get<string>('/v2/compliance/data-map/export', {
    params: { format, ...(flowId ? { flow_id: flowId } : {}) },
    responseType: 'text',
    transformResponse: r => r,
  }).then(r => r.data)

export const getComplianceReportJson = (since?: string, until?: string) =>
  api.get<ComplianceReportData>('/v2/compliance/report', {
    params: { format: 'json', ...(since ? { since } : {}), ...(until ? { until } : {}) },
  }).then(r => r.data)

export const downloadComplianceReportHtml = (since?: string, until?: string) =>
  api.get<string>('/v2/compliance/report', {
    params: { format: 'html', ...(since ? { since } : {}), ...(until ? { until } : {}) },
    responseType: 'text',
    transformResponse: r => r,
  }).then(r => r.data)

export const downloadComplianceReportPdf = (since?: string, until?: string) =>
  api.get<Blob>('/v2/compliance/report', {
    params: { format: 'pdf', ...(since ? { since } : {}), ...(until ? { until } : {}) },
    responseType: 'blob',
  }).then(r => r.data)

export const getRetentionSettings = () =>
  api.get<RetentionSettings>('/v2/compliance/retention').then(r => r.data)

export const updateRetentionSettings = (payload: Partial<RetentionSettings>) =>
  api.put<RetentionSettings>('/v2/compliance/retention', payload).then(r => r.data)

export const runRetentionSweep = () =>
  api.post<RetentionSweepResult>('/v2/compliance/retention/run', {}).then(r => r.data)

export const previewErasure = (identifier: string) =>
  api.post<ErasurePreview>('/v2/compliance/erasure/preview', { identifier, confirm: false }).then(r => r.data)

export const executeErasure = (identifier: string) =>
  api.post<ErasureResult>('/v2/compliance/erasure/execute', { identifier, confirm: true }).then(r => r.data)
