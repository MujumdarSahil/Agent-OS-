// src/api/companyRules.ts — 6.1: company rules (organisation-wide, typed YAML, versioned and audited).
// Admins edit; everyone can read. Nothing here is evaluated in the browser: the server checks every change.
import { api } from './client'

export interface RulesVersion {
  id: string
  version: number
  yaml: string
  status: 'pending' | 'active' | 'rejected' | 'superseded'
  base_version: number
  proposed_by: string
  proposed_ts: number
  comment: string
  diff: string
  needs_second_admin: boolean
  decided_by: string | null
  decided_ts: number | null
}

export interface BlockedFlow { flow_id: string; version: number; name: string; reasons: string[] }

export interface CompanyRulesState {
  version: number
  yaml: string
  rules: { rules: { id: string; kind: string; description?: string }[]; rules_change_approval: boolean } | null
  rules_change_approval: boolean
  pending: RulesVersion[]
  blocked_flows: BlockedFlow[]
  admins: number
}

export interface RuleNote {
  rule_id: string
  kind: string
  effect: 'deny' | 'approval'
  reason: string
  approvers: number
  different_groups: boolean
  maybe: boolean
}

export type FlowStatus = 'ok' | 'blocked' | 'needs_approval' | 'checked_at_runtime'

export interface PreviewChange {
  flow_id: string; version: number; name: string; before: FlowStatus; after: FlowStatus
  company_violations: { node_id: string; reason: string }[]
}

export const getCompanyRules = () => api.get<CompanyRulesState>('/v2/company-rules').then(r => r.data)
export const getRulesVersions = () => api.get<RulesVersion[]>('/v2/company-rules/versions').then(r => r.data)
export const validateRules = (yaml: string) =>
  api.post<{ valid: boolean; error: string | null; rules?: number }>('/v2/company-rules/validate', { yaml }).then(r => r.data)
export const previewRules = (yaml: string) =>
  api.post<{ checked: number; changes: PreviewChange[] }>('/v2/company-rules/preview', { yaml }).then(r => r.data)
export const saveRules = (yaml: string, comment: string) =>
  api.put<{ version: RulesVersion; reevaluation?: { checked: number; blocked: BlockedFlow[] } }>('/v2/company-rules', { yaml, comment })
    .then(r => r.data)
export const approveRulesVersion = (n: number) =>
  api.post<{ version: RulesVersion }>(`/v2/company-rules/versions/${n}/approve`).then(r => r.data)
export const rejectRulesVersion = (n: number) =>
  api.post<{ version: RulesVersion }>(`/v2/company-rules/versions/${n}/reject`).then(r => r.data)
/** Which company rules apply to each node of a (draft) flow: {node_id: notes}. */
export const checkFlowRules = (flow: unknown) =>
  api.post<{ rules_version: number; notes: Record<string, RuleNote[]>; company_violations: { node_id: string; reason: string }[] }>(
    '/v2/company-rules/check-flow', { flow }).then(r => r.data)

export const STATUS_LABEL: Record<FlowStatus, string> = {
  ok: 'OK',
  blocked: 'Blocked by company rule',
  needs_approval: 'Needs approval',
  checked_at_runtime: 'Checked at run time',
}

export const EXAMPLE_RULES = `# Company rules: typed, checked by AgentOS (never by a model). Rules only make flows stricter.
timezone: Europe/Berlin
rules_change_approval: false
rules:
  - id: no-confidential-outside
    kind: forbid
    description: Confidential data never goes to external email domains
    match: {sinks: [send_email], min_confidentiality: confidential, external_destination: true}
  - id: post-needs-approval
    kind: require_approval
    match: {sinks: [http_request], methods: [POST], external_destination: true}
  - id: competitors
    kind: restrict_destinations
    destination: email_domain
    deny: [rival.example]
`
