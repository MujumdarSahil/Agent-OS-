// src/api/approvals.ts — 5.2 remote approvals: Slack identity links and app config, per-flow approval settings,
// where an approval request was sent, and the email approval page. The email reference is sent only in a POST body
// (it arrives in the URL fragment, which browsers never send to a server); the signing secret and the app-level token
// are write-only (responses say *_set).

import { api } from './client'

export interface SlackLink {
  id: string
  team_id: string
  slack_user_id: string
  user_id: string
  method: 'oidc' | 'admin'
  linked_by: string
  created_ts: number
}

export interface SlackConfig {
  app_id: string | null
  socket_mode: boolean
  allowed_team_ids: string[]
  signing_secret_set: boolean
  app_token_set: boolean
  interactivity_url: string | null
  http_interactivity: boolean
  socket_mode_running: boolean
}

export interface ApprovalSettings {
  id: string
  approvers: { users: string[]; roles: ('approver' | 'admin')[] }
  expiry_minutes: number
  slack: { channel: string } | null
  email: { channel: string; recipients: string[] } | null
  confidential_to_slack: boolean
  confidential_to_email: boolean
  updated_by: string
  updated_ts: number
}

export interface ApprovalRequestInfo {
  ref: string
  node_id: string
  version: number
  expires_ts: number
  sent_to: string[]
  decided: { by: string; decision: string; channel: string; ts: number } | null
  lookalike: boolean
}

export const myLinks = () => api.get<{ links: SlackLink[] }>('/v2/integrations/slack/links').then(r => r.data.links)
export const allLinks = () => api.get<{ links: SlackLink[] }>('/v2/integrations/slack/links/all').then(r => r.data.links)
export const startLink = () =>
  api.post<{ authorize_url: string }>('/v2/integrations/slack/links/start').then(r => r.data)
export const removeLink = (id: string) =>
  api.delete(`/v2/integrations/slack/links/${encodeURIComponent(id)}`).then(r => r.data)
export const adminLink = (body: { user_id: string; team_id: string; slack_user_id: string }) =>
  api.post<SlackLink>('/v2/integrations/slack/links', body).then(r => r.data)
export const getSlackConfig = () => api.get<SlackConfig>('/v2/integrations/slack/config').then(r => r.data)
export const putSlackConfig = (body: Record<string, unknown>) =>
  api.put<SlackConfig>('/v2/integrations/slack/config', body).then(r => r.data)

export const getApprovalSettings = (flowId: string) =>
  api.get<ApprovalSettings>(`/v2/flows/${encodeURIComponent(flowId)}/approval-settings`).then(r => r.data)
export const putApprovalSettings = (flowId: string, body: Partial<ApprovalSettings>) =>
  api.put<ApprovalSettings>(`/v2/flows/${encodeURIComponent(flowId)}/approval-settings`, body).then(r => r.data)
export const approvalRequests = (flowId: string, runId: string) =>
  api.get<{ requests: ApprovalRequestInfo[]; decided_via: Record<string, string | null> }>(
    `/v2/flows/${encodeURIComponent(flowId)}/runs/${encodeURIComponent(runId)}/approval-requests`).then(r => r.data)

export const openEmailRef = (ref: string) =>
  api.post<{ flow_id: string; run_id: string; node_id: string; version: number; expires_ts: number }>(
    '/v2/approvals/email/open', { ref }).then(r => r.data)
export const decideEmailRef = (ref: string, decision: boolean, confirm_lookalike = false) =>
  api.post<{ run_id: string; status: string }>('/v2/approvals/email/decide', { ref, decision, confirm_lookalike })
    .then(r => r.data)

export const LINK_RESULTS: Record<string, string> = {
  linked: 'Your Slack account is linked. Approval buttons in Slack now act as you.',
  already_linked: 'Refused: this Slack account is already linked to another AgentOS user.',
  unknown_user: 'Refused: the sign-in did not match a logged-in AgentOS user.',
  invalid: 'Refused: Slack returned an invalid identity.',
}

/** "slack:approvals" -> "Slack approvals"; "email:2 user(s)" -> "email (2 user(s))"; "ui" -> "AgentOS". */
export function channelLabel(s: string): string {
  if (s === 'ui') return 'AgentOS'
  if (s.startsWith('slack:')) return `Slack ${s.slice(6)}`
  if (s.startsWith('email:')) return `email (${s.slice(6)})`
  return s
}
