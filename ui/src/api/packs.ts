// src/api/packs.ts — 5.3 packs v2: upload (pack or Agent Skills zip) -> preview -> install as drafts -> setup wizard
// (secrets into the vault, connections, models, flow tests in test mode). Policy proposals stay pending until an admin
// approves each one; the publisher trust store is admin only. A signature proves origin, not safety.

import { api } from './client'

export interface SignatureInfo {
  state: 'trusted' | 'unknown_key' | 'unsigned' | 'invalid'
  label: string
  fingerprint: string | null
  publisher: string | null
}

export interface Finding { file?: string; line: number; signal: string; reason: string; excerpt: string }

type Violation = { node_id: string; target_arg: string; reason: string }
export interface FlowAnalysis {
  verdict: 'ok_under_current_policy' | 'blocked_under_current_policy' | 'blocked'
  current: { valid: boolean; violations: Violation[] }
  with_proposals: { valid: boolean; violations: Violation[] }
}

export interface PackPreview {
  manifest: { id: string; name: string; version: string; publisher: string; description: string; license: string }
  files: number
  sha256: string
  signature: SignatureInfo
  flows: {
    id: string; name: string; nodes: number
    sinks: { node: string; type: string; side_effect: string }[]
    destinations: { node: string; arg: string; value: string }[]
    secrets: string[]
    code: { node: string; type: string; code: string }[]
    analysis: FlowAnalysis
  }[]
  templates: { path: string; chars: number; findings: Finding[] }[]
  kb_docs: { path: string; size: number; findings: Finding[] }[]
  flowtests: { path: string; cases: number }[]
  policy_proposals: { kind: string; value: string; list: string | null; internal: boolean; reason: string; key: string; status: string }[]
  required_secrets: { name: string; description: string; present: boolean }[]
  required_connections: { provider: string; scopes: string[]; available: { id: string; label: string }[] }[]
  model_requirements: { flow: string; node: string; capabilities: string[] }[]
  mcp_servers: { name: string; transport: string; command: string | null; url: string | null; sha256: string }[]
  installed: string | null
  upgrade: { from: string; to: string; widening: string[] } | null
}

export interface SkillReport {
  skill: { name: string; description: string }
  findings: Finding[]
  tools: { capability: string; tool: string; sink: boolean; line: number | null }[]
  unsupported: string[]
  scripts: { path: string; kind: string; converted: boolean; node?: string; code: string; reason?: string }[]
  kb_docs: string[]
  skipped_assets: string[]
}

export interface TestsResult {
  ran: boolean; passed: boolean | null; reason?: string
  flows?: Record<string, { counts: Record<string, number>; passed: boolean }>
}

export interface InstalledPack {
  id: string; name: string; version: string; publisher: string; signature: SignatureInfo
  flows: string[]; templates: string[]; kb_id: string | null
  mcp_servers: { name: string; sha256: string; state: string }[]
  installed_by: string | null; installed_ts: number; upgraded_ts: number | null
  setup: { secrets?: string[]; models?: Record<string, string>; tests?: TestsResult }
  proposals?: Record<'pending' | 'approved' | 'rejected' | 'deactivated', number>
}

export interface OfficialPack {
  id: string
  name: string
  version: string
  publisher: string
  description: string
  license: string
  flows: string[]
  required_secrets: { name: string; description: string }[]
  required_connections: { provider: string; scopes: string[]; description?: string }[]
  signature: SignatureInfo
  sha256: string
  installed: string | null
}

export interface PolicyEntry {
  id: string; pack_id: string; kind: string; value: string; list: string | null; internal: boolean; reason: string
  state: 'pending' | 'approved' | 'rejected' | 'deactivated'; decided_by: string | null
}

export interface ModelOption {
  flow: string; node: string; capabilities: string[]; secret_input: boolean; current: string | null
  models: { id: string; display_name: string; allowed: boolean; reason: string | null }[]
}

export interface TrustedKey { id: string; publisher: string; active: boolean; added_by: string | null; added_ts: number }

export interface UninstallPreview {
  flows: { id: string; action: string }[]
  policy: { id: string; kind: string; value: string; action: string; still_in_effect_from_other_source?: boolean }[]
  templates: string[]
}

const ZIP = { headers: { 'Content-Type': 'application/zip' } }

export const previewPack = (data: ArrayBuffer) => api.post<PackPreview>('/v2/packs/preview', data, ZIP).then(r => r.data)
export const importSkill = (data: ArrayBuffer) =>
  api.post<{ preview: PackPreview; report: SkillReport; pack_base64: string }>('/v2/packs/import-skill', data, ZIP)
    .then(r => r.data)
export const installPack = (data: ArrayBuffer, opts: { confirm: boolean; kbConfidentiality: string }) =>
  api.post<InstalledPack>('/v2/packs/install', data, {
    ...ZIP, params: { confirm_unverified: opts.confirm, kb_confidentiality: opts.kbConfidentiality },
  }).then(r => r.data)
export const upgradePack = (id: string, data: ArrayBuffer, opts: { confirm: boolean; reapprove: string[] }) =>
  api.post<InstalledPack>(`/v2/packs/${encodeURIComponent(id)}/upgrade`, data, {
    ...ZIP, params: { confirm_unverified: opts.confirm, reapprove: opts.reapprove },
    paramsSerializer: { indexes: null },
  }).then(r => r.data)
export const listPacks = () => api.get<InstalledPack[]>('/v2/packs').then(r => r.data)
export const listOfficialPacks = () => api.get<OfficialPack[]>('/v2/packs/official').then(r => r.data)
export const previewOfficialPack = (id: string) =>
  api.post<PackPreview>(`/v2/packs/official/${encodeURIComponent(id)}/preview`).then(r => r.data)
export const installOfficialPack = (id: string, opts: { confirm: boolean; kbConfidentiality: string }) =>
  api.post<InstalledPack>(`/v2/packs/official/${encodeURIComponent(id)}/install`, null, {
    params: { confirm_unverified: opts.confirm, kb_confidentiality: opts.kbConfidentiality },
  }).then(r => r.data)
export const uninstallPreview = (id: string) =>
  api.get<UninstallPreview>(`/v2/packs/${encodeURIComponent(id)}/uninstall-preview`).then(r => r.data)
export const uninstallPack = (id: string) => api.delete(`/v2/packs/${encodeURIComponent(id)}`).then(r => r.data)
export const modelOptions = (id: string) =>
  api.get<ModelOption[]>(`/v2/packs/${encodeURIComponent(id)}/models`).then(r => r.data)
export const setupPack = (id: string, body: {
  secrets: Record<string, string>; models: Record<string, string>; connections: Record<string, string>; run_tests: boolean
}) => api.post<{ secrets: string[]; models: Record<string, string>; tests?: TestsResult }>(
  `/v2/packs/${encodeURIComponent(id)}/setup`, body).then(r => r.data)
export const listPolicy = () => api.get<PolicyEntry[]>('/v2/pack-policy').then(r => r.data)
export const decidePolicy = (id: string, approve: boolean) =>
  api.post<PolicyEntry>(`/v2/pack-policy/${encodeURIComponent(id)}/${approve ? 'approve' : 'reject'}`).then(r => r.data)
export const listTrust = () => api.get<TrustedKey[]>('/v2/pack-trust').then(r => r.data)
export const addTrust = (publisher: string, publicKey: string) =>
  api.post<TrustedKey>('/v2/pack-trust', { publisher, public_key: publicKey }).then(r => r.data)
export const removeTrust = (fp: string) => api.delete(`/v2/pack-trust/${encodeURIComponent(fp)}`).then(r => r.data)

export const b64ToBuffer = (b64: string): ArrayBuffer => {
  const bin = atob(b64)
  const out = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
  return out.buffer
}
