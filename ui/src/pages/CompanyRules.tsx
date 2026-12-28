// src/pages/CompanyRules.tsx — 6.1: Settings > Company rules. Organisation-wide rules in a typed YAML document
// (never free text, never evaluated by a model). Admins edit, validate, "test against existing flows" (what would
// change), save (versioned + audited; a second admin approves when the org enabled it). Everyone can read the
// active rules and which published flows are blocked by them.

import ThreatTicker from '../theme/ThreatTicker'
import { useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { apiErrorMessage } from '../api/flows'
import {
  approveRulesVersion, EXAMPLE_RULES, getCompanyRules, getRulesVersions, previewRules, rejectRulesVersion,
  saveRules, STATUS_LABEL, validateRules, type PreviewChange,
} from '../api/companyRules'
import { useAuth } from '../components/AuthContext'

export default function CompanyRules() {
  const { can } = useAuth()
  const admin = can('admin')
  const qc = useQueryClient()
  const state = useQuery({ queryKey: ['company-rules'], queryFn: getCompanyRules })
  const versions = useQuery({ queryKey: ['company-rules-versions'], queryFn: getRulesVersions })
  const [draft, setDraft] = useState<string | null>(null)
  const [comment, setComment] = useState('')
  const [check, setCheck] = useState<{ ok: boolean; text: string } | null>(null)
  const [changes, setChanges] = useState<{ checked: number; changes: PreviewChange[] } | null>(null)
  const [busy, setBusy] = useState(false)
  const [notice, setNotice] = useState<string | null>(null)

  const text = draft ?? (state.data?.yaml || '')
  const refresh = async () => {
    for (const k of [['company-rules'], ['company-rules-versions']]) await qc.invalidateQueries({ queryKey: k })
  }
  const run = async (fn: () => Promise<void>) => {
    setBusy(true); setNotice(null)
    try { await fn() } catch (e) { setCheck({ ok: false, text: apiErrorMessage(e) }) } finally { setBusy(false) }
  }

  const onValidate = () => run(async () => {
    const r = await validateRules(text)
    setCheck(r.valid ? { ok: true, text: `Valid: ${r.rules} rule(s).` } : { ok: false, text: r.error || 'Invalid' })
  })
  const onPreview = () => run(async () => {
    const r = await previewRules(text)
    setChanges(r)
    setCheck({ ok: true, text: `Checked ${r.checked} published flow version(s); ${r.changes.length} would change.` })
  })
  const onSave = () => run(async () => {
    const r = await saveRules(text, comment)
    setDraft(null); setComment(''); setChanges(null); setCheck(null)
    setNotice(r.version.status === 'pending'
      ? `Version ${r.version.version} is waiting for a second admin.`
      : `Version ${r.version.version} is active. ${r.reevaluation?.blocked.length ?? 0} published flow(s) blocked by company rules.`)
    await refresh()
  })
  const decide = (n: number, approve: boolean) => run(async () => {
    if (approve) await approveRulesVersion(n)
    else await rejectRulesVersion(n)
    setNotice(approve ? `Version ${n} approved and active.` : `Version ${n} rejected.`)
    await refresh()
  })

  const s = state.data
  return (
    <div data-testid="company-rules-page">
      <div className="page-header">
        <h2>Company rules</h2>
        <p>Organisation-wide rules every flow must follow. They can only make flows stricter: block a destination, ask
          for one or two approvers, keep confidential data on allowed model providers, or hold external sends outside
          business hours. AgentOS checks them at publish and again at every send.</p>
      </div>
      <ThreatTicker />
      {notice && <div role="status" data-testid="company-rules-notice" className="card mb-3" style={{ padding: '8px 12px', fontSize: 13 }}>{notice}</div>}
      {state.isLoading ? <div className="text-muted">Loading…</div> : state.isError ? (
        <div className="card" style={{ color: 'var(--accent-red)' }}>{apiErrorMessage(state.error)}</div>
      ) : s && (
        <>
          <div className="card mb-3" data-testid="company-rules-active">
            <strong>Active version: {s.version === 0 ? 'none (no company rules)' : `v${s.version}`}</strong>
            {' · '}{s.rules?.rules.length ?? 0} rule(s)
            {' · '}change approval by a second admin: {s.rules_change_approval ? 'on' : 'off'}
            {s.rules && s.rules.rules.length > 0 && (
              <ul style={{ margin: '6px 0 0 18px', fontSize: 13 }}>
                {s.rules.rules.map(r => <li key={r.id}><code>{r.id}</code> ({r.kind}){r.description ? `: ${r.description}` : ''}</li>)}
              </ul>
            )}
          </div>

          <div className="card mb-3" data-testid="company-rules-blocked">
            <strong>Published flows blocked by company rules</strong>
            {s.blocked_flows.length === 0 ? <div className="text-muted" style={{ fontSize: 13 }}>None.</div> : (
              <ul style={{ margin: '6px 0 0 18px', fontSize: 13 }}>
                {s.blocked_flows.map(b => (
                  <li key={`${b.flow_id}@${b.version}`} data-testid="blocked-flow">
                    <code>{b.flow_id}</code> v{b.version}: {b.reasons.join('; ')}
                  </li>
                ))}
              </ul>
            )}
            <div className="text-muted" style={{ fontSize: 12, marginTop: 4 }}>Runs of these versions stop at the blocked step; nothing is sent.</div>
          </div>

          {s.pending.length > 0 && (
            <div className="card mb-3" data-testid="company-rules-pending">
              <strong>Waiting for a second admin</strong>
              {s.pending.map(p => (
                <div key={p.version} data-testid="pending-version" style={{ marginTop: 8 }}>
                  v{p.version} proposed by {p.proposed_by}{p.comment ? `: ${p.comment}` : ''}
                  <pre style={{ fontSize: 12, maxHeight: 200, overflow: 'auto' }}>{p.diff}</pre>
                  {admin && (
                    <>
                      <button className="btn btn-primary btn-sm" disabled={busy} data-testid="approve-version" onClick={() => decide(p.version, true)}>Approve</button>{' '}
                      <button className="btn btn-ghost btn-sm" disabled={busy} data-testid="reject-version" onClick={() => decide(p.version, false)}>Reject</button>
                    </>
                  )}
                </div>
              ))}
            </div>
          )}

          <div className="card mb-3">
            <label htmlFor="company-rules-yaml"><strong>{admin ? 'Edit rules (YAML)' : 'Rules (YAML, read only)'}</strong></label>
            <textarea id="company-rules-yaml" data-testid="company-rules-editor" value={text} readOnly={!admin}
              spellCheck={false} rows={18} onChange={e => { setDraft(e.target.value); setCheck(null); setChanges(null) }}
              style={{ width: '100%', fontFamily: 'monospace', fontSize: 12, marginTop: 6 }}
              placeholder={EXAMPLE_RULES} />
            {admin && (
              <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap', marginTop: 8 }}>
                {!text && <button className="btn btn-ghost btn-sm" onClick={() => setDraft(EXAMPLE_RULES)} data-testid="use-example">Start from an example</button>}
                <button className="btn btn-ghost btn-sm" disabled={busy || !text} onClick={onValidate} data-testid="validate-rules">Validate</button>
                <button className="btn btn-ghost btn-sm" disabled={busy || !text} onClick={onPreview} data-testid="preview-rules">Test against existing flows</button>
                <input aria-label="Change comment" placeholder="Why (saved in the audit log)" value={comment}
                  onChange={e => setComment(e.target.value)} data-testid="rules-comment" style={{ flex: 1, minWidth: 160 }} />
                <button className="btn btn-primary btn-sm" disabled={busy || draft === null} onClick={onSave} data-testid="save-rules">Save new version</button>
              </div>
            )}
            {check && (
              <div data-testid="rules-check" role="status" style={{ marginTop: 6, fontSize: 13, color: check.ok ? 'var(--accent-teal)' : 'var(--accent-red)' }}>
                {check.text}
              </div>
            )}
            {changes && changes.changes.length > 0 && (
              <table data-testid="preview-table" style={{ marginTop: 8, fontSize: 13 }}>
                <thead><tr><th>Flow</th><th>Version</th><th>Now</th><th>With these rules</th><th>Why</th></tr></thead>
                <tbody>
                  {changes.changes.map(c => (
                    <tr key={`${c.flow_id}@${c.version}`} data-testid="preview-row">
                      <td><code>{c.flow_id}</code></td><td>v{c.version}</td><td>{STATUS_LABEL[c.before]}</td>
                      <td>{STATUS_LABEL[c.after]}</td><td>{c.company_violations.map(v => `${v.node_id}: ${v.reason}`).join('; ')}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>

          <div className="card" data-testid="company-rules-history">
            <strong>History</strong>
            {(versions.data ?? []).length === 0 ? <div className="text-muted" style={{ fontSize: 13 }}>No versions yet.</div> : (
              <ul style={{ margin: '6px 0 0 18px', fontSize: 13 }}>
                {[...(versions.data ?? [])].reverse().map(v => (
                  <li key={v.version}>
                    v{v.version} · {v.status} · by {v.proposed_by}{v.decided_by && v.needs_second_admin ? `, approved by ${v.decided_by}` : ''}
                    {' · '}{new Date(v.proposed_ts * 1000).toLocaleString()}{v.comment ? ` · ${v.comment}` : ''}
                  </li>
                ))}
              </ul>
            )}
          </div>
        </>
      )}
    </div>
  )
}
