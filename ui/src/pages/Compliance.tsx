// src/pages/Compliance.tsx — 6.3: Govern > Compliance (Report, Retention, Right to Erasure)

import ThreatTicker from '../theme/ThreatTicker'
import { useEffect, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { AlertTriangle, Download, FileText, Play, ShieldCheck, Trash2 } from 'lucide-react'
import {
  downloadComplianceReportHtml,
  downloadComplianceReportPdf,
  executeErasure,
  getComplianceReportJson,
  getRetentionSettings,
  previewErasure,
  runRetentionSweep,
  updateRetentionSettings,
  type ErasurePreview,
  type ErasureResult,
  type FlowRetentionOverride,
  type RetentionSettings,
  type RetentionSweepResult,
} from '../api/compliance'
import { listFlows } from '../api/flows'

type Tab = 'report' | 'retention' | 'erasure'

function saveBlob(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  a.click()
  URL.revokeObjectURL(url)
}

function ReportTab() {
  const [since, setSince] = useState('')
  const [until, setUntil] = useState('')
  const [err, setErr] = useState<string | null>(null)

  const reportQ = useQuery({
    queryKey: ['compliance-report', since, until],
    queryFn: () => getComplianceReportJson(since || undefined, until || undefined),
  })

  const r = reportQ.data

  const handleDownloadHtml = async () => {
    setErr(null)
    try {
      const htmlText = await downloadComplianceReportHtml(since || undefined, until || undefined)
      saveBlob(new Blob([htmlText], { type: 'text/html;charset=utf-8' }), 'agentos-compliance-report.html')
    } catch (e: unknown) {
      setErr(e instanceof Error ? e.message : 'Failed to download HTML report')
    }
  }

  const handleDownloadPdf = async () => {
    setErr(null)
    try {
      const pdfBlob = await downloadComplianceReportPdf(since || undefined, until || undefined)
      saveBlob(pdfBlob, 'agentos-compliance-report.pdf')
    } catch (e: unknown) {
      setErr(e instanceof Error ? e.message : 'Failed to download PDF report')
    }
  }

  return (
    <div data-testid="compliance-report-tab">
      <div className="card mb-3" style={{ borderColor: 'var(--accent-amber)', background: 'rgb(var(--rgb-amber) / 0.08)' }} data-testid="compliance-disclaimer">
        <div style={{ display: 'flex', alignItems: 'center', gap: 8, fontWeight: 600, color: 'var(--accent-amber)' }}>
          <AlertTriangle size={16} />
          <span>{r?.disclaimer ?? 'EVIDENCE NOTICE: This report is generated locally to support an audit. It is NOT a certification.'}</span>
        </div>
      </div>

      <div className="card mb-3" style={{ display: 'flex', gap: 10, alignItems: 'flex-end', flexWrap: 'wrap' }}>
        <div>
          <label className="text-muted" htmlFor="rep-since" style={{ display: 'block', fontSize: 12 }}>Period start</label>
          <input id="rep-since" type="date" className="form-input" data-testid="report-since" value={since} onChange={e => setSince(e.target.value)} />
        </div>
        <div>
          <label className="text-muted" htmlFor="rep-until" style={{ display: 'block', fontSize: 12 }}>Period end</label>
          <input id="rep-until" type="date" className="form-input" data-testid="report-until" value={until} onChange={e => setUntil(e.target.value)} />
        </div>
        <button className="btn btn-primary btn-sm" data-testid="report-refresh" onClick={() => reportQ.refetch()}>
          <FileText size={13} /> Refresh report
        </button>
        <button className="btn btn-secondary btn-sm" data-testid="report-download-html" onClick={() => void handleDownloadHtml()}>
          <Download size={13} /> Download HTML
        </button>
        <button className="btn btn-secondary btn-sm" data-testid="report-download-pdf" onClick={() => void handleDownloadPdf()}>
          <Download size={13} /> Download PDF
        </button>
      </div>

      {err && <div className="card mb-3" style={{ color: 'var(--accent-red)' }} role="alert">{err}</div>}

      {reportQ.isLoading || !r ? (
        <div className="card text-muted">Generating local compliance report…</div>
      ) : (
        <div style={{ display: 'grid', gap: 14 }}>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(170px, 1fr))', gap: 12 }}>
            <div className="card" style={{ padding: 14 }}>
              <div className="text-muted" style={{ fontSize: 12 }}>Production flows</div>
              <div data-testid="report-prod-count" style={{ fontSize: 20, fontWeight: 700 }}>{r.flows_in_production.length}</div>
            </div>
            <div className="card" style={{ padding: 14 }}>
              <div className="text-muted" style={{ fontSize: 12 }}>Approvals in period</div>
              <div style={{ fontSize: 20, fontWeight: 700 }}>{r.approvals.length}</div>
            </div>
            <div className="card" style={{ padding: 14 }}>
              <div className="text-muted" style={{ fontSize: 12 }}>Blocked attempts</div>
              <div style={{ fontSize: 20, fontWeight: 700 }}>{r.blocked_attempts_total}</div>
            </div>
            <div className="card" style={{ padding: 14 }}>
              <div className="text-muted" style={{ fontSize: 12 }}>Audit chain status</div>
              <div data-testid="report-audit-status" style={{ fontSize: 20, fontWeight: 700, color: r.audit_verification.status === 'broken' ? 'var(--accent-red)' : 'var(--accent-teal)' }}>
                {String(r.audit_verification.status)}
              </div>
            </div>
            <div className="card" style={{ padding: 14 }}>
              <div className="text-muted" style={{ fontSize: 12 }}>Backups recorded</div>
              <div style={{ fontSize: 20, fontWeight: 700 }}>{r.backups_done.length}</div>
            </div>
          </div>

          <div className="card">
            <h3 style={{ fontSize: 15, fontWeight: 700, marginBottom: 8 }}>Mapped Compliance Frameworks</h3>
            <p className="text-muted" style={{ fontSize: 12, marginBottom: 10 }}>
              SOC 2 (CC6, CC7, CC8), ISO/IEC 27001 Annex A (access, logging, change management), GDPR Art. 30 (Record of Processing), and India DPDP Act 2023 (notice, purpose, retention).
            </p>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: 10, fontSize: 13 }}>
              <div style={{ padding: 10, background: 'var(--bg-hover)', borderRadius: 6 }}>
                <strong>SOC 2 CC6 / CC7 / CC8</strong>
                <div className="text-muted" style={{ fontSize: 12 }}>
                  Approvals: {r.approvals.length} · Blocks: {r.blocked_attempts_total} · Prod flows: {r.flows_in_production.length}
                </div>
              </div>
              <div style={{ padding: 10, background: 'var(--bg-hover)', borderRadius: 6 }}>
                <strong>ISO 27001 Annex A</strong>
                <div className="text-muted" style={{ fontSize: 12 }}>
                  Users: {r.user_inventory.length} · Audit checked: {String(r.audit_verification.entries_checked ?? 0)} · Policy changes: {r.policy_and_rule_changes.length}
                </div>
              </div>
              <div style={{ padding: 10, background: 'var(--bg-hover)', borderRadius: 6 }}>
                <strong>GDPR Art. 30 (RoPA)</strong>
                <div className="text-muted" style={{ fontSize: 12 }}>
                  Activities mapped: {String((r.data_map_summary as Record<string, unknown>).destination_mappings ?? 0)} · Erasures: {String((r.erasure_summary as Record<string, unknown>).erasure_requests_in_period ?? 0)}
                </div>
              </div>
              <div style={{ padding: 10, background: 'var(--bg-hover)', borderRadius: 6 }}>
                <strong>India DPDP Act 2023</strong>
                <div className="text-muted" style={{ fontSize: 12 }}>
                  Run data retention: {String(((r.retention_summary as Record<string, unknown>).global_policy as Record<string, unknown> | undefined)?.run_data_days ?? 90)} days
                </div>
              </div>
            </div>
          </div>

          <div className="card" style={{ overflowX: 'auto' }}>
            <h3 style={{ fontSize: 15, fontWeight: 700, marginBottom: 8 }}>Blocked Attempts by Rule</h3>
            {r.blocked_attempts_by_rule.length === 0 ? (
              <div className="text-muted" style={{ fontSize: 13 }}>No blocked attempts in this period.</div>
            ) : (
              <table className="table" style={{ width: '100%', fontSize: 13 }}>
                <thead><tr><th>Rule</th><th>Source</th><th>Count</th><th>Flows</th></tr></thead>
                <tbody>
                  {r.blocked_attempts_by_rule.map(b => (
                    <tr key={`${b.rule}-${b.source}`}>
                      <td><code>{b.rule}</code></td>
                      <td>{b.source}</td>
                      <td>{b.count}</td>
                      <td>{b.flows.join(', ') || '-'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>

          <div className="card">
            <h3 style={{ fontSize: 15, fontWeight: 700, marginBottom: 6 }}>Policy &amp; Company-Rule Changes</h3>
            <p className="text-muted" style={{ fontSize: 12, marginBottom: 8 }}>{r.company_rule_note}</p>
            <div style={{ fontSize: 13 }}>
              Policy/settings changes in period: <strong>{r.policy_and_rule_changes.length}</strong> · User/role changes in period: <strong>{r.user_and_role_changes.length}</strong>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}

function RetentionTab() {
  const [settings, setSettings] = useState<RetentionSettings | null>(null)
  const [saving, setSaving] = useState(false)
  const [sweeping, setSweeping] = useState(false)
  const [sweepResult, setSweepResult] = useState<RetentionSweepResult | null>(null)
  const [msg, setMsg] = useState<string | null>(null)
  const [err, setErr] = useState<string | null>(null)
  const [overrideFlow, setOverrideFlow] = useState('')
  const [overrideRunData, setOverrideRunData] = useState('')

  const retQ = useQuery({ queryKey: ['compliance-retention'], queryFn: getRetentionSettings })
  const flowsQ = useQuery({ queryKey: ['flows'], queryFn: listFlows })

  useEffect(() => {
    if (retQ.data) setSettings(retQ.data)
  }, [retQ.data])

  const parseDays = (v: string): number | null => {
    const t = v.trim()
    if (!t) return null
    const n = Number(t)
    return Number.isFinite(n) && n >= 1 ? Math.floor(n) : null
  }

  const handleSave = async () => {
    if (!settings) return
    setSaving(true)
    setMsg(null)
    setErr(null)
    try {
      const saved = await updateRetentionSettings({
        enabled: settings.enabled,
        sweep_interval_seconds: settings.sweep_interval_seconds,
        global_policy: settings.global_policy,
        per_flow: settings.per_flow,
      })
      setSettings(saved)
      setMsg('Retention policy saved and audited.')
    } catch (e: unknown) {
      setErr(e instanceof Error ? e.message : 'Failed to save retention policy')
    } finally {
      setSaving(false)
    }
  }

  const handleSweep = async () => {
    setSweeping(true)
    setMsg(null)
    setErr(null)
    try {
      const res = await runRetentionSweep()
      setSweepResult(res)
      await retQ.refetch()
    } catch (e: unknown) {
      setErr(e instanceof Error ? e.message : 'Retention sweep failed')
    } finally {
      setSweeping(false)
    }
  }

  const addFlowOverride = () => {
    if (!settings || !overrideFlow) return
    const days = parseDays(overrideRunData)
    if (days === null) return
    const next: Record<string, FlowRetentionOverride> = {
      ...settings.per_flow,
      [overrideFlow]: {
        runs_days: settings.per_flow[overrideFlow]?.runs_days ?? null,
        run_data_days: days,
        kb_documents_days: settings.per_flow[overrideFlow]?.kb_documents_days ?? null,
        inbox_messages_days: settings.per_flow[overrideFlow]?.inbox_messages_days ?? null,
      },
    }
    setSettings({ ...settings, per_flow: next })
    setOverrideRunData('')
  }

  if (retQ.isLoading || !settings) return <div className="card text-muted">Loading retention settings…</div>

  const gp = settings.global_policy

  return (
    <div data-testid="compliance-retention-tab" style={{ display: 'grid', gap: 14 }}>
      <div className="card">
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 10 }}>
          <div>
            <h3 style={{ fontSize: 15, fontWeight: 700 }}>Global Retention Policy</h3>
            <p className="text-muted" style={{ fontSize: 12 }}>
              Scheduled leader job deletes expired data while preserving metadata-only audit chain entries. Default: 90 days for run data.
            </p>
          </div>
          <label style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 13 }}>
            <input
              type="checkbox"
              data-testid="retention-enabled"
              checked={settings.enabled}
              onChange={e => setSettings({ ...settings, enabled: e.target.checked })}
            />
            Scheduled sweep enabled
          </label>
        </div>

        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(170px, 1fr))', gap: 10 }}>
          <div>
            <label className="text-muted" htmlFor="ret-run-data" style={{ display: 'block', fontSize: 12 }}>Run data (days)</label>
            <input id="ret-run-data" type="number" min={1} className="form-input" data-testid="retention-run-data-days"
              value={gp.run_data_days ?? ''} placeholder="Never"
              onChange={e => setSettings({ ...settings, global_policy: { ...gp, run_data_days: parseDays(e.target.value) } })} />
          </div>
          <div>
            <label className="text-muted" htmlFor="ret-runs" style={{ display: 'block', fontSize: 12 }}>Runs metadata (days)</label>
            <input id="ret-runs" type="number" min={1} className="form-input" data-testid="retention-runs-days"
              value={gp.runs_days ?? ''} placeholder="Never"
              onChange={e => setSettings({ ...settings, global_policy: { ...gp, runs_days: parseDays(e.target.value) } })} />
          </div>
          <div>
            <label className="text-muted" htmlFor="ret-inbox" style={{ display: 'block', fontSize: 12 }}>Inbox messages (days)</label>
            <input id="ret-inbox" type="number" min={1} className="form-input" data-testid="retention-inbox-days"
              value={gp.inbox_messages_days ?? ''} placeholder="Never"
              onChange={e => setSettings({ ...settings, global_policy: { ...gp, inbox_messages_days: parseDays(e.target.value) } })} />
          </div>
          <div>
            <label className="text-muted" htmlFor="ret-kb" style={{ display: 'block', fontSize: 12 }}>KB documents (days)</label>
            <input id="ret-kb" type="number" min={1} className="form-input" data-testid="retention-kb-days"
              value={gp.kb_documents_days ?? ''} placeholder="Keep forever"
              onChange={e => setSettings({ ...settings, global_policy: { ...gp, kb_documents_days: parseDays(e.target.value) } })} />
          </div>
        </div>

        <div style={{ display: 'flex', gap: 8, marginTop: 14 }}>
          <button className="btn btn-primary btn-sm" data-testid="retention-save" disabled={saving} onClick={() => void handleSave()}>
            {saving ? 'Saving…' : 'Save policy'}
          </button>
          <button className="btn btn-secondary btn-sm" data-testid="retention-run-now" disabled={sweeping} onClick={() => void handleSweep()}>
            <Play size={13} /> {sweeping ? 'Running sweep…' : 'Run sweep now'}
          </button>
        </div>

        {msg && <div style={{ color: 'var(--accent-teal)', fontSize: 13, marginTop: 10 }}>{msg}</div>}
        {err && <div style={{ color: 'var(--accent-red)', fontSize: 13, marginTop: 10 }} role="alert">{err}</div>}
        {sweepResult && (
          <div data-testid="retention-sweep-result" style={{ marginTop: 10, padding: 10, background: 'var(--bg-hover)', borderRadius: 6, fontSize: 13 }}>
            Sweep at {sweepResult.ran_at}: deleted {sweepResult.runs_deleted} runs, purged {sweepResult.run_data_purged} run data, {sweepResult.inbox_purged} inbox messages, deleted {sweepResult.kb_documents_deleted} KB docs (audit #{sweepResult.audit_seq ?? '-'}).
          </div>
        )}
      </div>

      <div className="card">
        <h3 style={{ fontSize: 15, fontWeight: 700, marginBottom: 8 }}>Per-Flow Retention Overrides</h3>
        <div style={{ display: 'flex', gap: 8, marginBottom: 12, flexWrap: 'wrap' }}>
          <select className="form-select" aria-label="Flow for retention override" data-testid="retention-override-flow"
            value={overrideFlow} onChange={e => setOverrideFlow(e.target.value)} style={{ width: 220 }}>
            <option value="">Select flow…</option>
            {(flowsQ.data ?? []).map(f => (
              <option key={f.id} value={f.id}>{f.name || f.id}</option>
            ))}
          </select>
          <input type="number" min={1} className="form-input" placeholder="Run data days" aria-label="Override run data days"
            data-testid="retention-override-days" value={overrideRunData} onChange={e => setOverrideRunData(e.target.value)} style={{ width: 150 }} />
          <button className="btn btn-secondary btn-sm" data-testid="retention-override-add" onClick={addFlowOverride}>Add / update override</button>
        </div>
        {Object.keys(settings.per_flow).length === 0 ? (
          <div className="text-muted" style={{ fontSize: 13 }}>All flows inherit the global retention policy.</div>
        ) : (
          <table className="table" style={{ width: '100%', fontSize: 13 }}>
            <thead><tr><th>Flow ID</th><th>Run data (days)</th><th>Runs (days)</th><th>Inbox (days)</th><th>KB docs (days)</th><th></th></tr></thead>
            <tbody>
              {Object.entries(settings.per_flow).map(([fid, ov]) => (
                <tr key={fid}>
                  <td><code>{fid}</code></td>
                  <td>{ov.run_data_days ?? 'inherit'}</td>
                  <td>{ov.runs_days ?? 'inherit'}</td>
                  <td>{ov.inbox_messages_days ?? 'inherit'}</td>
                  <td>{ov.kb_documents_days ?? 'inherit'}</td>
                  <td>
                    <button className="btn btn-ghost btn-sm" onClick={() => {
                      const next = { ...settings.per_flow }
                      delete next[fid]
                      setSettings({ ...settings, per_flow: next })
                    }}>Remove</button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  )
}

function ErasureTab() {
  const [identifier, setIdentifier] = useState('')
  const [preview, setPreview] = useState<ErasurePreview | null>(null)
  const [confirmed, setConfirmed] = useState(false)
  const [result, setResult] = useState<ErasureResult | null>(null)
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState<string | null>(null)

  const handlePreview = async () => {
    setBusy(true)
    setErr(null)
    setResult(null)
    setConfirmed(false)
    try {
      setPreview(await previewErasure(identifier))
    } catch (e: unknown) {
      setErr(e instanceof Error ? e.message : 'Preview failed')
    } finally {
      setBusy(false)
    }
  }

  const handleExecute = async () => {
    if (!confirmed) return
    setBusy(true)
    setErr(null)
    try {
      const res = await executeErasure(identifier)
      setResult(res)
      setPreview(null)
      setConfirmed(false)
    } catch (e: unknown) {
      setErr(e instanceof Error ? e.message : 'Erasure failed')
    } finally {
      setBusy(false)
    }
  }

  return (
    <div data-testid="compliance-erasure-tab" style={{ display: 'grid', gap: 14 }}>
      <div className="card">
        <h3 style={{ fontSize: 15, fontWeight: 700, marginBottom: 6 }}>Right-to-Erasure Request</h3>
        <p className="text-muted" style={{ fontSize: 12, marginBottom: 12 }}>
          Enter an email, phone number, or customer ID to locate all occurrences across runs, inbox messages, knowledge bases, and pack data.
          The raw identifier is never stored in the audit log or application logs (only a salted SHA-256 hash is recorded).
        </p>
        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
          <input
            type="text"
            className="form-input"
            aria-label="Subject identifier"
            data-testid="erasure-identifier-input"
            placeholder="e.g. alice@example.com, +1-555-0199, cust_12345"
            value={identifier}
            onChange={e => setIdentifier(e.target.value)}
            style={{ width: 340 }}
          />
          <button
            className="btn btn-primary btn-sm"
            data-testid="erasure-preview-btn"
            disabled={busy || identifier.trim().length < 3}
            onClick={() => void handlePreview()}
          >
            Find occurrences
          </button>
        </div>
        {err && <div style={{ color: 'var(--accent-red)', fontSize: 13, marginTop: 10 }} role="alert">{err}</div>}
      </div>

      {preview && (
        <div className="card" data-testid="erasure-preview-card">
          <h3 style={{ fontSize: 15, fontWeight: 700, marginBottom: 8 }}>
            Preview: {preview.total_matches} matching item(s)
          </h3>
          <div className="text-muted" style={{ fontSize: 12, marginBottom: 10 }}>
            Salted digest: <code>{preview.identifier_sha256.slice(0, 24)}…</code> · Runs: {preview.by_store.runs ?? 0} · Inbox: {preview.by_store.inbox ?? 0} · KB: {preview.by_store.kb ?? 0} · Pack data: {preview.by_store.pack_data ?? 0}
          </div>

          {preview.matches.length > 0 && (
            <div style={{ overflowX: 'auto', marginBottom: 12 }}>
              <table className="table" style={{ width: '100%', fontSize: 13 }} data-testid="erasure-matches-table">
                <thead><tr><th>Store</th><th>Record Type</th><th>Record ID</th><th>Location</th><th>Action</th><th>Hits</th></tr></thead>
                <tbody>
                  {preview.matches.map((m, idx) => (
                    <tr key={`${m.store}-${m.record_id}-${idx}`}>
                      <td>{m.store}</td>
                      <td>{m.record_type}</td>
                      <td><code>{m.record_id}</code></td>
                      <td>{m.location}</td>
                      <td>{m.action}</td>
                      <td>{m.match_count}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          <div className="text-muted" style={{ fontSize: 12, marginBottom: 12 }}>
            <strong>Backup notice:</strong> {preview.backup_notice}
          </div>

          <label style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 13, marginBottom: 10 }}>
            <input type="checkbox" data-testid="erasure-confirm-checkbox" checked={confirmed} onChange={e => setConfirmed(e.target.checked)} />
            I confirm permanent deletion/redaction of these {preview.total_matches} item(s).
          </label>
          <button
            className="btn btn-danger btn-sm"
            data-testid="erasure-execute-btn"
            disabled={busy || !confirmed}
            onClick={() => void handleExecute()}
          >
            <Trash2 size={13} /> Confirm &amp; erase
          </button>
        </div>
      )}

      {result && (
        <div className="card" data-testid="erasure-result-card" style={{ borderColor: 'var(--accent-teal)' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, fontWeight: 700, color: 'var(--accent-teal)', marginBottom: 6 }}>
            <ShieldCheck size={16} /> {result.audit_message}
          </div>
          <div className="text-muted" style={{ fontSize: 12 }}>
            Audit entry #{result.audit_seq ?? '-'} · Salted hash: <code>{result.identifier_sha256.slice(0, 24)}…</code>
          </div>
          <div className="text-muted" style={{ fontSize: 12, marginTop: 6 }}>{result.backup_notice}</div>
        </div>
      )}
    </div>
  )
}

export default function Compliance() {
  const [tab, setTab] = useState<Tab>('report')
  return (
    <div data-testid="compliance-page">
      <div className="page-header" style={{ display: 'flex', alignItems: 'center', gap: 12, flexWrap: 'wrap' }}>
        <div>
          <h2>Compliance &amp; Data Governance</h2>
          <p>Audit evidence reports (HTML/PDF), data retention policies, and right-to-erasure workflows.</p>
        </div>
        <div className="ml-auto flex gap-2">
          <button className={`btn btn-sm ${tab === 'report' ? 'btn-primary' : 'btn-ghost'}`} data-testid="tab-compliance-report" onClick={() => setTab('report')}>Report</button>
          <button className={`btn btn-sm ${tab === 'retention' ? 'btn-primary' : 'btn-ghost'}`} data-testid="tab-compliance-retention" onClick={() => setTab('retention')}>Retention</button>
          <button className={`btn btn-sm ${tab === 'erasure' ? 'btn-primary' : 'btn-ghost'}`} data-testid="tab-compliance-erasure" onClick={() => setTab('erasure')}>Right to erasure</button>
        </div>
      </div>
      <ThreatTicker />

      {tab === 'report' && <ReportTab />}
      {tab === 'retention' && <RetentionTab />}
      {tab === 'erasure' && <ErasureTab />}
    </div>
  )
}
