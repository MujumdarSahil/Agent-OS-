// src/flow/ConnectionPicker.tsx — 5.1 flow editor config for inbox_trigger: pick a "read" OAuth connection (own or
// admin-shared), pin the confidentiality of incoming mail and the attachment cap. Incoming email is UNTRUSTED; the
// runtime label is never below the connection's level. Publishing checks that the publisher may use the connection.

import { useQuery } from '@tanstack/react-query'
import { listConnections } from '../api/oauth'

const LEVELS = ['public', 'internal', 'confidential', 'secret']

export function InboxTriggerConfigForm({ config, onChange }: {
  config: Record<string, unknown>
  onChange: (c: Record<string, unknown>) => void
}) {
  const conns = useQuery({ queryKey: ['oauth-connections'], queryFn: listConnections })
  const readable = (conns.data ?? []).filter(c => c.purpose === 'read' || c.purpose === 'send+read')
  const current = String(config.connection ?? '')
  const chosen = readable.find(c => c.id === current)
  return (
    <div data-testid="inbox-trigger-config" style={{ display: 'grid', gap: 6 }}>
      <label className="form-label" htmlFor="inbox-connection">Inbox connection</label>
      <select id="inbox-connection" className="form-select" data-testid="inbox-connection" value={current}
              onChange={e => {
                const c = readable.find(x => x.id === e.target.value)
                onChange({ ...config, connection: e.target.value, confidentiality: c?.confidentiality ?? config.confidentiality ?? 'confidential' })
              }}>
        <option value="">choose a connection…</option>
        {readable.map(c => (
          <option key={c.id} value={c.id} disabled={!c.usable}>
            {c.name} ({c.account || c.provider}){c.usable ? '' : ` · ${c.status.replace('_', ' ')}`}
          </option>
        ))}
      </select>
      {!readable.length && <div className="text-muted" style={{ fontSize: 11 }} data-testid="inbox-no-connection">No read connection yet: add one under Connect &gt; Connections.</div>}
      {chosen && !chosen.usable && <div style={{ fontSize: 11, color: 'var(--accent-amber)' }}>This connection is {chosen.status.replace('_', ' ')}: re-authorize it first.</div>}
      <label className="form-label" htmlFor="inbox-conf">Confidentiality of incoming mail</label>
      <select id="inbox-conf" className="form-select" data-testid="inbox-confidentiality" value={String(config.confidentiality ?? 'confidential')}
              onChange={e => onChange({ ...config, confidentiality: e.target.value })}>
        {LEVELS.map(l => <option key={l} value={l}>{l}</option>)}
      </select>
      <label className="form-label" htmlFor="inbox-cap">Attachment size cap (MB, 0-10)</label>
      <input id="inbox-cap" className="form-input" type="number" min={0} max={10} data-testid="inbox-attachment-cap"
             value={Number(config.max_attachment_mb ?? 5)}
             onChange={e => onChange({ ...config, max_attachment_mb: Math.max(0, Math.min(10, Number(e.target.value))) })} />
      <div className="text-muted" style={{ fontSize: 11 }}>Each new email starts one run. Its content is UNTRUSTED (anyone can send you mail).</div>
    </div>
  )
}
