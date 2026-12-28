// src/theme/ThreatTicker.tsx - Red Ops, effects "full": a thin line under the page header with REAL recent events.
// Sources are the existing APIs: the overview (blocked calls, waiting approvals: every role that can read it) and, for
// admins only, refused publishes and the audit chain check. No polling. Nothing readable or nothing happened: no ticker.
// It shows event kinds, ids and times only, never reasons or payload text, always as plain text.

import { useQuery } from '@tanstack/react-query'
import { listAudit, verifyAudit } from '../api/audit'
import { getOverview } from '../api/flows'
import { useAuth } from '../components/AuthContext'
import SafetyIcon, { type Safety } from '../components/SafetyIcon'
import { useTheme } from './ThemeContext'

interface Item { key: string; label: string; safety?: Safety; text: string; ts: string | null }

const MAX_ITEMS = 12
const time = (ts: string | null) => {
  const d = ts ? new Date(ts) : null
  return d && !Number.isNaN(d.getTime()) ? d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) : ''
}

export default function ThreatTicker() {
  const on = useTheme().level === 'full'
  const { can } = useAuth()
  const admin = on && can('admin')
  // the query keys are shared with the sidebar and the audit pages, so most of this is already loaded
  const overview = useQuery({ queryKey: ['overview', '24h'], queryFn: () => getOverview('24h'), staleTime: 60_000, enabled: on && can('read') })
  const refused = useQuery({
    queryKey: ['ticker-refused'], staleTime: 60_000, enabled: admin, retry: false,
    queryFn: () => listAudit({ action: 'flow.publish', outcome: 'refused', limit: 5, since: new Date(Date.now() - 86_400_000).toISOString() }),
  })
  const chain = useQuery({ queryKey: ['audit-verify'], queryFn: verifyAudit, staleTime: 300_000, enabled: admin, retry: false })
  if (!on) return null

  const events: Item[] = [
    ...(overview.data?.blocked ?? []).map(b => ({
      key: `b-${b.run_id}-${b.seq}`, label: 'BLOCKED', safety: 'blocked' as const, ts: b.ts,
      text: `${b.tool_name ?? b.kind} in ${b.flow_id} / ${b.node_id}` })),
    ...(overview.data?.waiting ?? []).map(w => ({
      key: `w-${w.run_id}-${w.node_id}`, label: 'WAITING', ts: w.since, text: `approval in ${w.flow_id} / ${w.node_id}` })),
    ...(admin ? refused.data?.entries ?? [] : []).map(e => ({
      key: `p-${e.seq}`, label: 'REFUSED', safety: 'blocked' as const, ts: e.ts, text: `publish of ${e.target.id}` })),
  ].sort((a, b) => (b.ts ?? '').localeCompare(a.ts ?? '')).slice(0, MAX_ITEMS)
  if (admin && chain.data?.status === 'ok') {
    events.push({ key: 'chain', label: 'VERIFIED', safety: 'trusted', ts: null, text: `audit chain, ${chain.data.entries_checked} entries` })
  } else if (admin && chain.data?.status === 'broken') {
    events.unshift({ key: 'chain', label: 'BROKEN', safety: 'blocked', ts: null, text: `audit chain at entry ${chain.data.first_broken_seq}` })
  }
  if (!events.length) return null

  const list = (copy: boolean) => (
    <ul aria-hidden={copy || undefined}>
      {events.map(e => (
        <li key={e.key} data-testid={copy ? undefined : 'ticker-item'}>
          <span className="badge badge-default" data-safety={e.safety}>
            {e.safety && <SafetyIcon kind={e.safety} />}{e.label}
          </span>{' '}
          {e.text}{time(e.ts) && ` · ${time(e.ts)}`}
        </li>
      ))}
    </ul>
  )
  return (
    <div className="threat-ticker" data-testid="threat-ticker" role="group" aria-label="Recent security events (last 24 hours)">
      <div className="threat-ticker-track" style={{ animationDuration: `${Math.max(20, events.length * 7)}s` }}>
        {list(false)}
        {list(true)}
      </div>
    </div>
  )
}
