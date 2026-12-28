// src/flow/KnowledgeWidgets.tsx — 4.5 knowledge search results (run panel and Build -> Knowledge test search).
// Every result is UNTRUSTED document text with its source (document, page) and poisoning flags; always inert plain
// text (UntrustedText), never markdown, HTML, links or images.

import SafetyIcon from '../components/SafetyIcon'
import { SIGNAL_LABEL } from '../api/knowledge'
import type { LabelInfo, RunEvent } from './runModel'
import { LabelBadge, UntrustedText } from './RunPanel'

export interface KnowledgeHit {
  text: string
  doc: string
  page: number | null
  score: number
  doc_id?: string
  chunk_id?: string
  flags?: string[]
  doc_flags?: string[]
}

export function isKnowledgeResults(v: unknown): v is KnowledgeHit[] {
  return Array.isArray(v) && v.every(x => x && typeof x === 'object' && 'text' in x && 'doc' in x)
}

export function FlagBadges({ flags }: { flags: string[] }) {
  if (!flags.length) return null
  return (
    <>
      {flags.map(f => (
        <span key={f} className="badge badge-warning" data-testid="kb-flag" data-signal={f} title="poisoning signal (warning only)"
              style={{ fontSize: 10, marginLeft: 4 }}>
          {SIGNAL_LABEL[f] ?? f}
        </span>
      ))}
    </>
  )
}

export function KnowledgeResultsView({ results, label }: { results: KnowledgeHit[]; label?: LabelInfo }) {
  if (!results.length) return <div className="text-muted" data-testid="kb-results-empty">No results.</div>
  return (
    <div data-testid="kb-results">
      <div className="text-muted" style={{ fontSize: 11, marginBottom: 4, color: 'var(--accent-amber)' }} data-testid="kb-results-note">
        Retrieved document text is UNTRUSTED (whoever uploaded it) and is shown as plain text.
      </div>
      {results.map((r, i) => {
        const flags = Array.from(new Set([...(r.flags ?? []), ...(r.doc_flags ?? [])]))
        return (
          <div key={r.chunk_id ?? i} data-testid="kb-result" data-doc={r.doc} style={{ marginBottom: 8 }}>
            <div style={{ fontSize: 11, display: 'flex', alignItems: 'center', flexWrap: 'wrap', gap: 4 }}>
              <span className="font-mono" data-testid="kb-result-source">
                {r.doc}{r.page ? ` · page ${r.page}` : ''}
              </span>
              <span className="text-muted">score {Number(r.score).toFixed(3)}</span>
              {label ? <LabelBadge label={label} /> : <span className="badge badge-danger" data-safety="untrusted" style={{ fontSize: 10 }}><SafetyIcon kind="untrusted" />UNTRUSTED</span>}
              <FlagBadges flags={flags} />
            </div>
            <UntrustedText value={r.text} untrusted />
          </div>
        )
      })}
    </div>
  )
}

/** Steps tab: the run's knowledge searches (node and agent tool): KB, result count, mode, flagged results. */
export function KnowledgeCalls({ events }: { events: RunEvent[] }) {
  const calls = events.filter(e => e.type === 'knowledge_search' || e.type === 'knowledge_access_denied')
  if (!calls.length) return null
  return (
    <div data-testid="kb-calls" style={{ marginTop: 8 }}>
      <div className="form-label">Knowledge searches</div>
      <ul style={{ margin: 0, paddingLeft: 18, fontSize: 11 }}>
        {calls.map(e => {
          const d = e.data as Record<string, unknown>
          const who = String(d.node_id ?? d.agent_node ?? '')
          return e.type === 'knowledge_access_denied' ? (
            <li key={e.seq} data-testid="kb-call-denied" style={{ color: 'var(--accent-red)' }}>
              {who}: knowledge base {String(d.kb)} refused ({String(d.reason ?? '')})
            </li>
          ) : (
            <li key={e.seq} data-testid="kb-call">
              {who}: <span className="font-mono">{String(d.kb)}</span> · {String(d.results)} results · {String(d.mode_used)}
              {Number(d.flagged_results) > 0 && (
                <span style={{ color: 'var(--accent-amber)' }} data-testid="kb-call-flagged"> · {String(d.flagged_results)} flagged</span>
              )}
            </li>
          )
        })}
      </ul>
    </div>
  )
}
