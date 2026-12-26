// src/flow/CompanyRuleNotes.tsx — 6.1: in the flow editor's node inspector, which company rules apply to the
// selected node (blocked, needs one / two approvers, checked at run time). The server computes this with the same
// analyzer as publish (POST /company-rules/check-flow); nothing is evaluated in the browser.

import { useQuery } from '@tanstack/react-query'
import { Link } from 'react-router-dom'
import { checkFlowRules } from '../api/companyRules'

export default function CompanyRuleNotes({ flow, nodeId }: { flow: unknown; nodeId: string }) {
  const key = JSON.stringify(flow)
  const q = useQuery({ queryKey: ['company-check', key], queryFn: () => checkFlowRules(flow), retry: false,
                       staleTime: 10_000 })
  if (!q.data || q.data.rules_version === 0) return null
  const notes = q.data.notes[nodeId] ?? []
  return (
    <div data-testid="company-rule-notes" style={{ marginTop: 10, fontSize: 12, borderTop: '1px solid var(--border)', paddingTop: 8 }}>
      <strong>Company rules</strong> (<Link to="/settings/company-rules">v{q.data.rules_version}</Link>)
      {notes.length === 0 ? <div className="text-muted">No company rule applies to this node.</div> : (
        <ul style={{ margin: '4px 0 0 16px' }}>
          {notes.map((n, i) => (
            <li key={`${n.rule_id}-${i}`} data-testid="company-rule-note" data-effect={n.effect}
                style={{ color: n.effect === 'deny' && !n.maybe ? 'var(--accent-red)' : undefined }}>
              <code>{n.rule_id}</code>{' '}
              {n.effect === 'deny' ? (n.maybe ? 'may block this step (checked at run time)' : 'blocks this step')
                : n.approvers > 1 ? `needs ${n.approvers} different approvers${n.different_groups ? ' from different groups' : ''}`
                  : 'needs an approval'}
              {n.maybe && n.effect === 'approval' ? ' (depends on run-time values)' : ''}: {n.reason}
            </li>
          ))}
        </ul>
      )}
    </div>
  )
}
