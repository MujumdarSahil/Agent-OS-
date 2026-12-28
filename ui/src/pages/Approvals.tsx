// src/pages/Approvals.tsx — 2.4e: Work > Approvals. Every waiting approval across flows, each with
// the full sink call and labels (the 2.4d-fix card) and inline approve / reject.
// 2.5a-fix: the decision confirmation is shown at page level, so it stays after the list refresh
// removes the decided run (even when no approvals are left).

import ThreatTicker from '../theme/ThreatTicker'
import { useAllRuns } from '../flow/allRuns'
import { DecisionNotice, RunApproval, useDecisionNotice } from '../flow/RunWidgets'
import EmptyState from '../components/EmptyState'

export default function Approvals() {
  const q = useAllRuns()
  const [decisionNotice, showDecision] = useDecisionNotice()
  // 4.2: test runs (trigger "test") are advanced only by the flow test runner: never shown here
  const waiting = (q.data ?? []).filter(r => r.status === 'waiting' && r.trigger !== 'test')
  return (
    <div data-testid="approvals-page">
      <div className="page-header" style={{ display: 'flex', alignItems: 'center' }}>
        <div>
          <h2>Approvals</h2>
          <p>Runs paused before a side effect. Each card shows the exact call that approving releases.</p>
        </div>
        <button className="btn btn-ghost btn-sm ml-auto" onClick={() => q.refetch()}>Refresh</button>
      </div>
      <ThreatTicker />
      <DecisionNotice notice={decisionNotice} />
      {q.isLoading ? <div className="text-muted">Loading…</div> : waiting.length === 0 ? (
        <div className="card"><EmptyState testid="approvals-empty" title="Nothing is waiting for an approval" action={{ label: 'Open your flows', to: '/flows' }}>
          Runs stop here when a flow reaches an approval step. Add an approval before any email, Slack or HTTP step a person should check.
        </EmptyState></div>
      ) : (
        <div className="card" style={{ padding: 4 }}>
          {waiting.map(r => (
            <RunApproval key={r.run_id} flowId={r.flow_id} runId={r.run_id} refresh={[['all-runs'], ['overview']]}
              onDecided={showDecision} />
          ))}
        </div>
      )}
    </div>
  )
}
