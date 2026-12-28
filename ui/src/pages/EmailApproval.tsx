// src/pages/EmailApproval.tsx — 5.2 the page an approval email links to: /approvals/r#<reference>. The reference is
// in the URL fragment, so the browser never sends it to a server (no access log, no Referer). This page is only
// reachable after login; it POSTs the reference in a JSON body, shows the same approval card as Work > Approvals, and
// decides through the normal CSRF-protected decide path (channel "email"). The reference alone grants nothing.

import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { decideEmailRef, openEmailRef } from '../api/approvals'
import { errorText } from '../api/notify'
import { DecisionNotice, RunApproval, useDecisionNotice } from '../flow/RunWidgets'

export default function EmailApproval() {
  const [ref] = useState(() => window.location.hash.replace(/^#/, ''))
  const [target, setTarget] = useState<{ flow_id: string; run_id: string; expires_ts: number } | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [notice, showNotice] = useDecisionNotice()
  useEffect(() => {
    // drop the reference from the address bar and history as soon as it is read
    if (window.location.hash) window.history.replaceState(null, '', window.location.pathname)
    if (!ref) { setError('This approval link is incomplete.'); return }
    openEmailRef(ref).then(setTarget).catch(e => setError(errorText(e)))
  }, [ref])
  return (
    <div data-testid="email-approval-page">
      <meta name="referrer" content="no-referrer" />
      <div className="page-header">
        <h2>Approval from email</h2>
        <p>You opened an approval link. Deciding here is the same as in Work &gt; Approvals: your role, the flow's approver
          rules and expiry apply, and the decision is audited as coming from email.</p>
      </div>
      <DecisionNotice notice={notice} />
      {error && <div className="card" data-testid="email-approval-error" style={{ color: 'var(--accent-red)' }}>{error}</div>}
      {target && (
        <div className="card approval-surface" style={{ padding: 4 }}>
          <div className="text-muted" style={{ fontSize: 12, margin: 8 }}>
            Expires {new Date(target.expires_ts * 1000).toLocaleString()} · <Link to="/approvals">all approvals</Link>
          </div>
          <RunApproval flowId={target.flow_id} runId={target.run_id} onDecided={showNotice}
            decide={async (_node, approve, confirmLookalike) => { await decideEmailRef(ref, approve, confirmLookalike) }} />
        </div>
      )}
    </div>
  )
}
