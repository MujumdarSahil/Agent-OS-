// src/flow/RunWidgets.tsx — 2.4e: the run panel's approval card and blocked-call list, for pages
// outside the editor (Overview, Approvals, Security log). Each loads one run's events over HTTP
// and derives the card / provenance with the same runModel functions as the results panel, so
// the rendering (labels, plain-text untrusted values) is identical.

import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { Link } from 'react-router-dom'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { apiErrorMessage, decideApproval, getApprovalVotes, getRunEvents, type DecisionResult } from '../api/flows'
import { approvalRequests, channelLabel } from '../api/approvals'
import { ApprovalCard, BlockedList, useApprovalValues } from './RunPanel'
import { blockedCalls, pendingApproval, type RunEvent } from './runModel'
import { runHref } from './allRuns'

export function useRunEventsOnce(flowId: string, runId: string) {
  return useQuery({
    queryKey: ['run-events', flowId, runId],
    queryFn: async () => (await getRunEvents(flowId, runId)) as RunEvent[],
  })
}

/** How long the page-level decision confirmation stays visible (at least 5 s). */
export const DECISION_NOTICE_MS = 6000

/** Page-level decision confirmation. It lives on the page, not on the card, so it survives the card list
 *  refresh that removes the decided run (the approver must still see what happened). */
export function useDecisionNotice(): [string | null, (message: string) => void] {
  const [notice, setNotice] = useState<string | null>(null)
  const timer = useRef<number | null>(null)
  useEffect(() => () => { if (timer.current) window.clearTimeout(timer.current) }, [])
  const show = useCallback((message: string) => {
    setNotice(message)
    if (timer.current) window.clearTimeout(timer.current)
    timer.current = window.setTimeout(() => setNotice(null), DECISION_NOTICE_MS)
  }, [])
  return [notice, show]
}

export function DecisionNotice({ notice }: { notice: string | null }) {
  if (!notice) return null
  return (
    <div role="status" aria-live="polite" data-testid="approval-decided" className="card"
      style={{ padding: '8px 12px', marginBottom: 12, borderColor: 'var(--accent-teal)', fontSize: 13 }}>
      {notice}
    </div>
  )
}

/** Approval card for a waiting run. After a decision the given query keys are refreshed (the card then
 *  disappears with the run); the confirmation is reported to the page through ``onDecided``. */
export function RunApproval({ flowId, runId, refresh = [], onDecided, decide }: {
  flowId: string; runId: string; refresh?: string[][]; onDecided?: (message: string) => void
  // 5.2: the email approval page decides through its single-use reference (channel "email")
  decide?: (nodeId: string, approve: boolean, confirmLookalike: boolean) => Promise<void>
}) {
  const qc = useQueryClient()
  const q = useRunEventsOnce(flowId, runId)
  // 5.2: where this request was sent (AgentOS, Slack, email) and when it expires
  const sent = useQuery({ queryKey: ['approval-requests', flowId, runId], queryFn: () => approvalRequests(flowId, runId),
                          retry: false })
  const approval = useApprovalValues(flowId, runId,
    useMemo(() => (q.data ? pendingApproval(q.data) : undefined), [q.data])) // 6.2: exact values (T-14)
  const [deciding, setDeciding] = useState(false)
  const [error, setError] = useState<string | null>(null)

  if (q.isLoading) return <div className="text-muted" style={{ fontSize: 12 }}>Loading approval…</div>
  if (!approval) return null

  const onDecide = async (approve: boolean, confirmLookalike = false) => {
    setDeciding(true)
    setError(null)
    try {
      let res: DecisionResult | undefined
      if (decide) await decide(approval.nodeId, approve, confirmLookalike)
      else res = await decideApproval(flowId, runId, approval.nodeId, approve, confirmLookalike, approval.waitingSeq)
      // 6.1 Part B: a two-person approval vote that is not the last one: the run keeps waiting
      if (res && (res.required_approvers ?? 1) > 1 && res.status === 'waiting') {
        onDecided?.(`Your approval is recorded (${res.votes} of ${res.required_approvers}); a different person must also approve.`)
      } else if (approval.review) {
        onDecided?.(approve ? `Accepted: ${runId} continues; nothing was sent again.`
          : `Stopped: ${runId} ended. What was already sent cannot be undone.`)
      } else {
        onDecided?.(approve ? `Approved: ${runId} continues.` : `Rejected: nothing was sent for ${runId}.`)
      }
      setDeciding(false)
      for (const key of [['run-events', flowId, runId], ['approval-votes', flowId, runId], ...refresh]) {
        await qc.invalidateQueries({ queryKey: key })
      }
    } catch (e) {
      setError(`Decision failed: ${apiErrorMessage(e)}`)
      setDeciding(false)
    }
  }

  return (
    <div data-testid="run-approval" data-run-id={runId}>
      <ApprovalCard
        approval={approval}
        deciding={deciding}
        onDecide={onDecide}
        title={
          <>
            {approval.review ? 'Review' : 'Approval'} required: <code>{approval.nodeId}</code> in <Link to={runHref(flowId, runId)}>{flowId}</Link>
          </>
        }
      />
      <VotesLine flowId={flowId} runId={runId} nodeId={approval.nodeId} />
      {/* 5.2: tolerate an unexpected body (older server, proxy): the card must never fail because of this line */}
      <SentTo info={(Array.isArray(sent.data?.requests) ? sent.data.requests : [])
        .filter(r => r.node_id === approval.nodeId).at(-1)} />
      {error && <div style={{ color: 'var(--accent-red)', fontSize: 12, margin: '0 8px' }}>{error}</div>}
    </div>
  )
}

/** 6.1 Part B: "Two-person approval: 1 of 2 (alice)". Shown only when the wait needs more than one approver. */
export function VotesLine({ flowId, runId, nodeId }: { flowId: string; runId: string; nodeId: string }) {
  const q = useQuery({ queryKey: ['approval-votes', flowId, runId, nodeId],
                       queryFn: () => getApprovalVotes(flowId, runId, nodeId), retry: false })
  const v = q.data
  if (!v || !v.waiting || (v.required_approvers ?? 1) < 2) return null
  return (
    <div data-testid="approval-votes" style={{ fontSize: 12, margin: '0 8px 6px', color: 'var(--accent-amber)' }}>
      Needs {v.required_approvers} different approvers{v.different_groups ? ' from different groups' : ''} (not the
      person who started the run or published the flow): {v.votes} of {v.required_approvers}
      {v.approved_by.length > 0 && <> · approved by {v.approved_by.join(', ')}</>}
    </div>
  )
}

/** 5.2: "Sent to: AgentOS, Slack approvals · expires ..." and, once decided, which channel decided it. */
export function SentTo({ info }: { info?: { sent_to: string[]; expires_ts: number; decided: { by: string; decision: string; channel: string } | null } }) {
  if (!info) return null
  return (
    <div className="text-muted" data-testid="approval-sent-to" style={{ fontSize: 12, margin: '0 8px 6px' }}>
      Sent to: {info.sent_to.map(channelLabel).join(', ')} · expires {new Date(info.expires_ts * 1000).toLocaleString()}
      {info.decided && <> · {info.decided.decision} by {info.decided.by} via {info.decided.channel}</>}
    </div>
  )
}

/** Blocked calls of one run with provenance chains; optionally only the given event seqs. */
export function RunBlocked({ flowId, runId, seqs }: { flowId: string; runId: string; seqs?: number[] }) {
  const q = useRunEventsOnce(flowId, runId)
  const blocked = useMemo(() => {
    const all = q.data ? blockedCalls(q.data) : []
    return seqs ? all.filter(b => seqs.includes(b.seq)) : all
  }, [q.data, seqs])
  if (q.isLoading) return <div className="text-muted" style={{ fontSize: 12 }}>Loading provenance…</div>
  return (
    <div data-testid="run-blocked" data-run-id={runId} style={{ fontSize: 12 }}>
      <div className="text-muted" style={{ marginBottom: 4 }}>
        Run <Link to={runHref(flowId, runId)}><code>{runId}</code></Link> · flow <code>{flowId}</code>
      </div>
      <BlockedList blocked={blocked} empty="Blocked event found, but its provenance could not be rebuilt." />
    </div>
  )
}
