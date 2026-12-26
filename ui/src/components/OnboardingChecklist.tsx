// 5.7b: first-run checklist on the Overview. Progress is saved per user on the server (/api/v2/me/onboarding).
// UI state only: every step links to a page whose own permission checks apply. If the API is unavailable the
// checklist simply does not render (it never blocks the page).
import { Link } from 'react-router-dom'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { CheckCircle2, Circle } from 'lucide-react'
import { getOnboarding, saveOnboarding, type OnboardingState } from '../api/onboarding'

const ONBOARDING_KEY = ['me', 'onboarding']

function useOnboarding() {
  return useQuery({ queryKey: ONBOARDING_KEY, queryFn: getOnboarding, retry: false, staleTime: 30_000 })
}

// An older server or proxy may answer with something else: then the checklist is simply not shown (never a crash).
function valid(d: unknown): d is OnboardingState {
  const o = d as OnboardingState | null
  return !!o && typeof o === 'object' && Array.isArray(o.steps) && typeof o.total === 'number'
}

export function ShowChecklistButton() {
  const q = useOnboarding()
  const qc = useQueryClient()
  const m = useMutation({
    mutationFn: () => saveOnboarding({ dismissed: false }),
    onSuccess: data => qc.setQueryData(ONBOARDING_KEY, data),
  })
  if (!valid(q.data) || !q.data.dismissed || !q.data.persisted) return null
  return (
    <button className="btn btn-ghost btn-sm" data-testid="onboarding-show" onClick={() => m.mutate()}>
      Show checklist
    </button>
  )
}

export default function OnboardingChecklist() {
  const q = useOnboarding()
  const qc = useQueryClient()
  const m = useMutation({
    mutationFn: saveOnboarding,
    onSuccess: (data: OnboardingState) => qc.setQueryData(ONBOARDING_KEY, data),
  })
  const d = q.data
  if (!valid(d) || d.dismissed) return null

  const ticked = d.steps.filter(s => s.ticked).map(s => s.id)
  const toggle = (id: string, on: boolean) =>
    m.mutate({ done: on ? [...ticked, id] : ticked.filter(t => t !== id) })
  const pct = Math.round((d.completed / Math.max(d.total, 1)) * 100)
  const allDone = d.completed === d.total

  return (
    <section className="card onboarding" aria-labelledby="onboarding-title" data-testid="onboarding-checklist">
      <div className="onboarding-head">
        <div>
          <h3 id="onboarding-title" className="onboarding-title">
            {allDone ? 'You are set up' : 'Get started with AgentOS'}
          </h3>
          <p className="text-muted onboarding-sub">
            {allDone
              ? 'Every first-run step is done. You can hide this checklist.'
              : 'Four short steps to a first safe flow. Your progress is saved for your account.'}
            {!d.persisted && ' (Signed in with the legacy local token: progress is not saved.)'}
          </p>
        </div>
        <span className="onboarding-count" data-testid="onboarding-progress">{d.completed} of {d.total} done</span>
        {d.persisted && (
          <button className="btn btn-ghost btn-sm" data-testid="onboarding-dismiss"
            onClick={() => m.mutate({ dismissed: true })}>
            Hide checklist
          </button>
        )}
      </div>
      <div className="onboarding-bar" role="progressbar" aria-label="Checklist progress"
        aria-valuemin={0} aria-valuemax={d.total} aria-valuenow={d.completed}>
        <div style={{ width: `${pct}%` }} />
      </div>
      <ol className="onboarding-steps">
        {d.steps.map(s => (
          <li key={s.id} data-testid={`onboarding-step-${s.id}`} data-done={s.done ? 'true' : 'false'}>
            {s.done
              ? <CheckCircle2 size={18} color="var(--accent-teal)" aria-hidden="true" />
              : <Circle size={18} color="var(--text-muted)" aria-hidden="true" />}
            <div className="onboarding-step-text">
              <Link to={s.path} className="onboarding-step-link">{s.title}</Link>
              <span className="text-muted">{s.detail}{s.auto && ' Already done on this server.'}</span>
            </div>
            {d.persisted && !s.auto && (
              <label className="onboarding-mark">
                <input type="checkbox" checked={s.ticked} data-testid={`onboarding-mark-${s.id}`}
                  disabled={m.isPending} onChange={e => toggle(s.id, e.target.checked)} />
                Mark done
              </label>
            )}
          </li>
        ))}
      </ol>
      {m.isError && (
        <p role="alert" className="onboarding-error" data-testid="onboarding-error">
          Could not save your progress. Check that you are still signed in, then try again.
        </p>
      )}
    </section>
  )
}
