// 5.7b: one empty-state pattern for every list page: what is missing, why it matters, and ONE next action.
import type { ReactNode } from 'react'
import { Link } from 'react-router-dom'

export interface EmptyAction {
  label: string
  to?: string        // in-app route
  focusId?: string   // id of a form field on the same page to move focus to
}

export default function EmptyState({ title, children, action, testid }: {
  title: string
  children?: ReactNode
  action?: EmptyAction
  testid?: string
}) {
  const focus = (id: string) => {
    const el = document.getElementById(id)
    if (el) {
      el.scrollIntoView({ block: 'center' })
      el.focus()
    }
  }
  return (
    <div className="empty-state" data-testid={testid} role="status">
      <h3>{title}</h3>
      {children && <p>{children}</p>}
      {action?.to && <Link className="btn btn-primary btn-sm" to={action.to} data-testid={testid ? `${testid}-action` : undefined}>{action.label}</Link>}
      {action?.focusId && (
        <button type="button" className="btn btn-primary btn-sm" onClick={() => focus(action.focusId!)}
          data-testid={testid ? `${testid}-action` : undefined}>
          {action.label}
        </button>
      )}
    </div>
  )
}
