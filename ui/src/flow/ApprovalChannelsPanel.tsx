// src/flow/ApprovalChannelsPanel.tsx — 5.2 flow settings > approval channels. Where this flow's approval requests go
// (always AgentOS; optionally an internal Slack channel posting through a Slack app connection, and email to AgentOS
// users who may approve this flow), who may approve, and when a request expires. The server re-checks every rule on
// save and again at send time; confidential values are redacted outside AgentOS unless allowed here, secrets never leave.

import { useEffect, useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { getApprovalSettings, putApprovalSettings, type ApprovalSettings } from '../api/approvals'
import { errorText, listChannels } from '../api/notify'
import { listUsers } from '../api/auth'

export default function ApprovalChannelsPanel({ flowId, canBuild, onClose }: {
  flowId: string; canBuild: boolean; onClose: () => void
}) {
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ['approval-settings', flowId], queryFn: () => getApprovalSettings(flowId) })
  const channels = useQuery({ queryKey: ['notify-channels'], queryFn: listChannels, retry: false })
  const users = useQuery({ queryKey: ['users'], queryFn: listUsers, retry: false })
  const [s, setS] = useState<ApprovalSettings | null>(null)
  const [msg, setMsg] = useState<string | null>(null)
  useEffect(() => { if (q.data) setS(q.data) }, [q.data])
  if (!s) return <div className="card" style={{ width: 480, padding: 12 }}>Loading…</div>

  const slackChannels = (channels.data ?? []).filter(c => c.type === 'slack')
  const emailChannels = (channels.data ?? []).filter(c => c.type === 'email')
  const approverUsers = (users.data ?? []).filter(u => !u.disabled && (u.role === 'approver' || u.role === 'admin'))
  const toggle = (list: string[], id: string) => (list.includes(id) ? list.filter(x => x !== id) : [...list, id])
  const save = async () => {
    setMsg(null)
    try {
      const body: Partial<ApprovalSettings> = {
        approvers: s.approvers, expiry_minutes: s.expiry_minutes, slack: s.slack, email: s.email,
        confidential_to_slack: s.confidential_to_slack, confidential_to_email: s.confidential_to_email,
      }
      await putApprovalSettings(flowId, body)
      setMsg('Saved.')
      qc.invalidateQueries({ queryKey: ['approval-settings', flowId] })
    } catch (e) { setMsg(errorText(e)) }
  }
  return (
    <div className="card" style={{ width: 480, overflowY: 'auto', padding: 12, display: 'grid', gap: 10, alignContent: 'start' }}
         data-testid="approval-channels-panel">
      <div className="flex items-center" style={{ justifyContent: 'space-between' }}>
        <h3 style={{ margin: 0 }}>Approvals</h3>
        <button className="btn btn-ghost btn-sm" data-testid="approval-channels-close" onClick={onClose}>Close</button>
      </div>
      <div className="text-muted" style={{ fontSize: 12 }}>
        Requests always appear in AgentOS. Slack and email only notify: deciding there uses the same checks (role,
        approvers below, expiry, audit). Email never approves by reply or by a one-click link.
      </div>
      <label style={{ fontSize: 13 }}>Slack channel
        <select className="form-select" aria-label="Approval Slack channel" disabled={!canBuild}
                value={s.slack?.channel ?? ''} onChange={e => setS({ ...s, slack: e.target.value ? { channel: e.target.value } : null })}>
          <option value="">None</option>
          {slackChannels.map(c => <option key={c.name} value={c.name}>{c.name}</option>)}
        </select>
      </label>
      <label style={{ fontSize: 13 }}>Email channel
        <select className="form-select" aria-label="Approval email channel" disabled={!canBuild}
                value={s.email?.channel ?? ''}
                onChange={e => setS({ ...s, email: e.target.value ? { channel: e.target.value, recipients: s.email?.recipients ?? [] } : null })}>
          <option value="">None</option>
          {emailChannels.map(c => <option key={c.name} value={c.name}>{c.name}</option>)}
        </select>
      </label>
      {s.email && (
        <div data-testid="approval-email-recipients" style={{ fontSize: 13 }}>
          Email recipients (AgentOS users who can approve; an admin sets their address)
          {approverUsers.map(u => (
            <label key={u.id} className="flex gap-2 items-center">
              <input type="checkbox" disabled={!canBuild} checked={s.email!.recipients.includes(u.id)}
                     onChange={() => setS({ ...s, email: { ...s.email!, recipients: toggle(s.email!.recipients, u.id) } })} />
              {u.username}
            </label>
          ))}
          {!approverUsers.length && <div className="text-muted">Only admins can list users; ask an admin to pick recipients.</div>}
        </div>
      )}
      <div style={{ fontSize: 13 }}>
        Who may approve (empty = anyone with the Approver or Admin role)
        <div className="flex gap-2">
          {(['approver', 'admin'] as const).map(r => (
            <label key={r} className="flex gap-2 items-center">
              <input type="checkbox" disabled={!canBuild} checked={s.approvers.roles.includes(r)}
                     onChange={() => setS({ ...s, approvers: { ...s.approvers, roles: toggle(s.approvers.roles, r) as ('approver' | 'admin')[] } })} />
              every {r}
            </label>
          ))}
        </div>
        {approverUsers.map(u => (
          <label key={u.id} className="flex gap-2 items-center">
            <input type="checkbox" disabled={!canBuild} checked={s.approvers.users.includes(u.id)}
                   onChange={() => setS({ ...s, approvers: { ...s.approvers, users: toggle(s.approvers.users, u.id) } })} />
            {u.username}
          </label>
        ))}
      </div>
      <label style={{ fontSize: 13 }}>Expires after (minutes)
        <input className="form-input" type="number" min={5} max={43200} aria-label="Approval expiry minutes" disabled={!canBuild}
               value={s.expiry_minutes} onChange={e => setS({ ...s, expiry_minutes: Number(e.target.value) })} />
      </label>
      <label className="flex gap-2 items-center" style={{ fontSize: 13 }}>
        <input type="checkbox" disabled={!canBuild} checked={s.confidential_to_slack}
               onChange={e => setS({ ...s, confidential_to_slack: e.target.checked })} />
        Show confidential values in Slack (secrets are never sent)
      </label>
      <label className="flex gap-2 items-center" style={{ fontSize: 13 }}>
        <input type="checkbox" disabled={!canBuild} checked={s.confidential_to_email}
               onChange={e => setS({ ...s, confidential_to_email: e.target.checked })} />
        Show confidential values in email (secrets are never sent)
      </label>
      <div className="flex gap-2 items-center">
        <button className="btn btn-primary btn-sm" data-testid="approval-channels-save" disabled={!canBuild} onClick={save}>Save</button>
        {msg && <span data-testid="approval-channels-msg" style={{ fontSize: 12 }}>{msg}</span>}
      </div>
    </div>
  )
}
