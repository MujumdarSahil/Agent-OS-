// 6.5 Settings sections: workspace switcher (every user), members of the current workspace (its admins), and the
// instance's workspaces (super-admin only). Display only: the server enforces every permission and audits changes.

import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Building2, UsersRound, Layers } from 'lucide-react'
import { ROLES, ROLE_LABEL, type Role } from '../api/auth'
import { apiErrorMessage } from '../api/flows'
import {
  bootstrapMember, createWorkspace, listInstanceWorkspaces, listMembers, listMyWorkspaces, removeMember, setMember,
  setWorkspaceStatus, switchWorkspace,
} from '../api/workspaces'
import { useAuth } from '../components/AuthContext'

type Note = { ok: boolean; text: string } | null

function Msg({ m }: { m: Note }) {
  if (!m) return null
  return <div data-testid="ws-msg" style={{ fontSize: 12, marginTop: 6, color: m.ok ? 'var(--accent-teal)' : 'var(--accent-red)' }}>{m.text}</div>
}

/** Compact switcher for the user menu: lists only the caller's own workspaces; switching is an explicit action. */
export function WorkspaceSwitcher() {
  const { me } = useAuth()
  const q = useQuery({ queryKey: ['my-workspaces'], queryFn: listMyWorkspaces, enabled: !!me?.user_id })
  const [err, setErr] = useState<string | null>(null)
  // an older server or an unexpected answer: show nothing rather than break the shell
  if (!me?.user_id || !q.data || !Array.isArray(q.data.workspaces)) return null
  const list = q.data.workspaces
  if (me.kind !== 'session') {
    const cur = list.find(w => w.current)
    return <div data-testid="ws-current" className="text-muted text-xs">Workspace: {cur?.name ?? me.workspace_id ?? 'none'}</div>
  }
  return (
    <div>
      <select className="form-input" data-testid="ws-switcher" aria-label="Current workspace" style={{ fontSize: 12, padding: '2px 4px' }}
              value={q.data.current ?? ''}
              onChange={async e => {
                setErr(null)
                try {
                  await switchWorkspace(e.target.value)
                  window.location.reload() // every page reloads its data from the new workspace
                } catch (x) {
                  setErr(apiErrorMessage(x))
                }
              }}>
        {q.data.current === null && <option value="">No workspace</option>}
        {list.map(w => <option key={w.id} value={w.id}>{w.name}</option>)}
      </select>
      {err && <div className="text-xs" style={{ color: 'var(--accent-red)' }}>{err}</div>}
    </div>
  )
}

/** Members of the CURRENT workspace (its admins): add by exact username or email, change role, remove. */
export function WorkspaceMembers() {
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ['ws-members'], queryFn: listMembers })
  const [user, setUser] = useState('')
  const [role, setRole] = useState<Role>('viewer')
  const [msg, setMsg] = useState<Note>(null)
  const done = (m: Note) => {
    setMsg(m)
    void qc.invalidateQueries({ queryKey: ['ws-members'] })
  }
  const add = useMutation({
    mutationFn: () => setMember(user.trim(), role),
    onSuccess: () => { setUser(''); done({ ok: true, text: 'Member saved' }) },
    onError: e => setMsg({ ok: false, text: apiErrorMessage(e) }),
  })
  return (
    <div className="card" data-testid="ws-members">
      <div className="flex items-center gap-2 mb-2"><UsersRound size={18} /><h3 style={{ fontWeight: 700, fontSize: 15 }}>Workspace members{q.data ? ` (${q.data.workspace_id})` : ''}</h3></div>
      <p className="text-muted text-xs mb-2">Add an existing user by their exact username or email. Roles apply to this workspace only.</p>
      <div className="flex gap-2" style={{ flexWrap: 'wrap' }}>
        <input className="form-input" data-testid="ws-member-user" aria-label="Username or email" placeholder="exact username or email" value={user} onChange={e => setUser(e.target.value)} />
        <select className="form-input" data-testid="ws-member-role" aria-label="Role in this workspace" value={role} onChange={e => setRole(e.target.value as Role)}>
          {ROLES.map(r => <option key={r} value={r}>{ROLE_LABEL[r]}</option>)}
        </select>
        <button className="btn btn-primary btn-sm" data-testid="ws-member-add" disabled={!user.trim() || add.isPending} onClick={() => add.mutate()}>Add or update</button>
      </div>
      <Msg m={msg} />
      <table className="table mt-2" style={{ fontSize: 12, width: '100%' }}>
        <thead><tr><th align="left">User</th><th align="left">Role</th><th /></tr></thead>
        <tbody>
          {(q.data?.members ?? []).map(m => (
            <tr key={m.user_id} data-testid={`ws-member-${m.username}`}>
              <td>{m.display_name} <span className="text-muted">({m.username}){m.disabled ? ', disabled' : ''}</span></td>
              <td>
                <select className="form-input" aria-label={`Role of ${m.username}`} value={m.role}
                        onChange={async e => {
                          try { await setMember(m.username, e.target.value as Role); done({ ok: true, text: 'Role changed' }) }
                          catch (x) { setMsg({ ok: false, text: apiErrorMessage(x) }) }
                        }}>
                  {ROLES.map(r => <option key={r} value={r}>{ROLE_LABEL[r]}</option>)}
                </select>
              </td>
              <td align="right">
                <button className="btn btn-ghost btn-sm" onClick={async () => {
                  try { await removeMember(m.user_id); done({ ok: true, text: `${m.username} removed` }) }
                  catch (x) { setMsg({ ok: false, text: apiErrorMessage(x) }) }
                }}>Remove</button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

/** Super-admin: the instance's workspaces (create, archive, bootstrap an admin). Grants no data access. */
export function InstanceWorkspaces() {
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ['super-workspaces'], queryFn: listInstanceWorkspaces })
  const [form, setForm] = useState({ id: '', name: '', admin: '' })
  const [msg, setMsg] = useState<Note>(null)
  const done = (m: Note) => {
    setMsg(m)
    void qc.invalidateQueries({ queryKey: ['super-workspaces'] })
  }
  const create = useMutation({
    mutationFn: () => createWorkspace(form.id.trim(), form.name.trim(), form.admin.trim() || undefined),
    onSuccess: w => { setForm({ id: '', name: '', admin: '' }); done({ ok: true, text: `Workspace ${w.id} created` }) },
    onError: e => setMsg({ ok: false, text: apiErrorMessage(e) }),
  })
  return (
    <div className="card" data-testid="ws-instance">
      <div className="flex items-center gap-2 mb-2"><Layers size={18} /><h3 style={{ fontWeight: 700, fontSize: 15 }}>Workspaces (super-admin)</h3></div>
      <p className="text-muted text-xs mb-2">Every change is written to the instance audit log. Creating or archiving a workspace does not give you access to its data.</p>
      <div className="flex gap-2" style={{ flexWrap: 'wrap' }}>
        <input className="form-input" data-testid="ws-new-id" aria-label="Workspace id" placeholder="id (a-z, 0-9, -)" value={form.id} onChange={e => setForm({ ...form, id: e.target.value })} />
        <input className="form-input" aria-label="Workspace name" placeholder="name" value={form.name} onChange={e => setForm({ ...form, name: e.target.value })} />
        <input className="form-input" aria-label="First admin" placeholder="first admin (exact username)" value={form.admin} onChange={e => setForm({ ...form, admin: e.target.value })} />
        <button className="btn btn-primary btn-sm" data-testid="ws-create" disabled={!form.id.trim() || create.isPending} onClick={() => create.mutate()}>Create</button>
      </div>
      <Msg m={msg} />
      <table className="table mt-2" style={{ fontSize: 12, width: '100%' }}>
        <thead><tr><th align="left">Workspace</th><th align="left">Status</th><th align="left">Members</th><th /></tr></thead>
        <tbody>
          {(q.data?.workspaces ?? []).map(w => (
            <tr key={w.id} data-testid={`ws-row-${w.id}`}>
              <td><Building2 size={12} /> {w.name} <span className="text-muted">({w.id})</span></td>
              <td>{w.status}</td>
              <td>{w.members}</td>
              <td align="right">
                {w.id !== 'default' && (
                  <button className="btn btn-ghost btn-sm" onClick={async () => {
                    try {
                      await setWorkspaceStatus(w.id, w.status === 'active' ? 'archived' : 'active')
                      done({ ok: true, text: `${w.id} ${w.status === 'active' ? 'archived' : 'unarchived'}` })
                    } catch (x) { setMsg({ ok: false, text: apiErrorMessage(x) }) }
                  }}>{w.status === 'active' ? 'Archive' : 'Unarchive'}</button>
                )}
                {w.status === 'active' && (
                  <button className="btn btn-ghost btn-sm" onClick={async () => {
                    const user = window.prompt(`Make which user (exact username) an admin of ${w.id}?`)
                    if (!user) return
                    try { await bootstrapMember(w.id, user.trim(), 'admin'); done({ ok: true, text: `${user} is an admin of ${w.id}` }) }
                    catch (x) { setMsg({ ok: false, text: apiErrorMessage(x) }) }
                  }}>Add admin</button>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}
