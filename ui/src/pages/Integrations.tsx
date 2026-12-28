// src/pages/Integrations.tsx — 5.2 Settings > Integrations. Every user links their own Slack account once ("Sign in
// with Slack" through the admin's Slack app; the server keeps no Slack token) and can unlink it (takes effect at the
// next click). Admins choose the Slack app, set the signing secret / app-level token (write-only, vault), switch Socket
// Mode, and map Slack users to AgentOS users. Approval buttons in Slack only ever act as the linked AgentOS user.

import ThreatTicker from '../theme/ThreatTicker'
import { useEffect, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link2, Trash2 } from 'lucide-react'
import {
  LINK_RESULTS, adminLink, allLinks, getSlackConfig, myLinks, putSlackConfig, removeLink, startLink,
  type SlackLink,
} from '../api/approvals'
import { listApps } from '../api/oauth'
import { listUsers } from '../api/auth'
import { errorText } from '../api/notify'
import { useAuth } from '../components/AuthContext'

const when = (ts: number) => new Date(ts * 1000).toLocaleString()

function LinksTable({ links, users, onRemove, testid }: {
  links: SlackLink[]; users?: Record<string, string>; onRemove: (id: string) => void; testid: string
}) {
  if (!links.length) return <div className="text-muted" data-testid={`${testid}-empty`}>No linked Slack account.</div>
  return (
    <table className="table" data-testid={testid}>
      <thead><tr><th>Slack workspace</th><th>Slack user</th>{users && <th>AgentOS user</th>}<th>How</th><th>Linked</th><th /></tr></thead>
      <tbody>
        {links.map(l => (
          <tr key={l.id}>
            <td><code>{l.team_id}</code></td>
            <td><code>{l.slack_user_id}</code></td>
            {users && <td>{users[l.user_id] ?? l.user_id}</td>}
            <td>{l.method === 'oidc' ? 'Sign in with Slack' : `admin (${l.linked_by})`}</td>
            <td>{when(l.created_ts)}</td>
            <td style={{ textAlign: 'right' }}>
              <button className="btn btn-secondary btn-sm" aria-label={`Unlink ${l.slack_user_id}`} onClick={() => onRemove(l.id)}>
                <Trash2 size={12} /> Unlink
              </button>
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  )
}

function AdminSlack() {
  const qc = useQueryClient()
  const cfg = useQuery({ queryKey: ['slack-config'], queryFn: getSlackConfig })
  const apps = useQuery({ queryKey: ['oauth-apps'], queryFn: listApps })
  const users = useQuery({ queryKey: ['users'], queryFn: listUsers })
  const links = useQuery({ queryKey: ['slack-links-all'], queryFn: allLinks })
  const [f, setF] = useState({ app_id: '', socket_mode: false, signing_secret: '', app_token: '' })
  const [map, setMap] = useState({ user_id: '', team_id: '', slack_user_id: '' })
  const [msg, setMsg] = useState<string | null>(null)
  useEffect(() => {
    if (cfg.data) setF(x => ({ ...x, app_id: cfg.data.app_id ?? '', socket_mode: cfg.data.socket_mode }))
  }, [cfg.data])
  const save = useMutation({
    mutationFn: () => putSlackConfig({
      app_id: f.app_id || null, socket_mode: f.socket_mode,
      ...(f.signing_secret ? { signing_secret: f.signing_secret } : {}), ...(f.app_token ? { app_token: f.app_token } : {}),
    }),
    onSuccess: () => { setF(x => ({ ...x, signing_secret: '', app_token: '' })); setMsg('Saved.'); qc.invalidateQueries({ queryKey: ['slack-config'] }) },
    onError: e => setMsg(errorText(e)),
  })
  const link = useMutation({
    mutationFn: () => adminLink(map),
    onSuccess: () => { setMap({ user_id: '', team_id: '', slack_user_id: '' }); setMsg('Linked.'); qc.invalidateQueries({ queryKey: ['slack-links-all'] }) },
    onError: e => setMsg(errorText(e)),
  })
  const unlink = useMutation({ mutationFn: removeLink, onSuccess: () => qc.invalidateQueries({ queryKey: ['slack-links-all'] }) })
  const names = Object.fromEntries((users.data ?? []).map(u => [u.id, u.username]))
  const slackApps = (apps.data ?? []).filter(a => a.provider === 'slack')
  const c = cfg.data
  return (
    <div className="card" data-testid="slack-admin" style={{ display: 'grid', gap: 10 }}>
      <h3 style={{ margin: 0 }}>Slack app for approvals (admin)</h3>
      <div className="text-muted" style={{ fontSize: 12 }}>
        Interactivity: {c?.http_interactivity ? <>HTTP at <code>{c.interactivity_url}</code></> : 'HTTP off (needs AGENTOS_PUBLIC_URL over https and a signing secret)'}
        {' · '}Socket Mode: {c?.socket_mode_running ? 'connected / connecting' : 'off'}
        {' · '}Signing secret: {c?.signing_secret_set ? 'set' : 'not set'} · App-level token: {c?.app_token_set ? 'set' : 'not set'}
      </div>
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, minmax(0,1fr))', gap: 8 }}>
        <select className="form-select" aria-label="Slack app" value={f.app_id} onChange={e => setF({ ...f, app_id: e.target.value })}>
          <option value="">Choose the Slack provider app…</option>
          {slackApps.map(a => <option key={a.id} value={a.id}>{a.display_name || a.id}</option>)}
        </select>
        <label className="flex gap-2 items-center" style={{ fontSize: 13 }}>
          <input type="checkbox" aria-label="Socket Mode" checked={f.socket_mode} onChange={e => setF({ ...f, socket_mode: e.target.checked })} />
          Socket Mode (no public URL needed; outbound WebSocket)
        </label>
        <input className="form-input" type="password" autoComplete="new-password" aria-label="Signing secret"
          placeholder={c?.signing_secret_set ? 'signing secret (set; type to replace)' : 'signing secret (HTTP interactivity)'}
          value={f.signing_secret} onChange={e => setF({ ...f, signing_secret: e.target.value })} />
        <input className="form-input" type="password" autoComplete="new-password" aria-label="App-level token"
          placeholder={c?.app_token_set ? 'app-level token (set; type to replace)' : 'app-level token (Socket Mode)'}
          value={f.app_token} onChange={e => setF({ ...f, app_token: e.target.value })} />
      </div>
      <div><button className="btn btn-primary btn-sm" data-testid="slack-config-save" onClick={() => save.mutate()}>Save Slack settings</button></div>
      <h4 style={{ margin: '8px 0 0' }}>Map a Slack user to an AgentOS user</h4>
      <div className="flex gap-2">
        <select className="form-select" aria-label="AgentOS user" value={map.user_id} onChange={e => setMap({ ...map, user_id: e.target.value })}>
          <option value="">AgentOS user…</option>
          {(users.data ?? []).map(u => <option key={u.id} value={u.id}>{u.username} ({u.role})</option>)}
        </select>
        <input className="form-input" aria-label="Slack team id" placeholder="team id (T…)" value={map.team_id} onChange={e => setMap({ ...map, team_id: e.target.value.trim() })} />
        <input className="form-input" aria-label="Slack user id" placeholder="Slack user id (U…)" value={map.slack_user_id} onChange={e => setMap({ ...map, slack_user_id: e.target.value.trim() })} />
        <button className="btn btn-secondary btn-sm" data-testid="slack-map-save" disabled={!map.user_id || !map.team_id || !map.slack_user_id} onClick={() => link.mutate()}>Link</button>
      </div>
      {msg && <div data-testid="slack-admin-msg" style={{ fontSize: 12 }}>{msg}</div>}
      <LinksTable links={links.data ?? []} users={names} onRemove={id => unlink.mutate(id)} testid="slack-links-all" />
    </div>
  )
}

export default function Integrations() {
  const qc = useQueryClient()
  const { can, me } = useAuth()
  const mine = useQuery({ queryKey: ['slack-links-mine'], queryFn: myLinks })
  const [msg, setMsg] = useState<string | null>(null)
  useEffect(() => {
    const r = new URLSearchParams(window.location.search).get('slack_link')
    if (r) setMsg(LINK_RESULTS[r] ?? `Result: ${r}`)
  }, [])
  const go = async () => {
    setMsg(null)
    try {
      const { authorize_url } = await startLink()
      window.location.assign(authorize_url)
    } catch (e) { setMsg(errorText(e)) }
  }
  const unlink = useMutation({ mutationFn: removeLink, onSuccess: () => qc.invalidateQueries({ queryKey: ['slack-links-mine'] }) })
  return (
    <div data-testid="integrations-page">
      <div className="page-header">
        <h2>Integrations</h2>
        <p>Decide approvals from Slack or email. Every decision still goes through AgentOS: your role, the flow's approver
          rules, expiry and the audit log apply exactly as in this UI.</p>
      </div>
      <ThreatTicker />
      <div className="card" data-testid="slack-link-card" style={{ display: 'grid', gap: 8 }}>
        <h3 style={{ margin: 0 }}>My Slack account</h3>
        <div className="text-muted" style={{ fontSize: 12 }}>
          Linking lets the Approve / Reject buttons in Slack act as <b>{me?.username ?? 'you'}</b>. AgentOS keeps no Slack
          token. Unlinking takes effect at the next click.
        </div>
        <div><button className="btn btn-primary btn-sm" data-testid="slack-link-start" onClick={go}><Link2 size={12} /> Link my Slack account</button></div>
        {msg && <div data-testid="slack-link-msg" style={{ fontSize: 12 }}>{msg}</div>}
        <LinksTable links={mine.data ?? []} onRemove={id => unlink.mutate(id)} testid="slack-links-mine" />
      </div>
      {can('admin') && <AdminSlack />}
    </div>
  )
}
