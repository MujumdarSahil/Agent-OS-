// src/pages/Connections.tsx — 5.1 Settings > Connections. Admins register provider apps (their own client id; the
// client secret is write-only and goes to the vault). Builders connect an account once (Authorization Code + PKCE on
// the server; this page only opens the provider's page), see status / scopes / last used, re-authorize and
// disconnect. No token or secret ever reaches the browser.

import ThreatTicker from '../theme/ThreatTicker'
import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link2, Plug, RefreshCw, Trash2 } from 'lucide-react'
import {
  CALLBACK_RESULTS, createApp, deleteApp, disconnect, getProviders, listApps, listConnections, reauthorize,
  startConnection, type OAuthApp, type OAuthConnection, type Purpose,
} from '../api/oauth'
import { errorText } from '../api/notify'
import { useAuth } from '../components/AuthContext'
import EmptyState from '../components/EmptyState'

const STATUS_BADGE: Record<string, string> = {
  active: 'badge-success', insufficient_scopes: 'badge-warning', needs_reauth: 'badge-warning', revoked: 'badge-default',
}

const when = (ts: number | null) => (ts ? new Date(ts * 1000).toLocaleString() : '—')

function AppForm({ onDone }: { onDone: () => void }) {
  const [f, setF] = useState({ id: '', provider: 'google', client_id: '', client_secret: '', tenant: '', github_scope: 'public_repo',
                               authorize_url: '', token_url: '', revoke_url: '', scopes: '' })
  const [err, setErr] = useState<string | null>(null)
  const save = async () => {
    setErr(null)
    try {
      await createApp({
        id: f.id, provider: f.provider, client_id: f.client_id,
        ...(f.client_secret ? { client_secret: f.client_secret } : {}),
        ...(f.provider === 'microsoft' ? { tenant: f.tenant || null } : {}),
        ...(f.provider === 'github' ? { github_scope: f.github_scope } : {}),
        ...(f.provider === 'generic' ? {
          custom: { authorize_url: f.authorize_url, token_url: f.token_url, ...(f.revoke_url ? { revoke_url: f.revoke_url } : {}) },
          custom_scopes: f.scopes.split(/[\s,]+/).filter(Boolean),
        } : {}),
      })
      onDone()
    } catch (e) { setErr(errorText(e)) }
  }
  return (
    <div className="card" data-testid="oauth-app-form" style={{ display: 'grid', gridTemplateColumns: 'repeat(2, minmax(0,1fr))', gap: 8 }}>
      <input className="form-input" aria-label="Provider app id" placeholder="id (e.g. google)" value={f.id} onChange={e => setF({ ...f, id: e.target.value })} />
      <select className="form-select" aria-label="Provider" value={f.provider} onChange={e => setF({ ...f, provider: e.target.value })}>
        <option value="google">Google (Gmail)</option>
        <option value="slack">Slack app</option>
        <option value="microsoft">Microsoft 365</option>
        <option value="github">GitHub</option>
        <option value="generic">Generic OAuth2 (http_request only)</option>
      </select>
      {f.provider === 'generic' && <>
        <input className="form-input" aria-label="Authorize URL" placeholder="https://… authorize URL" value={f.authorize_url} onChange={e => setF({ ...f, authorize_url: e.target.value })} />
        <input className="form-input" aria-label="Token URL" placeholder="https://… token URL" value={f.token_url} onChange={e => setF({ ...f, token_url: e.target.value })} />
        <input className="form-input" aria-label="Revoke URL" placeholder="https://… revoke URL (optional)" value={f.revoke_url} onChange={e => setF({ ...f, revoke_url: e.target.value })} />
        <input className="form-input" aria-label="Scopes" placeholder="scopes (space separated)" value={f.scopes} onChange={e => setF({ ...f, scopes: e.target.value })} />
      </>}
      <input className="form-input" aria-label="Client id" placeholder="client id" value={f.client_id} onChange={e => setF({ ...f, client_id: e.target.value })} />
      <input className="form-input" type="password" autoComplete="new-password" aria-label="Client secret" placeholder="client secret (stored in the vault)" value={f.client_secret} onChange={e => setF({ ...f, client_secret: e.target.value })} />
      {f.provider === 'microsoft' && (
        <input className="form-input" aria-label="Tenant" placeholder="tenant id or domain ('common' only if you mean it)" value={f.tenant} onChange={e => setF({ ...f, tenant: e.target.value })} />
      )}
      {f.provider === 'github' && (
        <select className="form-select" aria-label="GitHub scope" value={f.github_scope} onChange={e => setF({ ...f, github_scope: e.target.value })}>
          <option value="public_repo">public_repo (public repositories)</option>
          <option value="repo">repo (private repositories too)</option>
        </select>
      )}
      <div className="flex gap-2 items-center" style={{ gridColumn: '1 / -1' }}>
        <button className="btn btn-primary btn-sm" data-testid="oauth-app-save" onClick={save}>Add provider app</button>
        {err && <span data-testid="oauth-error" style={{ fontSize: 12, color: 'var(--accent-red)' }}>{err}</span>}
      </div>
    </div>
  )
}

function purposesFor(provider: string | undefined): Purpose[] {
  if (provider === 'slack') return ['send']
  if (provider === 'github' || provider === 'generic') return ['api']
  return ['send', 'read', 'send+read']
}

function ConnectForm({ apps, onDone }: { apps: OAuthApp[]; onDone: () => void }) {
  const [f, setF] = useState<{ app_id: string; purpose: Purpose; name: string; confidentiality: string }>(
    { app_id: apps[0]?.id ?? '', purpose: 'send', name: '', confidentiality: 'confidential' })
  const [err, setErr] = useState<string | null>(null)
  const purposes = purposesFor(apps.find(a => a.id === f.app_id)?.provider)
  const go = async () => {
    setErr(null)
    try {
      const r = await startConnection({ ...f, purpose: purposes.includes(f.purpose) ? f.purpose : purposes[0] })
      window.open(r.authorize_url, '_blank', 'noopener')
      onDone()
    } catch (e) { setErr(errorText(e)) }
  }
  return (
    <div className="card" data-testid="oauth-connect-form" style={{ display: 'grid', gridTemplateColumns: 'repeat(2, minmax(0,1fr))', gap: 8 }}>
      <select className="form-select" aria-label="Provider app" value={f.app_id} onChange={e => setF({ ...f, app_id: e.target.value })}>
        {apps.map(a => <option key={a.id} value={a.id}>{a.id} ({a.provider})</option>)}
      </select>
      <select className="form-select" aria-label="Purpose" value={f.purpose} onChange={e => setF({ ...f, purpose: e.target.value as Purpose })}>
        {purposes.map(p => <option key={p} value={p}>{p === 'send+read' ? 'send and read' : p}</option>)}
      </select>
      <input className="form-input" aria-label="Connection name" placeholder="name (e.g. Support inbox)" value={f.name} onChange={e => setF({ ...f, name: e.target.value })} />
      <select className="form-select" aria-label="Confidentiality of incoming data" value={f.confidentiality} onChange={e => setF({ ...f, confidentiality: e.target.value })}>
        {['public', 'internal', 'confidential', 'secret'].map(c => <option key={c} value={c}>{c}</option>)}
      </select>
      <div className="flex gap-2 items-center" style={{ gridColumn: '1 / -1' }}>
        <button className="btn btn-primary btn-sm" data-testid="oauth-connect" onClick={go} disabled={!f.app_id || !f.name.trim()}><Plug size={12}/> Connect</button>
        <span className="text-muted" style={{ fontSize: 11 }}>Opens the provider's page in a new tab; only the minimal scopes for the purpose are requested.</span>
        {err && <span data-testid="oauth-error" style={{ fontSize: 12, color: 'var(--accent-red)' }}>{err}</span>}
      </div>
    </div>
  )
}

function disconnectMessage(r: { revoked_at_provider: boolean | null }): string {
  if (r.revoked_at_provider === null) return 'Disconnected; tokens deleted. This provider has no revocation endpoint: also remove the app grant in your account settings.'
  if (r.revoked_at_provider) return 'Disconnected: revoked at the provider and tokens deleted.'
  return 'Disconnected: tokens deleted, but revocation at the provider failed (remove the grant in your account settings).'
}

export default function Connections() {
  const qc = useQueryClient()
  const { can } = useAuth()
  const isAdmin = can('admin')
  const providers = useQuery({ queryKey: ['oauth-providers'], queryFn: getProviders })
  const apps = useQuery({ queryKey: ['oauth-apps'], queryFn: listApps })
  const conns = useQuery({ queryKey: ['oauth-connections'], queryFn: listConnections, enabled: can('build') })
  const [mode, setMode] = useState<'app' | 'connect' | null>(null)
  const [msg, setMsg] = useState<string | null>(() => {
    const r = new URLSearchParams(window.location.search).get('oauth')
    return r ? (CALLBACK_RESULTS[r] ?? 'The authorization finished with an unknown result.') : null
  })
  const refresh = () => {
    qc.invalidateQueries({ queryKey: ['oauth-apps'] })
    qc.invalidateQueries({ queryKey: ['oauth-connections'] })
  }
  const reauth = useMutation({
    mutationFn: (id: string) => reauthorize(id),
    onSuccess: r => window.open(r.authorize_url, '_blank', 'noopener'),
    onError: e => setMsg(errorText(e)),
  })
  const remove = useMutation({
    mutationFn: (c: OAuthConnection) => disconnect(c.id),
    onSuccess: r => { setMsg(disconnectMessage(r)); refresh() },
    onError: e => setMsg(errorText(e)),
  })
  const delApp = useMutation({ mutationFn: (id: string) => deleteApp(id), onSuccess: refresh, onError: e => setMsg(errorText(e)) })
  return (
    <div data-testid="connections-page">
      <div className="page-header flex items-center gap-3">
        <div>
          <h2>Connections</h2>
          <p>Accounts AgentOS may use through OAuth (Gmail, Outlook, Slack app, GitHub). Tokens stay in the encrypted vault and are never shown. Every change is audited.</p>
        </div>
        <div className="ml-auto flex gap-2">
          {isAdmin && <button className="btn btn-secondary btn-sm" data-testid="oauth-add-app" onClick={() => setMode(mode === 'app' ? null : 'app')}><Link2 size={13}/> Provider app</button>}
          <button className="btn btn-primary btn-sm" data-testid="oauth-add-connection" disabled={!apps.data?.length} onClick={() => setMode(mode === 'connect' ? null : 'connect')}><Plug size={13}/> Connect account</button>
        </div>
      </div>
      <ThreatTicker />
      {msg && <div className="card" data-testid="oauth-result" style={{ fontSize: 12, marginBottom: 8 }}>{msg}</div>}
      {providers.data && (
        <div className="text-muted" style={{ fontSize: 11, marginBottom: 8 }} data-testid="oauth-redirect-uri">
          Redirect URI to register at the provider: <code>{providers.data.redirect_uri}</code>
        </div>
      )}
      {mode === 'app' && <AppForm onDone={() => { setMode(null); refresh() }} />}
      {mode === 'connect' && apps.data && (
        <ConnectForm apps={apps.data} onDone={() => { setMode(null); setMsg('Finish the authorization in the new tab, then reload this page.'); refresh() }} />
      )}
      <div className="card" style={{ marginTop: 12 }}>
        <h3 style={{ fontSize: 13 }}>Provider apps</h3>
        {!apps.data?.length ? <div className="text-muted" data-testid="oauth-apps-empty">No provider app yet{isAdmin ? '' : ' (an admin registers them)'}.</div> : (
          <table data-testid="oauth-apps-table">
            <thead><tr><th>Id</th><th>Provider</th><th>Client id</th><th>Secret</th><th></th></tr></thead>
            <tbody>{apps.data.map(a => (
              <tr key={a.id} data-testid="oauth-app-row">
                <td>{a.id}</td>
                <td>{a.provider}{a.tenant ? ` · ${a.tenant}` : ''}</td>
                <td className="font-mono" style={{ fontSize: 11 }}>{a.client_id}</td>
                <td style={{ fontSize: 12 }}>{a.client_secret_set ? 'set (vault)' : '—'}</td>
                <td style={{ textAlign: 'right' }}>{isAdmin && <button className="btn btn-secondary btn-sm" aria-label={`Delete ${a.id}`} onClick={() => delApp.mutate(a.id)}><Trash2 size={12}/></button>}</td>
              </tr>
            ))}</tbody>
          </table>
        )}
      </div>
      <div className="card" style={{ marginTop: 12 }}>
        <h3 style={{ fontSize: 13 }}>Connections</h3>
        {!conns.data?.length ? <EmptyState testid="oauth-connections-empty" title="No connections">
          Connect Gmail, Outlook, Slack or GitHub once (after a provider app is registered above); flows then use it through the same sink rules.
        </EmptyState> : (
          <table data-testid="oauth-connections-table">
            <thead><tr><th>Name</th><th>Account</th><th>Purpose</th><th>Status</th><th>Scopes</th><th>Last used</th><th></th></tr></thead>
            <tbody>{conns.data.map(c => (
              <tr key={c.id} data-testid="oauth-connection-row" data-id={c.id}>
                <td><strong>{c.name}</strong><div className="text-muted font-mono" style={{ fontSize: 10 }}>{c.id}</div></td>
                <td style={{ fontSize: 12 }}>{c.account || '—'}<div className="text-muted" style={{ fontSize: 10 }}>{c.provider} · {c.confidentiality}</div></td>
                <td style={{ fontSize: 12 }}>{c.purpose}</td>
                <td><span className={`badge ${STATUS_BADGE[c.status] ?? 'badge-default'}`} data-testid="oauth-status" title={c.status_reason}>{c.status.replace('_', ' ')}</span></td>
                <td style={{ fontSize: 11 }}>{c.granted_scopes.join(', ') || '—'}</td>
                <td style={{ fontSize: 11 }}>{when(c.last_used_at)}</td>
                <td style={{ textAlign: 'right', whiteSpace: 'nowrap' }}>
                  {c.status !== 'revoked' && <>
                    <button className="btn btn-secondary btn-sm" data-testid={`reauth-${c.id}`} onClick={() => reauth.mutate(c.id)}><RefreshCw size={12}/> Re-authorize</button>{' '}
                    <button className="btn btn-danger btn-sm" data-testid={`disconnect-${c.id}`} onClick={() => remove.mutate(c)}>Disconnect</button>
                  </>}
                </td>
              </tr>
            ))}</tbody>
          </table>
        )}
      </div>
    </div>
  )
}
