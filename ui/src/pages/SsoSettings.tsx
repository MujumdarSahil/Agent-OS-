// 6.4 Settings > Single sign-on (admin only). OpenID Connect provider, group -> role rules, account creation and
// linking, and the break-glass switch. The client secret is write-only: it goes to the vault and is never shown again.
// Every change is audited by the server.

import { useEffect, useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { LogIn } from 'lucide-react'
import {
  ROLES, ROLE_LABEL, getSsoConfig, putOidcClientSecret, putSsoConfig, type Role, type SsoConfig, type SsoRoleRule,
} from '../api/auth'
import { apiErrorMessage } from '../api/flows'

type Note = { ok: boolean; text: string } | null

interface Form {
  enabled: boolean
  display_name: string
  issuer: string
  client_id: string
  groups_claim: string
  authorization_endpoint: string
  token_endpoint: string
  jwks_uri: string
  rules: SsoRoleRule[]
  default_role: Role | ''
  jit_create: boolean
  link_by_email: boolean
  break_glass_enabled: boolean
}

const toForm = (c: SsoConfig): Form => ({
  enabled: c.oidc.enabled,
  display_name: c.oidc.display_name ?? '',
  issuer: c.oidc.issuer,
  client_id: c.oidc.client_id,
  groups_claim: c.oidc.groups_claim,
  authorization_endpoint: c.oidc.authorization_endpoint,
  token_endpoint: c.oidc.token_endpoint,
  jwks_uri: c.oidc.jwks_uri,
  rules: c.role_rules.map(r => ({ ...r })),
  default_role: c.default_role ?? '',
  jit_create: c.jit_create,
  link_by_email: c.link_by_email,
  break_glass_enabled: c.break_glass_enabled,
})

function Field({ label, value, onChange, testid, placeholder }: {
  label: string; value: string; onChange: (v: string) => void; testid: string; placeholder?: string
}) {
  return (
    <label style={{ display: 'flex', flexDirection: 'column', gap: 2, fontSize: 12, minWidth: 240, flex: 1 }}>
      <span className="text-muted">{label}</span>
      <input className="form-input" data-testid={testid} value={value} placeholder={placeholder}
             onChange={e => onChange(e.target.value)} />
    </label>
  )
}

function Check({ label, checked, onChange, testid }: {
  label: string; checked: boolean; onChange: (v: boolean) => void; testid: string
}) {
  return (
    <label className="flex items-center gap-2" style={{ fontSize: 12 }}>
      <input type="checkbox" data-testid={testid} checked={checked} onChange={e => onChange(e.target.checked)} />
      {label}
    </label>
  )
}

export default function SsoSettings() {
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ['sso-config'], queryFn: getSsoConfig })
  const [f, setF] = useState<Form | null>(null)
  const [secret, setSecret] = useState('')
  const [msg, setMsg] = useState<Note>(null)
  const valid = !!q.data?.oidc && Array.isArray(q.data?.role_rules)
  useEffect(() => { if (valid && q.data) setF(toForm(q.data)) }, [q.data, valid])
  if (q.isError || !valid) return null
  if (!q.data || !f) return null
  const c = q.data
  const set = (patch: Partial<Form>) => setF({ ...f, ...patch })
  const setRule = (i: number, patch: Partial<SsoRoleRule>) =>
    set({ rules: f.rules.map((r, j) => (j === i ? { ...r, ...patch } : r)) })

  const save = async () => {
    try {
      await putSsoConfig({
        oidc: {
          enabled: f.enabled, display_name: f.display_name, issuer: f.issuer, client_id: f.client_id,
          groups_claim: f.groups_claim, authorization_endpoint: f.authorization_endpoint,
          token_endpoint: f.token_endpoint, jwks_uri: f.jwks_uri,
        },
        role_rules: f.rules.filter(r => r.group.trim()),
        default_role: f.default_role || null,
        jit_create: f.jit_create,
        link_by_email: f.link_by_email,
        break_glass_enabled: f.break_glass_enabled,
      })
      setMsg({ ok: true, text: 'Saved.' })
    } catch (e) {
      setMsg({ ok: false, text: apiErrorMessage(e) })
    } finally {
      await qc.invalidateQueries({ queryKey: ['sso-config'] })
    }
  }
  const saveSecret = async () => {
    try {
      await putOidcClientSecret(secret)
      setMsg({ ok: true, text: 'Client secret stored in the vault.' })
    } catch (e) {
      setMsg({ ok: false, text: apiErrorMessage(e) })
    } finally {
      setSecret('')
      await qc.invalidateQueries({ queryKey: ['sso-config'] })
    }
  }

  return (
    <div className="card" data-testid="sso-settings">
      <div className="flex items-center gap-2 mb-2"><LogIn size={18} /><h3 style={{ fontWeight: 700, fontSize: 15 }}>Single sign-on</h3></div>
      <p className="text-muted text-xs mb-2">
        Sign in with your company identity provider (OpenID Connect). Roles come from the provider's groups on every
        sign-in. While single sign-on is on, only break-glass accounts can sign in with a password (and always with MFA).
      </p>
      {c.redirect_uri && (
        <p className="text-xs mb-2">
          Redirect URI to register at the provider: <code data-testid="sso-redirect-uri">{c.redirect_uri}</code>
        </p>
      )}

      <Check label="Sign in with OpenID Connect" checked={f.enabled} onChange={v => set({ enabled: v })} testid="sso-oidc-enabled" />
      <div className="flex gap-2 mt-2" style={{ flexWrap: 'wrap' }}>
        <Field label="Button label" value={f.display_name} onChange={v => set({ display_name: v })} testid="sso-oidc-label" placeholder="Single sign-on" />
        <Field label="Issuer (https://)" value={f.issuer} onChange={v => set({ issuer: v })} testid="sso-oidc-issuer" />
        <Field label="Client ID" value={f.client_id} onChange={v => set({ client_id: v })} testid="sso-oidc-client-id" />
        <Field label="Groups claim" value={f.groups_claim} onChange={v => set({ groups_claim: v })} testid="sso-oidc-groups-claim" />
      </div>
      <details className="mt-2" style={{ fontSize: 12 }}>
        <summary className="text-muted">Endpoints (leave empty to use the issuer's discovery document)</summary>
        <div className="flex gap-2 mt-2" style={{ flexWrap: 'wrap' }}>
          <Field label="Authorization endpoint" value={f.authorization_endpoint} onChange={v => set({ authorization_endpoint: v })} testid="sso-oidc-authz" />
          <Field label="Token endpoint" value={f.token_endpoint} onChange={v => set({ token_endpoint: v })} testid="sso-oidc-token" />
          <Field label="JWKS URI" value={f.jwks_uri} onChange={v => set({ jwks_uri: v })} testid="sso-oidc-jwks" />
        </div>
      </details>
      <div className="flex gap-2 mt-2 items-center" style={{ flexWrap: 'wrap' }}>
        <span className="text-xs" data-testid="sso-secret-status">
          Client secret: {c.oidc.has_client_secret ? 'set (hidden)' : 'not set'}
        </span>
        <input className="form-input" type="password" autoComplete="off" aria-label="New client secret"
               placeholder="New client secret" value={secret} onChange={e => setSecret(e.target.value)} />
        <button className="btn btn-secondary btn-sm" data-testid="sso-secret-save" disabled={!secret} onClick={saveSecret}>
          Store secret
        </button>
      </div>

      <h4 style={{ fontWeight: 600, fontSize: 13, marginTop: 12 }}>Group to role</h4>
      <p className="text-muted text-xs mb-2">The highest matching role wins. Without a match the default role is used; with no default, sign-in is refused.</p>
      {f.rules.map((r, i) => (
        <div key={i} className="flex gap-2 mb-1" data-testid="sso-rule">
          <input className="form-input" aria-label="Group" placeholder="Group name" value={r.group}
                 onChange={e => setRule(i, { group: e.target.value })} />
          <select className="form-input" aria-label="Role" value={r.role} onChange={e => setRule(i, { role: e.target.value as Role })}>
            {ROLES.map(x => <option key={x} value={x}>{ROLE_LABEL[x]}</option>)}
          </select>
          <button className="btn btn-ghost btn-sm" onClick={() => set({ rules: f.rules.filter((_, j) => j !== i) })}>Remove</button>
        </div>
      ))}
      <button className="btn btn-ghost btn-sm" data-testid="sso-rule-add"
              onClick={() => set({ rules: [...f.rules, { group: '', role: 'viewer' }] })}>Add rule</button>
      <div className="flex gap-2 mt-2 items-center" style={{ fontSize: 12 }}>
        <span className="text-muted">Default role</span>
        <select className="form-input" data-testid="sso-default-role" aria-label="Default role" value={f.default_role}
                onChange={e => set({ default_role: e.target.value as Role | '' })}>
          <option value="">None (refuse)</option>
          {ROLES.map(x => <option key={x} value={x}>{ROLE_LABEL[x]}</option>)}
        </select>
      </div>

      <div className="flex gap-4 mt-3" style={{ flexWrap: 'wrap' }}>
        <Check label="Create accounts on first sign-in" checked={f.jit_create} onChange={v => set({ jit_create: v })} testid="sso-jit" />
        <Check label="Link to an existing account by verified email" checked={f.link_by_email} onChange={v => set({ link_by_email: v })} testid="sso-link-email" />
        <Check label="Allow break-glass password sign-in" checked={f.break_glass_enabled} onChange={v => set({ break_glass_enabled: v })} testid="sso-break-glass" />
      </div>

      <div className="flex gap-2 mt-3">
        <button className="btn btn-primary btn-sm" data-testid="sso-save" onClick={save}>Save</button>
        <button className="btn btn-ghost btn-sm" onClick={() => setF(toForm(c))}>Reset</button>
      </div>
      {msg && (
        <div data-testid="sso-msg" style={{ fontSize: 12, marginTop: 6, color: msg.ok ? 'var(--accent-teal)' : 'var(--accent-red)' }}>{msg.text}</div>
      )}
    </div>
  )
}
