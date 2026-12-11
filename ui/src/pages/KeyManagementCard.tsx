import { useEffect, useState } from 'react'
import { KeyRound, RefreshCw } from 'lucide-react'
import { getKmsStatus, rotateKms, type KmsStatus } from '../api/client'

/**
 * 6.6a: Settings > Key management (instance admins only; hidden for everyone else).
 * Shows where the data keys are wrapped and lets an instance admin rewrap them under the configured key
 * (the same audited operation as `agentos kms rotate`). Provider configuration and migration stay in the
 * environment / CLI on purpose.
 */
export default function KeyManagementCard() {
  const [status, setStatus] = useState<KmsStatus | null>(null)
  const [hidden, setHidden] = useState(false)
  const [busy, setBusy] = useState(false)
  const [msg, setMsg] = useState<{ text: string; ok: boolean } | null>(null)

  const load = () =>
    getKmsStatus()
      .then(s => {
        if (s && typeof s === 'object' && Array.isArray(s.scopes)) setStatus(s)
        else setHidden(true)
      })
      .catch(() => setHidden(true))

  useEffect(() => {
    load()
  }, [])

  if (hidden || !status) return null

  const rotate = async () => {
    if (!window.confirm('Rewrap every data key under the configured key? Old wrapped keys are kept (retired) until purged from the CLI.')) return
    setBusy(true)
    setMsg(null)
    try {
      const r = await rotateKms()
      setMsg({ text: `Rewrapped ${r.rotated} data key(s).`, ok: true })
      await load()
    } catch (e: any) {
      setMsg({ text: e.response?.data?.detail || e.message || 'Rotation failed', ok: false })
    } finally {
      setBusy(false)
    }
  }

  const healthy = status.health === 'ok'
  const row = (label: string, value: string, testid?: string) => (
    <div className="flex items-center justify-between text-sm" style={{ padding: '4px 0' }}>
      <span className="text-muted">{label}</span>
      <span data-testid={testid} style={{ fontFamily: 'monospace', wordBreak: 'break-all', textAlign: 'right' }}>{value}</span>
    </div>
  )

  return (
    <div className="card" data-testid="kms-card">
      <div className="flex items-center gap-2 mb-4">
        <KeyRound size={18} color="var(--accent-gold, #f59e0b)" />
        <h3 style={{ fontWeight: 700, fontSize: 15 }}>Key management</h3>
      </div>
      <p className="text-muted text-xs mb-4">
        Each workspace has its own data key, wrapped by the key below. Change the provider or migrate with
        <code> agentos kms migrate</code> (CLI only).
      </p>
      {row('Mode', status.mode === 'kms' ? 'External key manager' : 'Local master key', 'kms-mode')}
      {row('Provider', status.provider, 'kms-provider')}
      {status.mode === 'kms' && row('Key', status.key_id)}
      {row('Health', healthy ? 'OK' : status.health, 'kms-health')}
      {row('Data keys', String(status.scopes.length))}
      {row('Cache TTL', `${status.cache_ttl_s} s`)}
      {row('Local fallback', status.fallback_local ? `enabled (${status.fallback_uses} use(s))` : 'off')}
      {row('Last rotation', status.last_rotation || 'never')}
      {status.mode === 'kms' && (
        <div className="flex items-center gap-2 mt-4">
          <button className="btn btn-secondary" onClick={rotate} disabled={busy || !healthy} data-testid="kms-rotate">
            <RefreshCw size={14} /> {busy ? 'Rotating...' : 'Rotate (rewrap data keys)'}
          </button>
        </div>
      )}
      {msg && (
        <div className="text-sm mt-2" style={{ color: msg.ok ? 'var(--success, #22c55e)' : 'var(--danger, #ef4444)' }}>
          {msg.text}
        </div>
      )}
    </div>
  )
}
