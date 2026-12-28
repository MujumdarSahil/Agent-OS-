import ThreatTicker from '../theme/ThreatTicker'
import AppearanceCard from './AppearanceCard'
import { BudgetsEditor } from '../flow/UsageWidgets'
import { SandboxSettingsCard } from '../flow/SandboxWidgets'
import AccessSettings from './AccessSettings'
import KeyManagementCard from './KeyManagementCard'
import { useState, useEffect } from 'react'
import {
  getProviders,
  getFallbackChain,
  testProvider,
  getSystemSettings,
  updateSystemSettings,
  type SystemSettings as ISystemSettings,
} from '../api/client'
import type { ProviderStatus, FallbackChainItem } from '../api/client'
import {
  Settings as SettingsIcon,
  Play,
  CheckCircle2,
  XCircle,
  Loader2,
  ArrowRight,
  ShieldCheck,
  Cpu,
  Edit2,
  WifiOff,
  Shield,
  Plus,
  Trash2,
} from 'lucide-react'
import ProviderConfigModal from '../components/ProviderConfigModal'

interface DiagnosticRow {
  providerName: string
  displayName: string
  model: string
  running: boolean
  completed: boolean
  success?: boolean
  latencyMs?: number
  response?: string | null
  error?: string | null
}

function SystemSettingsCard() {
  const [settings, setSettings] = useState<ISystemSettings | null>(null)
  const [loading, setLoading] = useState(true)
  const [saving, setSaving] = useState(false)
  const [msg, setMsg] = useState<{ text: string; ok: boolean } | null>(null)
  const [newHost, setNewHost] = useState('')

  useEffect(() => {
    getSystemSettings()
      .then(s => {
        if (s && typeof s === 'object' && !Array.isArray(s)) {
          setSettings({
            ...s,
            trusted_private_hosts: Array.isArray(s.trusted_private_hosts) ? s.trusted_private_hosts : [],
          })
        }
      })
      .catch(e => console.error('Failed to load system settings', e))
      .finally(() => setLoading(false))
  }, [])

  const handleSave = async (updated: Partial<ISystemSettings>) => {
    if (!settings) return
    setSaving(true)
    setMsg(null)
    try {
      const res = await updateSystemSettings(updated)
      setSettings(res)
      setMsg({ text: 'System settings updated successfully. (Offline changes apply after restart).', ok: true })
      setTimeout(() => setMsg(null), 4000)
    } catch (e: any) {
      setMsg({ text: e.response?.data?.detail || e.message || 'Failed to update settings', ok: false })
    } finally {
      setSaving(false)
    }
  }

  const addHost = () => {
    const trimmed = newHost.trim().toLowerCase()
    if (!trimmed || !settings) return
    if (settings.trusted_private_hosts.includes(trimmed)) {
      setNewHost('')
      return
    }
    const nextHosts = [...settings.trusted_private_hosts, trimmed]
    handleSave({ trusted_private_hosts: nextHosts })
    setNewHost('')
  }

  const removeHost = (h: string) => {
    if (!settings) return
    const nextHosts = settings.trusted_private_hosts.filter(x => x !== h)
    handleSave({ trusted_private_hosts: nextHosts })
  }

  if (loading) return <div className="card"><div className="spinner" /></div>
  if (!settings) return null

  return (
    <div className="card" data-testid="system-settings-card">
      <div className="flex items-center gap-2 mb-4">
        <WifiOff size={18} color="var(--accent-amber)" />
        <h3 style={{ fontWeight: 700, fontSize: 15 }}>Offline Mode & Data Residency</h3>
      </div>
      <p className="text-muted text-xs mb-4">
        Control network egress boundaries, data residency constraints, and trusted private-network host infrastructure.
      </p>

      {msg && (
        <div
          style={{
            padding: '8px 12px',
            borderRadius: 6,
            marginBottom: 14,
            fontSize: 12,
            background: msg.ok ? 'rgb(var(--rgb-emerald) / 0.15)' : 'rgb(var(--rgb-red) / 0.15)',
            color: msg.ok ? 'rgb(var(--rgb-emerald))' : 'var(--accent-red)',
          }}
        >
          {msg.text}
        </div>
      )}

      <div className="flex flex-col gap-4">
        {/* Offline Mode Toggle */}
        <div style={{ display: 'flex', alignItems: 'flex-start', gap: 10, padding: '10px 12px', background: 'var(--bg-hover)', borderRadius: 6 }}>
          <input
            id="toggle-offline-mode"
            type="checkbox"
            style={{ marginTop: 3 }}
            checked={settings.offline_mode}
            disabled={settings.offline_mode_env || saving}
            onChange={e => handleSave({ offline_mode: e.target.checked })}
          />
          <div style={{ flex: 1 }}>
            <label htmlFor="toggle-offline-mode" style={{ fontWeight: 600, fontSize: 13, cursor: 'pointer', display: 'flex', alignItems: 'center', gap: 6 }}>
              Offline Mode (No Internet Connections)
              {settings.offline_mode_env && (
                <span className="badge badge-default" style={{ fontSize: 10 }}>AGENTOS_OFFLINE=1</span>
              )}
            </label>
            <p className="text-muted text-xs" style={{ margin: '4px 0 0 0' }}>
              Enforces strict air-gap egress controls: all public outbound connections (LLM API calls, http_request, MCP, Slack, SMTP, Telemetry) are refused. Only loopback and trusted private hosts are permitted. Takes effect after restart.
            </p>
          </div>
        </div>

        {/* Confidential Data Residency Toggle */}
        <div style={{ display: 'flex', alignItems: 'flex-start', gap: 10, padding: '10px 12px', background: 'var(--bg-hover)', borderRadius: 6 }}>
          <input
            id="toggle-confidential-local"
            type="checkbox"
            style={{ marginTop: 3 }}
            checked={settings.confidential_local_only}
            disabled={settings.confidential_local_only_env || saving}
            onChange={e => handleSave({ confidential_local_only: e.target.checked })}
          />
          <div style={{ flex: 1 }}>
            <label htmlFor="toggle-confidential-local" style={{ fontWeight: 600, fontSize: 13, cursor: 'pointer', display: 'flex', alignItems: 'center', gap: 6 }}>
              Route CONFIDENTIAL Data to Local Models Only
              {settings.confidential_local_only_env && (
                <span className="badge badge-default" style={{ fontSize: 10 }}>ENV LOCKED</span>
              )}
            </label>
            <p className="text-muted text-xs" style={{ margin: '4px 0 0 0' }}>
              Under T-13, SECRET data is always restricted to verified local models. Enabling this also confines CONFIDENTIAL data strictly to local loopback or admin-trusted private model servers.
            </p>
          </div>
        </div>

        {/* F2: provider keys are per workspace unless the instance admin shares them */}
        <div style={{ display: 'flex', alignItems: 'flex-start', gap: 10, padding: '10px 12px', background: 'var(--bg-hover)', borderRadius: 6 }}>
          <input
            id="toggle-share-provider-keys"
            data-testid="toggle-share-provider-keys"
            type="checkbox"
            style={{ marginTop: 3 }}
            checked={!!settings.share_provider_keys}
            disabled={saving}
            onChange={e => handleSave({ share_provider_keys: e.target.checked })}
          />
          <div style={{ flex: 1 }}>
            <label htmlFor="toggle-share-provider-keys" style={{ fontWeight: 600, fontSize: 13, cursor: 'pointer' }}>
              Share Instance Provider Keys with All Workspaces
            </label>
            <p className="text-muted text-xs" style={{ margin: '4px 0 0 0' }}>
              Off: each workspace uses only the provider keys in its own vault. On: a workspace without its own key uses the default workspace's key, so its calls count against that account and its data goes to that provider account. Only an instance admin can change this.
            </p>
          </div>
        </div>

        {/* Trusted Private Hosts */}
        <div style={{ padding: '12px', background: 'var(--bg-hover)', borderRadius: 6 }}>
          <div style={{ fontWeight: 600, fontSize: 13, marginBottom: 4, display: 'flex', alignItems: 'center', gap: 6 }}>
            <Shield size={14} color="rgb(var(--rgb-emerald))" />
            Trusted Private Network Model Hosts
          </div>
          <p className="text-muted text-xs" style={{ marginBottom: 10 }}>
            Specify private network IPs or hostnames (RFC 1918 / RFC 4193: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, fc00::/7) that are explicitly audited and verified as trusted on-prem model endpoints. Public IPs are strictly rejected.
          </p>

          <div style={{ display: 'flex', gap: 8, marginBottom: 12 }}>
            <input
              id="new-trusted-host"
              className="form-input"
              style={{ maxWidth: 300, fontSize: 12 }}
              value={newHost}
              placeholder="e.g. 192.168.1.100 or gpu-box.local"
              onChange={e => setNewHost(e.target.value)}
              onKeyDown={e => e.key === 'Enter' && addHost()}
            />
            <button
              id="add-trusted-host-btn"
              className="btn btn-secondary btn-sm"
              disabled={!newHost.trim() || saving}
              onClick={addHost}
            >
              <Plus size={14} /> Add Host
            </button>
          </div>

          {settings.trusted_private_hosts.length === 0 ? (
            <div className="text-muted text-xs" style={{ fontStyle: 'italic' }}>
              No private network hosts configured. Only loopback addresses (127.0.0.0/8, ::1) are considered local by default.
            </div>
          ) : (
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
              {settings.trusted_private_hosts.map(h => (
                <span
                  key={h}
                  className="badge badge-default"
                  style={{ display: 'inline-flex', alignItems: 'center', gap: 6, padding: '4px 8px', fontSize: 12 }}
                >
                  <span className="font-mono">{h}</span>
                  <button
                    className="btn btn-ghost btn-sm"
                    style={{ padding: 0, height: 'auto', color: 'var(--accent-red)' }}
                    onClick={() => removeHost(h)}
                    title={`Remove ${h}`}
                  >
                    <Trash2 size={12} />
                  </button>
                </span>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  )
}

export default function Settings() {
  const [providers, setProviders] = useState<ProviderStatus[]>([])
  const [fallbackChain, setFallbackChain] = useState<FallbackChainItem[]>([])
  const [isModalOpen, setIsModalOpen] = useState(false)
  const [selectedProvider, setSelectedProvider] = useState<string | undefined>(undefined)

  // Diagnostics state
  const [diagnostics, setDiagnostics] = useState<DiagnosticRow[]>([])
  const [diagnosticRunning, setDiagnosticRunning] = useState(false)

  const loadData = async () => {
    try {
      const provs = await getProviders()
      setProviders(provs)

      const chain = await getFallbackChain()
      setFallbackChain(chain)
    } catch (e) {
      console.error('Failed to load settings data', e)
    }
  }

  useEffect(() => {
    loadData()
  }, [])

  const handleConfigure = (name: string) => {
    setSelectedProvider(name)
    setIsModalOpen(true)
  }

  const handleAdd = () => {
    setSelectedProvider(undefined)
    setIsModalOpen(true)
  }

  const runDiagnostics = async () => {
    // Only test providers that are configured or local
    const configured = providers.filter((p) => p.api_key_configured || p.is_local)
    if (configured.length === 0) {
      alert('No providers are configured. Configure at least one provider first.')
      return
    }

    setDiagnosticRunning(true)
    const initialRows: DiagnosticRow[] = configured.map((p) => ({
      providerName: p.name,
      displayName: p.display_name,
      model: p.litellm_model,
      running: false,
      completed: false,
    }))
    setDiagnostics(initialRows)

    for (let i = 0; i < configured.length; i++) {
      const p = configured[i]
      setDiagnostics((prev) =>
        prev.map((row) => (row.providerName === p.name ? { ...row, running: true } : row))
      )

      try {
        const res = await testProvider(p.name)
        setDiagnostics((prev) =>
          prev.map((row) =>
            row.providerName === p.name
              ? {
                  ...row,
                  running: false,
                  completed: true,
                  success: res.success,
                  latencyMs: res.latency_ms,
                  response: res.response,
                  error: res.error,
                }
              : row
          )
        )
      } catch (err: any) {
        setDiagnostics((prev) =>
          prev.map((row) =>
            row.providerName === p.name
              ? {
                  ...row,
                  running: false,
                  completed: true,
                  success: false,
                  error: err.message || 'Connection error',
                }
              : row
          )
        )
      }
    }
    setDiagnosticRunning(false)
    loadData() // Refresh status badges after diagnostic tests
  }

  return (
    <div>
      <div className="page-header flex justify-between items-center mb-6">
        <div>
          <h2>Settings</h2>
          <p className="text-secondary">Manage AgentOS global settings and LLM providers</p>
        </div>
        <button className="btn btn-primary" onClick={handleAdd}>
          + Add Provider
        </button>
      </div>
      <ThreatTicker />

      <div className="grid gap-6">
        <AppearanceCard />
        {/* 3.4: account, API tokens, users, legacy token */}
        <AccessSettings />
        {/* 3.2: budgets and run limits (audited) */}
        <BudgetsEditor />
        {/* 3.5: code sandbox status, limits, image allowlist, test (admin changes audited) */}
        <SandboxSettingsCard />
        {/* 4.4: offline mode, data residency, trusted private hosts */}
        <SystemSettingsCard />
        {/* 6.6a: key management status + rotate (instance admins; hidden otherwise) */}
        <KeyManagementCard />
        {/* Section 1: LLM Providers Registry */}
        <div className="card">
          <div className="flex items-center gap-2 mb-4">
            <Cpu size={18} color="var(--accent-violet)" />
            <h3 style={{ fontWeight: 700, fontSize: 15 }}>LLM Provider Registry</h3>
          </div>
          <p className="text-muted text-xs mb-4">
            Below is the list of all supported LLM providers. Providers with configured keys/URLs are automatically included in the fallback chain.
          </p>
          <div className="table-container">
            <table>
              <thead>
                <tr>
                  <th>Provider</th>
                  <th>LiteLLM Model Name</th>
                  <th>Tags</th>
                  <th>Status</th>
                  <th className="text-right">Action</th>
                </tr>
              </thead>
              <tbody>
                {providers.map((p) => {
                  let badgeCls = 'badge-queued'
                  let badgeText = 'Not Configured'
                  if (p.status === 'active') {
                    badgeCls = 'badge-completed'
                    badgeText = 'Active'
                  } else if (p.status === 'probe_failed') {
                    badgeCls = 'badge-failed'
                    badgeText = 'Failed'
                  }

                  return (
                    <tr key={p.name}>
                      <td className="font-semibold text-sm">
                        {p.display_name}
                      </td>
                      <td className="font-mono text-xs">{p.litellm_model}</td>
                      <td>
                        <div className="flex gap-1">
                          {p.tags.map((t) => (
                            <span
                              key={t}
                              className="text-[10px] bg-dark-secondary px-1.5 py-0.5 rounded font-mono text-muted"
                            >
                              {t}
                            </span>
                          ))}
                        </div>
                      </td>
                      <td>
                        <span className={`badge ${badgeCls}`}>{badgeText}</span>
                      </td>
                      <td className="text-right">
                        <button
                          onClick={() => handleConfigure(p.name)}
                          className="btn btn-secondary py-1 px-2.5 inline-flex items-center gap-1.5 text-xs"
                        >
                          <Edit2 size={12} /> Configure
                        </button>
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        </div>

        {/* Section 2: Fallback Chain Preview */}
        <div className="card">
          <div className="flex items-center gap-2 mb-4">
            <ShieldCheck size={18} color="rgb(var(--rgb-emerald))" />
            <h3 style={{ fontWeight: 700, fontSize: 15 }}>Fallback Chain Preview</h3>
          </div>
          <p className="text-muted text-xs mb-4">
            This shows the exact ordered priority of models that will execute when a mission runs. The first active, non-failing model is tried first, then fallbacks are triggered sequentially.
          </p>

          {fallbackChain.length === 0 ? (
            <div className="text-sm text-center py-6 text-muted bg-dark-secondary rounded">
              No active providers in the fallback chain. Add a provider key to activate the chain.
            </div>
          ) : (
            <div className="flex flex-wrap items-center gap-3 p-4 bg-dark-secondary rounded border border-dark-primary">
              {fallbackChain.map((item, idx) => (
                <div key={item.name} className="flex items-center gap-3">
                  <div
                    className="p-3 bg-dark-primary border rounded flex flex-col font-mono text-xs"
                    style={{
                      borderColor: item.status === 'active' ? 'rgb(var(--rgb-violet) / 0.3)' : 'rgb(var(--rgb-red) / 0.3)',
                      boxShadow: item.status === 'active' ? '0 0 10px rgb(var(--rgb-violet) / 0.05)' : 'none',
                    }}
                  >
                    <div className="flex justify-between items-center gap-6 mb-1">
                      <span className="text-secondary font-bold">
                        #{item.order} {item.display_name}
                      </span>
                      <span
                        className={`text-[10px] px-1 rounded ${
                          item.status === 'active'
                            ? 'bg-success-subtle text-success'
                            : 'bg-failed-subtle text-failed'
                        }`}
                        style={{
                          color: item.status === 'active' ? 'var(--accent-green)' : 'rgb(var(--rgb-red))',
                        }}
                      >
                        {item.status === 'active' ? 'ACTIVE' : 'FAILED'}
                      </span>
                    </div>
                    <span className="text-muted text-[11px]">{item.litellm_model}</span>
                  </div>
                  {idx < fallbackChain.length - 1 && (
                    <ArrowRight size={16} className="text-muted" />
                  )}
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Section 3: Diagnostic Suite */}
        <div className="card">
          <div className="flex justify-between items-center mb-4">
            <div className="flex items-center gap-2">
              <SettingsIcon size={18} color="var(--accent-amber)" />
              <h3 style={{ fontWeight: 700, fontSize: 15 }}>Run Full Diagnostic</h3>
            </div>
            <button
              onClick={runDiagnostics}
              className="btn btn-primary flex items-center gap-1.5"
              disabled={diagnosticRunning}
            >
              {diagnosticRunning ? (
                <Loader2 size={14} className="animate-spin" />
              ) : (
                <Play size={14} />
              )}
              {diagnosticRunning ? 'Running Tests...' : 'Run Diagnostics'}
            </button>
          </div>
          <p className="text-muted text-xs mb-4">
            Sequentially executes a connectivity test on all configured cloud and local providers to verify API key validity, base URLs, and response latencies before you trigger a mission.
          </p>

          {diagnostics.length > 0 && (
            <div className="table-container mt-4 border border-dark-primary rounded">
              <table>
                <thead>
                  <tr>
                    <th>Provider</th>
                    <th>Model</th>
                    <th>Status</th>
                    <th>Latency</th>
                    <th>Response / Error Details</th>
                  </tr>
                </thead>
                <tbody>
                  {diagnostics.map((d) => (
                    <tr key={d.providerName}>
                      <td className="font-semibold text-xs">
                        {d.displayName}
                      </td>
                      <td className="font-mono text-xs text-muted">{d.model}</td>
                      <td>
                        {d.running && (
                          <span className="flex items-center gap-1.5 text-xs text-secondary">
                            <Loader2 size={12} className="animate-spin text-purple" /> Testing
                          </span>
                        )}
                        {d.completed && d.success && (
                          <span className="flex items-center gap-1 text-xs text-success" style={{ color: 'var(--accent-green)' }}>
                            <CheckCircle2 size={12} /> Success
                          </span>
                        )}
                        {d.completed && !d.success && (
                          <span className="flex items-center gap-1 text-xs text-failed" style={{ color: 'rgb(var(--rgb-red))' }}>
                            <XCircle size={12} /> Failed
                          </span>
                        )}
                        {!d.running && !d.completed && (
                          <span className="text-xs text-muted">Queued</span>
                        )}
                      </td>
                      <td className="font-mono text-xs">
                        {d.latencyMs !== undefined ? `${d.latencyMs}ms` : '—'}
                      </td>
                      <td className="text-xs">
                        {d.success && d.response && (
                          <span className="text-secondary font-mono">Response: "{d.response}"</span>
                        )}
                        {!d.success && d.error && (
                          <span className="text-failed font-mono" style={{ color: 'rgb(var(--rgb-red))' }}>{d.error}</span>
                        )}
                        {!d.completed && <span className="text-muted">—</span>}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>

      <ProviderConfigModal
        isOpen={isModalOpen}
        onClose={() => setIsModalOpen(false)}
        providerName={selectedProvider}
        onSaved={loadData}
      />
    </div>
  )
}
