import ThreatTicker from '../theme/ThreatTicker'
import { useState } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import {
  getV2Providers,
  testV2ProviderConnection,
  getV2VaultKeys,
  saveV2VaultKey,
  deleteV2VaultKey,
  getV2FallbackPolicy,
  updateV2FallbackPolicy,
  getOllamaDiscoveredModels,
  addLocalProvider,
  deleteLocalProvider,
  type V2FallbackPolicyItem,
  type DiscoveredModel,
} from '../api/client'
import { putBillingPlan } from '../api/notify'
import {
  Cpu,
  Key,
  CheckCircle2,
  XCircle,
  Loader2,
  ArrowUp,
  ArrowDown,
  Trash2,
  Plus,
  X,
  Lock,
  Zap,
  Server,
  HardDrive,
  RefreshCw,
  AlertTriangle,
} from 'lucide-react'

export default function Providers() {
  const qc = useQueryClient()

  // State for active test runs
  const [testingProvider, setTestingProvider] = useState<string | null>(null)
  const [testResults, setTestResults] = useState<Record<string, { ok: boolean; error_class?: string | null; message?: string | null }>>({})

  // State for Vault Modal
  const [showVaultModal, setShowVaultModal] = useState(false)
  const [vaultKeyName, setVaultKeyName] = useState('')
  const [vaultKeySecret, setVaultKeySecret] = useState('')
  const [vaultKeyProvider, setVaultKeyProvider] = useState('')

  // State for Fallback Policy Editor
  const [fallbackPolicy, setFallbackPolicy] = useState<V2FallbackPolicyItem[]>([])
  const [policySavedMsg, setPolicySavedMsg] = useState(false)

  // State for Local Models (LM Studio / llama.cpp / Ollama)
  const [showLocalOpenAiModal, setShowLocalOpenAiModal] = useState(false)
  const [localName, setLocalName] = useState('')
  const [localDisplayName, setLocalDisplayName] = useState('')
  const [localBaseUrl, setLocalBaseUrl] = useState('http://127.0.0.1:1234/v1')
  const [localModel, setLocalModel] = useState('')
  const [localSupportsTools, setLocalSupportsTools] = useState(true)
  const [localError, setLocalError] = useState<string | null>(null)

  // 1. Providers Catalog Query
  const { data: providers = [], isLoading: loadingProviders } = useQuery({
    queryKey: ['v2-providers'],
    queryFn: getV2Providers,
  })

  // 2. Vault Keys Query
  const { data: vaultKeys = [], isLoading: loadingVault } = useQuery({
    queryKey: ['v2-vault-keys'],
    queryFn: getV2VaultKeys,
  })

  // 3. Fallback Policy Query
  const { isLoading: loadingPolicy } = useQuery({
    queryKey: ['v2-fallback-policy'],
    queryFn: async () => {
      const data = await getV2FallbackPolicy()
      setFallbackPolicy(data)
      return data
    },
  })

  // 4. Ollama Discovery Query
  const { data: discoveredModels = [], isLoading: loadingOllama, refetch: refetchOllama, isFetching: fetchingOllama, isError: ollamaError } = useQuery<DiscoveredModel[]>({
    queryKey: ['v2-ollama-discovery'],
    queryFn: getOllamaDiscoveredModels,
    retry: false,
  })

  // Local Provider Mutations
  const addLocal = useMutation({
    mutationFn: addLocalProvider,
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['v2-providers'] })
      qc.invalidateQueries({ queryKey: ['v2-fallback-policy'] })
      setShowLocalOpenAiModal(false)
      setLocalName('')
      setLocalDisplayName('')
      setLocalModel('')
      setLocalError(null)
    },
    onError: (err: any) => {
      setLocalError(err.response?.data?.detail || err.message || 'Failed to add local provider')
    },
  })

  const deleteLocal = useMutation({
    mutationFn: deleteLocalProvider,
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['v2-providers'] })
      qc.invalidateQueries({ queryKey: ['v2-fallback-policy'] })
    },
    onError: (err: any) => {
      alert(`Failed to delete local provider: ${err.response?.data?.detail || err.message}`)
    },
  })

  // Mutations
  const saveVault = useMutation({
    mutationFn: saveV2VaultKey,
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['v2-vault-keys'] })
      qc.invalidateQueries({ queryKey: ['v2-providers'] })
      setShowVaultModal(false)
      setVaultKeyName('')
      setVaultKeySecret('')
      setVaultKeyProvider('')
    },
    onError: (err: any) => {
      alert(`Failed to save vault secret: ${err.response?.data?.detail || err.message}`)
    },
  })

  const deleteVault = useMutation({
    mutationFn: deleteV2VaultKey,
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['v2-vault-keys'] })
      qc.invalidateQueries({ queryKey: ['v2-providers'] })
    },
    onError: (err: any) => {
      alert(`Failed to delete vault secret: ${err.response?.data?.detail || err.message}`)
    },
  })

  const savePolicy = useMutation({
    mutationFn: updateV2FallbackPolicy,
    onSuccess: data => {
      qc.invalidateQueries({ queryKey: ['v2-fallback-policy'] })
      setFallbackPolicy(data)
      setPolicySavedMsg(true)
      setTimeout(() => setPolicySavedMsg(false), 3000)
    },
    onError: (err: any) => {
      alert(`Failed to save fallback policy: ${err.response?.data?.detail || err.message}`)
    },
  })

  // Test connection handler
  const handleTestConnection = async (providerName: string) => {
    setTestingProvider(providerName)
    try {
      const res = await testV2ProviderConnection(providerName)
      setTestResults(prev => ({ ...prev, [providerName]: res }))
    } catch (err: any) {
      setTestResults(prev => ({
        ...prev,
        [providerName]: {
          ok: false,
          error_class: 'ClientRequestError',
          message: err.response?.data?.detail || err.message,
        },
      }))
    } finally {
      setTestingProvider(null)
    }
  }

  // Fallback policy reordering
  const movePolicyItem = (index: number, direction: 'up' | 'down') => {
    const nextList = [...fallbackPolicy]
    const targetIndex = direction === 'up' ? index - 1 : index + 1
    if (targetIndex < 0 || targetIndex >= nextList.length) return

    const temp = nextList[index]
    nextList[index] = nextList[targetIndex]
    nextList[targetIndex] = temp

    // Re-index order 1-based
    const updated = nextList.map((item, idx) => ({ ...item, order: idx + 1 }))
    setFallbackPolicy(updated)
  }

  const togglePolicyItemEnabled = (index: number) => {
    setFallbackPolicy(prev =>
      prev.map((item, idx) => (idx === index ? { ...item, enabled: !item.enabled } : item))
    )
  }

  const updatePolicyItemTimeout = (index: number, timeoutStr: string) => {
    const val = timeoutStr ? parseFloat(timeoutStr) : null
    setFallbackPolicy(prev =>
      prev.map((item, idx) => (idx === index ? { ...item, timeout_s: val } : item))
    )
  }

  return (
    <div>
      <div className="page-header">
        <h2>Providers & Vault (v2)</h2>
        <p>Manage LLM providers, credentials vault (AES-256-GCM envelope), and fallback policies</p>
      </div>
      <ThreatTicker />

      {/* ------------------------------------------------------------------ */}
      {/* SECTION 1: Credentials Vault */}
      {/* ------------------------------------------------------------------ */}
      <div className="card mb-4">
        <div className="flex items-center justify-between mb-3">
          <div className="flex items-center gap-2">
            <Lock size={18} color="var(--accent-teal)" />
            <h3 style={{ margin: 0, fontSize: 16 }}>Credentials Vault</h3>
          </div>
          <button id="add-vault-key-btn" className="btn btn-primary btn-sm" onClick={() => setShowVaultModal(true)}>
            <Plus size={14}/> Store Secret
          </button>
        </div>

        <p style={{ fontSize: 13, color: 'var(--text-secondary)', marginBottom: 16 }}>
          API keys are encrypted using an AES-256-GCM envelope and stored securely. Secret plaintext is <strong>never returned or logged</strong>.
        </p>

        {loadingVault ? (
          <div className="spinner" />
        ) : vaultKeys.length === 0 ? (
          <div className="empty-state" style={{ padding: 20 }}>
            <Key size={32}/>
            <p style={{ margin: 0 }}>No secrets stored in vault yet.</p>
          </div>
        ) : (
          <div className="table-container">
            <table>
              <thead>
                <tr>
                  <th>Secret Name</th>
                  <th>Associated Provider</th>
                  <th>Masked Value (Hint)</th>
                  <th>Key ID</th>
                  <th></th>
                </tr>
              </thead>
              <tbody>
                {vaultKeys.map(k => (
                  <tr key={k.name}>
                    <td><strong>{k.name}</strong></td>
                    <td>{k.provider ? <span className="badge badge-default">{k.provider}</span> : '—'}</td>
                    <td className="font-mono text-muted">{k.hint}</td>
                    <td className="font-mono text-muted" style={{ fontSize: 11 }}>{k.key_id}</td>
                    <td style={{ textAlign: 'right' }}>
                      <button
                        className="btn btn-ghost btn-sm"
                        aria-label={`Delete vault secret ${k.name}`}
                        style={{ color: 'var(--accent-red)' }}
                        onClick={() => {
                          if (confirm(`Delete vault secret "${k.name}"?`)) {
                            deleteVault.mutate(k.name)
                          }
                        }}
                      >
                        <Trash2 size={14}/>
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* ------------------------------------------------------------------ */}
      {/* SECTION 2: Local Models (Ollama, LM Studio, llama.cpp) */}
      {/* ------------------------------------------------------------------ */}
      <div className="card mb-4" data-testid="local-models-section">
        <div className="flex items-center justify-between mb-3">
          <div className="flex items-center gap-2">
            <HardDrive size={18} color="var(--accent-teal)" />
            <h3 style={{ margin: 0, fontSize: 16 }}>Local Models (Ollama & OpenAI-compatible)</h3>
          </div>
          <div className="flex gap-2">
            <button
              id="refresh-ollama-btn"
              className="btn btn-secondary btn-sm"
              disabled={fetchingOllama}
              onClick={() => refetchOllama()}
            >
              <RefreshCw size={13} className={fetchingOllama ? 'spin' : ''} /> {fetchingOllama ? 'Scanning...' : 'Scan Ollama'}
            </button>
            <button
              id="add-local-openai-btn"
              className="btn btn-primary btn-sm"
              onClick={() => {
                setLocalError(null)
                setShowLocalOpenAiModal(true)
              }}
            >
              <Plus size={14} /> Add Local OpenAI / LM Studio
            </button>
          </div>
        </div>

        <p style={{ fontSize: 13, color: 'var(--text-secondary)', marginBottom: 16 }}>
          Local providers run on loopback (127.0.0.1, ::1) or admin-trusted private hosts. They are authorized to receive SECRET and CONFIDENTIAL data under strict data residency constraints.
        </p>

        {/* Sub-section: Ollama Discovery */}
        <div style={{ marginBottom: 14, padding: 14, background: 'var(--bg-hover)', borderRadius: 6 }}>
          <div className="flex items-center justify-between mb-2">
            <div className="flex items-center gap-2">
              <Server size={15} color="var(--accent-brand)" />
              <strong style={{ fontSize: 13 }}>Ollama Service (http://127.0.0.1:11434)</strong>
            </div>
            {loadingOllama || fetchingOllama ? (
              <span className="text-muted" style={{ fontSize: 12, display: 'flex', alignItems: 'center', gap: 4 }}>
                <Loader2 size={12} className="spin" /> Checking reachability...
              </span>
            ) : ollamaError ? (
              <span className="badge badge-default" style={{ fontSize: 11, color: 'var(--accent-red)' }}>
                <AlertTriangle size={12} style={{ display: 'inline', marginRight: 4 }} /> Discovery request failed
              </span>
            ) : discoveredModels.length > 0 ? (
              <span className="badge badge-completed" style={{ fontSize: 11 }}>
                <CheckCircle2 size={12} style={{ display: 'inline', marginRight: 4 }} /> Reachable ({discoveredModels.length} installed)
              </span>
            ) : (
              <span className="badge badge-default" style={{ fontSize: 11, color: 'var(--accent-gold)' }}>
                <AlertTriangle size={12} style={{ display: 'inline', marginRight: 4 }} /> 0 models discovered
              </span>
            )}
          </div>

          {discoveredModels.length > 0 ? (
            <div className="table-container" style={{ marginTop: 10 }}>
              <table>
                <thead>
                  <tr>
                    <th>Installed Model</th>
                    <th>Size</th>
                    <th>Tool Calling Support</th>
                    <th style={{ textAlign: 'right' }}>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {discoveredModels.map((m: DiscoveredModel) => {
                    const cleanName = m.name.replace(/[:.]/g, '_')
                    const providerId = `ollama_${cleanName}`
                    const alreadyAdded = providers.some(p => p.name === providerId || p.litellm_model === `ollama/${m.name}`)
                    return (
                      <tr key={m.name}>
                        <td>
                          <strong>{m.name}</strong>
                          <div className="font-mono text-muted" style={{ fontSize: 11 }}>ollama/{m.name}</div>
                        </td>
                        <td className="text-muted" style={{ fontSize: 12 }}>
                          {m.size ? `${(m.size / (1024 * 1024 * 1024)).toFixed(1)} GB` : '—'}
                        </td>
                        <td>
                          <span className={`badge ${m.supports_tools ? 'badge-completed' : 'badge-default'}`} style={{ fontSize: 11 }}>
                            {m.supports_tools ? 'Tool Calling: Yes' : 'No Tool Calling'}
                          </span>
                        </td>
                        <td style={{ textAlign: 'right' }}>
                          <button
                            className="btn btn-secondary btn-sm"
                            disabled={alreadyAdded || addLocal.isPending}
                            onClick={() =>
                              addLocal.mutate({
                                name: providerId,
                                display_name: `Ollama (${m.name})`,
                                provider_type: 'ollama',
                                api_base: 'http://127.0.0.1:11434',
                                litellm_model: `ollama/${m.name}`,
                                supports_tools: m.supports_tools,
                              })
                            }
                          >
                            {alreadyAdded ? 'Added' : 'Add to Catalog'}
                          </button>
                        </td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </div>
          ) : (
            <p className="text-muted text-xs" style={{ margin: '8px 0 0 0' }}>
              No models installed or Ollama is offline. Run `ollama pull &lt;model&gt;` after starting Ollama on port 11434.
            </p>
          )}
        </div>
      </div>

      {/* ------------------------------------------------------------------ */}
      {/* SECTION 3: Provider Catalog & Connectivity Tests */}
      {/* ------------------------------------------------------------------ */}
      <div className="card mb-4">
        <div className="flex items-center gap-2 mb-3">
          <Cpu size={18} color="var(--accent-purple)" />
          <h3 style={{ margin: 0, fontSize: 16 }}>Provider Catalog</h3>
        </div>

        <p style={{ fontSize: 13, color: 'var(--text-secondary)', marginBottom: 16 }}>
          Catalog inspection performs zero network calls. Reachability is tested safely on demand.
        </p>

        {loadingProviders ? (
          <div className="spinner" />
        ) : (
          <div className="table-container">
            <table>
              <thead>
                <tr>
                  <th>Provider</th>
                  <th>LiteLLM Model</th>
                  <th>Local Status</th>
                  <th>Tools</th>
                  <th>Configured</th>
                  <th>Tags</th>
                  <th title="Free plan: calls cost $0, so a USD budget never blocks them. Paid: the free-tier tag is ignored.">Billing plan</th>
                  <th>Connectivity</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {providers.map(p => {
                  const result = testResults[p.name]
                  const isTesting = testingProvider === p.name
                  const isCustomLocal = p.provider_type === 'local_openai' || (p.provider_type === 'ollama' && p.name !== 'ollama')
                  return (
                    <tr key={p.name}>
                      <td>
                        <strong>{p.display_name}</strong>
                        <div className="font-mono text-muted" style={{ fontSize: 11 }}>{p.name}</div>
                      </td>
                      <td className="font-mono" style={{ fontSize: 12 }}>
                        {p.litellm_model}
                        {p.api_base && <div className="text-muted font-mono" style={{ fontSize: 10 }}>{p.api_base}</div>}
                      </td>
                      <td>
                        {p.is_local ? (
                          <span className="badge badge-completed" title="Rule 1 passed: loopback or trusted private host">
                            Local
                          </span>
                        ) : (
                          <span className="badge badge-default" title={p.local_reason || 'Remote cloud provider'}>
                            not local: {p.local_reason || 'public endpoint'}
                          </span>
                        )}
                      </td>
                      <td>
                        <span className={`badge ${p.supports_tools ? 'badge-completed' : 'badge-default'}`} style={{ fontSize: 11 }}>
                          {p.supports_tools ? 'Yes' : 'No'}
                        </span>
                      </td>
                      <td>
                        <span className={`badge ${p.api_key_configured ? 'badge-completed' : 'badge-default'}`}>
                          {p.api_key_configured ? 'Configured' : (p.is_local ? 'No Key Req' : 'Missing Key')}
                        </span>
                      </td>
                      <td>
                        {p.tags.map(t => (
                          <span key={t} className="badge badge-default" style={{ marginRight: 4, fontSize: 11 }}>
                            {t}
                          </span>
                        ))}
                      </td>
                      <td>
                        <select
                          className="form-select"
                          style={{ fontSize: 12, padding: '2px 6px' }}
                          aria-label={`Billing plan of ${p.name}`}
                          data-testid={`billing-plan-${p.name}`}
                          value={p.billing_plan || 'default'}
                          onChange={async e => {
                            await putBillingPlan(p.name, e.target.value as 'free' | 'paid' | 'default')
                            qc.invalidateQueries({ queryKey: ['v2-providers'] })
                          }}
                        >
                          <option value="default">Default</option>
                          <option value="free">Free plan ($0)</option>
                          <option value="paid">Paid</option>
                        </select>
                      </td>
                      <td>
                        {isTesting ? (
                          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 12, color: 'var(--accent-teal)' }}>
                            <Loader2 size={13} className="spin" /> Probing...
                          </span>
                        ) : result ? (
                          result.ok ? (
                            <span style={{ display: 'inline-flex', alignItems: 'center', gap: 4, color: 'rgb(var(--rgb-emerald))', fontSize: 12 }}>
                              <CheckCircle2 size={14} /> Reachable
                            </span>
                          ) : (
                            <span style={{ display: 'inline-flex', alignItems: 'center', gap: 4, color: 'var(--accent-red)', fontSize: 12 }} title={result.message || ''}>
                              <XCircle size={14} /> {result.error_class || 'Failed'}
                            </span>
                          )
                        ) : (
                          <span className="text-muted" style={{ fontSize: 12 }}>Untested</span>
                        )}
                      </td>
                      <td>
                        <div className="flex items-center gap-1">
                          <button
                            className="btn btn-secondary btn-sm"
                            disabled={isTesting}
                            onClick={() => handleTestConnection(p.name)}
                          >
                            Test Connection
                          </button>
                          {isCustomLocal && (
                            <button
                              className="btn btn-ghost btn-sm"
                              style={{ color: 'var(--accent-red)' }}
                              title="Delete custom local provider"
                              onClick={() => {
                                if (confirm(`Delete local provider "${p.display_name}" (${p.name})?`)) {
                                  deleteLocal.mutate(p.name)
                                }
                              }}
                            >
                              <Trash2 size={14} />
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* ------------------------------------------------------------------ */}
      {/* SECTION 3: Fallback Policy Editor */}
      {/* ------------------------------------------------------------------ */}
      <div className="card mb-4">
        <div className="flex items-center justify-between mb-3">
          <div className="flex items-center gap-2">
            <Zap size={18} color="var(--accent-amber)" />
            <h3 style={{ margin: 0, fontSize: 16 }}>Fallback Policy & Order</h3>
          </div>
          <button
            id="save-fallback-policy-btn"
            className="btn btn-primary btn-sm"
            disabled={savePolicy.isPending || fallbackPolicy.length === 0}
            onClick={() => savePolicy.mutate(fallbackPolicy)}
          >
            {savePolicy.isPending ? 'Saving...' : 'Save Policy'}
          </button>
        </div>

        <p style={{ fontSize: 13, color: 'var(--text-secondary)', marginBottom: 16 }}>
          Determines the order in which AgentOS cascades requests upon provider failures or rate limits.
        </p>

        {policySavedMsg && (
          <div style={{ padding: '8px 12px', background: 'rgb(var(--rgb-emerald) / 0.15)', color: 'rgb(var(--rgb-emerald))', borderRadius: 6, marginBottom: 12, fontSize: 13, display: 'flex', alignItems: 'center', gap: 6 }}>
            <CheckCircle2 size={16}/> Fallback policy saved and router cache updated synchronously!
          </div>
        )}

        {loadingPolicy ? (
          <div className="spinner" />
        ) : (
          <div className="table-container">
            <table>
              <thead>
                <tr>
                  <th style={{ width: 60 }}>Order</th>
                  <th>Provider</th>
                  <th>Status</th>
                  <th>Timeout (s)</th>
                  <th style={{ width: 140 }}>Reorder</th>
                </tr>
              </thead>
              <tbody>
                {fallbackPolicy.map((item, index) => (
                  <tr key={item.name} data-enabled={item.enabled ? 'true' : 'false'} style={{ color: item.enabled ? undefined : 'var(--text-secondary)' }}>
                    <td><strong>#{item.order}</strong></td>
                    <td>
                      <strong>{item.display_name || item.name}</strong>
                      <div className="font-mono text-muted" style={{ fontSize: 11 }}>{item.litellm_model}</div>
                    </td>
                    <td>
                      <label style={{ display: 'flex', alignItems: 'center', gap: 6, cursor: 'pointer', margin: 0 }}>
                        <input
                          type="checkbox"
                          checked={item.enabled}
                          onChange={() => togglePolicyItemEnabled(index)}
                        />
                        <span style={{ fontSize: 12 }}>{item.enabled ? 'Enabled' : 'Disabled'}</span>
                      </label>
                    </td>
                    <td>
                      <input
                        type="number"
                        className="form-input"
                        style={{ width: 90, padding: '4px 8px', fontSize: 12 }}
                        value={item.timeout_s ?? ''}
                        placeholder="default"
                        onChange={e => updatePolicyItemTimeout(index, e.target.value)}
                      />
                    </td>
                    <td>
                      <div className="flex gap-1">
                        <button
                          className="btn btn-ghost btn-sm"
                          disabled={index === 0}
                          onClick={() => movePolicyItem(index, 'up')}
                          title="Move Up"
                        >
                          <ArrowUp size={14}/>
                        </button>
                        <button
                          className="btn btn-ghost btn-sm"
                          disabled={index === fallbackPolicy.length - 1}
                          onClick={() => movePolicyItem(index, 'down')}
                          title="Move Down"
                        >
                          <ArrowDown size={14}/>
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Vault Modal */}
      {showVaultModal && (
        <div className="modal-overlay" onClick={e => e.target === e.currentTarget && setShowVaultModal(false)}>
          <div className="modal" style={{ maxWidth: '500px' }}>
            <div className="modal-header">
              <h3>Store Secret in Vault</h3>
              <button className="btn btn-ghost btn-sm" aria-label="Close" onClick={() => setShowVaultModal(false)}><X size={16}/></button>
            </div>

            <div className="form-group">
              <label className="form-label">Secret Name *</label>
              <input
                id="vault-key-name"
                className="form-input"
                value={vaultKeyName}
                onChange={e => setVaultKeyName(e.target.value)}
                placeholder="e.g. openai_gpt4o or OPENAI_API_KEY"
              />
            </div>

            <div className="form-group">
              <label className="form-label">Secret Value (Plaintext) *</label>
              <input
                id="vault-key-secret"
                type="password"
                className="form-input font-mono"
                value={vaultKeySecret}
                onChange={e => setVaultKeySecret(e.target.value)}
                placeholder="sk-..."
              />
              <p style={{ fontSize: 11, color: 'var(--text-muted)', marginTop: 4 }}>
                Secret is immediately envelope-encrypted with AES-256-GCM. Plaintext is never stored.
              </p>
            </div>

            <div className="form-group">
              <label className="form-label">Associated Provider (Optional)</label>
              <input
                className="form-input"
                value={vaultKeyProvider}
                onChange={e => setVaultKeyProvider(e.target.value)}
                placeholder="openai_gpt4o"
              />
            </div>

            <div className="modal-footer">
              <button className="btn btn-secondary" onClick={() => setShowVaultModal(false)}>Cancel</button>
              <button
                id="save-vault-secret-btn"
                className="btn btn-primary"
                disabled={!vaultKeyName.trim() || !vaultKeySecret.trim()}
                onClick={() =>
                  saveVault.mutate({
                    name: vaultKeyName.trim(),
                    secret: vaultKeySecret.trim(),
                    provider: vaultKeyProvider.trim() || undefined,
                  })
                }
              >
                Encrypt & Store
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Local OpenAI / LM Studio / llama.cpp Modal */}
      {showLocalOpenAiModal && (
        <div className="modal-overlay" onClick={e => e.target === e.currentTarget && setShowLocalOpenAiModal(false)}>
          <div className="modal" style={{ maxWidth: '520px' }}>
            <div className="modal-header">
              <h3>Add Local Model (LM Studio / llama.cpp)</h3>
              <button className="btn btn-ghost btn-sm" aria-label="Close" onClick={() => setShowLocalOpenAiModal(false)}><X size={16}/></button>
            </div>

            {localError && (
              <div
                style={{
                  padding: '8px 12px',
                  borderRadius: 6,
                  marginBottom: 12,
                  fontSize: 12,
                  background: 'rgb(var(--rgb-red) / 0.15)',
                  color: 'var(--accent-red)',
                  display: 'flex',
                  alignItems: 'center',
                  gap: 6,
                }}
              >
                <AlertTriangle size={15} /> {localError}
              </div>
            )}

            <div className="form-group">
              <label className="form-label">Provider Name (ID) *</label>
              <input
                id="local-provider-name"
                className="form-input font-mono"
                value={localName}
                onChange={e => setLocalName(e.target.value)}
                placeholder="e.g. lmstudio_qwen or llamacpp_mistral"
              />
              <p style={{ fontSize: 11, color: 'var(--text-muted)', marginTop: 2 }}>
                Unique system identifier (alphanumeric, lowercase, underscores).
              </p>
            </div>

            <div className="form-group">
              <label className="form-label">Display Name *</label>
              <input
                id="local-provider-display-name"
                className="form-input"
                value={localDisplayName}
                onChange={e => setLocalDisplayName(e.target.value)}
                placeholder="e.g. LM Studio - Qwen 2.5 7B"
              />
            </div>

            <div className="form-group">
              <label className="form-label">Local Base URL *</label>
              <input
                id="local-provider-base-url"
                className="form-input font-mono"
                value={localBaseUrl}
                onChange={e => setLocalBaseUrl(e.target.value)}
                placeholder="http://127.0.0.1:1234/v1"
              />
              <p style={{ fontSize: 11, color: 'var(--text-muted)', marginTop: 2 }}>
                Must resolve to a loopback address (127.0.0.0/8, ::1) or an admin-trusted private host. No API key required.
              </p>
            </div>

            <div className="form-group">
              <label className="form-label">Model Name / Identifier *</label>
              <input
                id="local-provider-model"
                className="form-input font-mono"
                value={localModel}
                onChange={e => setLocalModel(e.target.value)}
                placeholder="e.g. qwen2.5-7b-instruct"
              />
            </div>

            <div className="form-group">
              <label style={{ display: 'flex', alignItems: 'center', gap: 8, cursor: 'pointer', fontSize: 13 }}>
                <input
                  id="local-provider-tools"
                  type="checkbox"
                  checked={localSupportsTools}
                  onChange={e => setLocalSupportsTools(e.target.checked)}
                />
                Model supports function / tool calling
              </label>
            </div>

            <div className="modal-footer">
              <button className="btn btn-secondary" onClick={() => setShowLocalOpenAiModal(false)}>Cancel</button>
              <button
                id="submit-local-provider-btn"
                className="btn btn-primary"
                disabled={!localName.trim() || !localDisplayName.trim() || !localBaseUrl.trim() || !localModel.trim() || addLocal.isPending}
                onClick={() =>
                  addLocal.mutate({
                    name: localName.trim(),
                    display_name: localDisplayName.trim(),
                    provider_type: 'local_openai',
                    api_base: localBaseUrl.trim(),
                    litellm_model: localModel.trim(),
                    supports_tools: localSupportsTools,
                  })
                }
              >
                {addLocal.isPending ? 'Verifying & Adding...' : 'Add Local Provider'}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
