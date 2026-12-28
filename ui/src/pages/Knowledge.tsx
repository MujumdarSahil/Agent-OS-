// src/pages/Knowledge.tsx — 4.5 Build -> Knowledge: knowledge bases, document upload (drag and drop, progress,
// per-document status and poisoning warnings), test search (results show source and flags; UNTRUSTED plain text),
// and settings (confidentiality, allowed flows, search mode, embedding provider). The server enforces every
// permission and audits every change; the UI only hides what a role cannot do.

import ThreatTicker from '../theme/ThreatTicker'
import { useMemo, useRef, useState } from 'react'
import { Link, useParams } from 'react-router-dom'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { BookOpen, Search, Trash2, Upload, ShieldAlert } from 'lucide-react'
import { apiErrorMessage, listFlows } from '../api/flows'
import {
  ADMIN_LEVELS, LEVELS, SIGNAL_LABEL, createKB, deleteDocument, deleteKB, embeddingProviders, getKB, listKBs,
  quarantineDocument, searchKB, setEmbedding, updateKB, uploadDocument,
  type KBDocument, type KnowledgeBase, type Level, type SearchMode, type SearchResponse,
} from '../api/knowledge'
import { useAuth } from '../components/AuthContext'
import { KnowledgeResultsView } from '../flow/KnowledgeWidgets'
import EmptyState from '../components/EmptyState'

const LEVEL_BADGE: Record<string, string> = {
  public: 'badge-default', internal: 'badge-info', confidential: 'badge-warning', secret: 'badge-danger',
}
const STATUS_BADGE: Record<string, string> = {
  ready: 'badge-success', flagged: 'badge-warning', failed: 'badge-danger', processing: 'badge-default',
}

function LevelBadge({ level }: { level: string }) {
  return <span className={`badge ${LEVEL_BADGE[level] ?? 'badge-default'}`} data-testid="kb-level">{level}</span>
}

export default function Knowledge() {
  const { kbId } = useParams()
  return kbId ? <KnowledgeBasePage key={kbId} kbId={kbId} /> : <KnowledgeList />
}

// ----------------------------------------------------------------------------- list + create

function KnowledgeList() {
  const { can } = useAuth()
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ['knowledge'], queryFn: listKBs })
  const [name, setName] = useState('')
  const [description, setDescription] = useState('')
  const [level, setLevel] = useState<Level>('internal')
  const [err, setErr] = useState<string | null>(null)
  const create = async () => {
    setErr(null)
    try {
      await createKB({ name, description, confidentiality: level })
      setName('')
      setDescription('')
      await qc.invalidateQueries({ queryKey: ['knowledge'] })
    } catch (e) { setErr(apiErrorMessage(e)) }
  }
  return (
    <div data-testid="knowledge-page">
      <div className="page-header">
        <h2 className="flex items-center gap-2"><BookOpen size={18} /> Knowledge</h2>
        <p className="text-muted">
          Documents your flows can search. Every retrieved passage is UNTRUSTED, whoever uploaded it; a flow can use a
          knowledge base only if it is on that knowledge base's allowed flows.
        </p>
      </div>
      <ThreatTicker />
      {can('build') && (
        <div className="card mb-3" data-testid="kb-create" style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
          <input className="form-input" placeholder="name (e.g. HR policies)" aria-label="Knowledge base name" value={name}
                 onChange={e => setName(e.target.value)} id="kb-create-name" data-testid="kb-create-name" style={{ maxWidth: 240 }} />
          <input className="form-input" placeholder="description" aria-label="Description" value={description}
                 onChange={e => setDescription(e.target.value)} style={{ maxWidth: 320 }} />
          <select className="form-select" aria-label="Confidentiality" value={level} data-testid="kb-create-level"
                  onChange={e => setLevel(e.target.value as Level)} style={{ maxWidth: 160 }}>
            {LEVELS.map(l => (
              <option key={l} value={l} disabled={ADMIN_LEVELS.includes(l) && !can('admin')}>
                {l}{ADMIN_LEVELS.includes(l) && !can('admin') ? ' (admin)' : ''}
              </option>
            ))}
          </select>
          <button className="btn btn-primary btn-sm" disabled={!name.trim()} onClick={() => void create()} data-testid="kb-create-btn">
            Create
          </button>
          {err && <span style={{ color: 'var(--accent-red)' }} data-testid="kb-create-error">{err}</span>}
        </div>
      )}
      {q.isLoading ? <div className="text-muted">Loading…</div> : q.error ? (
        <div style={{ color: 'var(--accent-red)' }}>{apiErrorMessage(q.error)}</div>
      ) : !q.data?.length ? (
        <EmptyState testid="kb-empty" title="No knowledge bases yet" action={{ label: 'Name your first knowledge base', focusId: 'kb-create-name' }}>
          A knowledge base lets flows and agents search your documents. Every passage it returns is treated as untrusted.
        </EmptyState>
      ) : (
        <table className="table" data-testid="kb-list">
          <thead><tr><th>Name</th><th>Level</th><th>Documents</th><th>Flagged</th><th>Search</th><th>Allowed flows</th></tr></thead>
          <tbody>
            {q.data.map(kb => (
              <tr key={kb.id} data-testid="kb-row" data-kb={kb.id}>
                <td>
                  <Link to={`/knowledge/${kb.id}`} data-testid={`kb-link-${kb.id}`}>{kb.name}</Link>
                  <div className="text-muted font-mono" style={{ fontSize: 11 }}>{kb.id}</div>
                </td>
                <td><LevelBadge level={kb.confidentiality} /></td>
                <td>{kb.document_count}</td>
                <td>
                  {kb.flagged_count > 0 ? <span style={{ color: 'var(--accent-amber)' }}>{kb.flagged_count}</span> : 0}
                  {kb.quarantined_count > 0 && <span className="text-muted"> ({kb.quarantined_count} quarantined)</span>}
                </td>
                <td>{kb.search_mode}</td>
                <td className="font-mono" style={{ fontSize: 11 }}>
                  {kb.allowed_flows.join(', ') || <span className="text-muted">none</span>}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  )
}

// ----------------------------------------------------------------------------- one knowledge base

interface UploadItem { name: string; progress: number; status: string; doc?: KBDocument; error?: string }

function KnowledgeBasePage({ kbId }: { kbId: string }) {
  const { can } = useAuth()
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ['knowledge', kbId], queryFn: () => getKB(kbId) })
  const refresh = () => Promise.all([qc.invalidateQueries({ queryKey: ['knowledge', kbId] }),
                                     qc.invalidateQueries({ queryKey: ['knowledge'] })])
  if (q.isLoading) return <div className="text-muted">Loading…</div>
  if (q.error || !q.data) {
    return <div data-testid="kb-not-found">Knowledge base not found. <Link to="/knowledge">Back</Link></div>
  }
  const kb = q.data
  return (
    <div data-testid="kb-page" data-kb={kb.id}>
      <div className="page-header">
        <div className="text-muted" style={{ fontSize: 12 }}><Link to="/knowledge">Knowledge</Link> /</div>
        <h2 className="flex items-center gap-2"><BookOpen size={18} /> {kb.name} <LevelBadge level={kb.confidentiality} /></h2>
        {kb.description && <p className="text-muted">{kb.description}</p>}
        <p className="text-muted" style={{ fontSize: 12 }}>
          {kb.document_count} documents · {kb.chunk_count} searchable chunks · search: {kb.search_mode}
          {kb.embedding_provider ? ` (${kb.embedding_provider})` : ''}
        </p>
      </div>
      <ThreatTicker />
      {can('build') && <UploadZone kbId={kb.id} onDone={refresh} />}
      <Documents kb={kb} onChange={refresh} />
      <TestSearch kbId={kb.id} />
      <Settings key={`${kb.id}:${kb.confidentiality}:${kb.search_mode}`} kb={kb} onChange={refresh} />
    </div>
  )
}

function UploadZone({ kbId, onDone }: { kbId: string; onDone: () => Promise<unknown> }) {
  const [items, setItems] = useState<UploadItem[]>([])
  const [over, setOver] = useState(false)
  const input = useRef<HTMLInputElement>(null)
  const set = (i: number, p: Partial<UploadItem>) => setItems(prev => prev.map((x, j) => (j === i ? { ...x, ...p } : x)))
  const send = async (files: File[]) => {
    const base = items.length
    setItems(prev => [...prev, ...files.map(f => ({ name: f.name, progress: 0, status: 'uploading' }))])
    for (let k = 0; k < files.length; k++) {
      const i = base + k
      try {
        const doc = await uploadDocument(kbId, files[k], p => set(i, { progress: p, status: p >= 1 ? 'processing' : 'uploading' }))
        set(i, { progress: 1, status: doc.status, doc })
      } catch (e) {
        set(i, { status: 'error', error: apiErrorMessage(e) })
      }
    }
    await onDone()
  }
  return (
    <div className="card mb-3" data-testid="kb-upload">
      <div
        data-testid="kb-dropzone"
        onDragOver={e => { e.preventDefault(); setOver(true) }}
        onDragLeave={() => setOver(false)}
        onDrop={e => { e.preventDefault(); setOver(false); void send(Array.from(e.dataTransfer.files)) }}
        onClick={() => input.current?.click()}
        style={{ border: `2px dashed ${over ? 'var(--accent-brand)' : 'var(--border)'}`, borderRadius: 8, padding: 18,
                 textAlign: 'center', cursor: 'pointer' }}
      >
        <Upload size={16} /> Drop files here or click to choose (.txt .md .csv .html .pdf .docx, up to 20 MB each)
        <input ref={input} type="file" multiple hidden data-testid="kb-file-input"
               accept=".txt,.md,.markdown,.csv,.html,.htm,.pdf,.docx"
               onChange={e => { const f = Array.from(e.target.files ?? []); e.target.value = ''; if (f.length) void send(f) }} />
      </div>
      {items.length > 0 && (
        <ul style={{ listStyle: 'none', padding: 0, margin: '8px 0 0' }} data-testid="kb-upload-list">
          {items.map((it, i) => (
            <li key={i} data-testid="kb-upload-item" data-status={it.status} style={{ fontSize: 12, marginBottom: 4 }}>
              <span className="font-mono">{it.name}</span>{' '}
              <progress max={1} value={it.progress} style={{ width: 120, verticalAlign: 'middle' }} />{' '}
              <span className={`badge ${STATUS_BADGE[it.status] ?? 'badge-default'}`}>{it.status}</span>
              {it.error && <span style={{ color: 'var(--accent-red)' }}> {it.error}</span>}
              {it.doc?.error && <span style={{ color: 'var(--accent-red)' }}> {it.doc.error}</span>}
              {it.doc && it.doc.flags.length > 0 && (
                <span style={{ color: 'var(--accent-amber)' }} data-testid="kb-upload-warning">
                  {' '}warning: {it.doc.flags.map(f => f.reason).join('; ')}
                </span>
              )}
            </li>
          ))}
        </ul>
      )}
    </div>
  )
}

function Documents({ kb, onChange }: { kb: KnowledgeBase; onChange: () => Promise<unknown> }) {
  const { can } = useAuth()
  const [err, setErr] = useState<string | null>(null)
  const act = async (fn: () => Promise<unknown>) => {
    setErr(null)
    try { await fn(); await onChange() } catch (e) { setErr(apiErrorMessage(e)) }
  }
  const docs = kb.documents ?? []
  return (
    <div className="card mb-3" data-testid="kb-documents">
      <div className="form-label">Documents</div>
      {err && <div style={{ color: 'var(--accent-red)' }}>{err}</div>}
      {!docs.length ? <div className="text-muted">No documents yet.</div> : (
        <table className="table">
          <thead><tr><th>File</th><th>Status</th><th>Chunks</th><th>Warnings</th><th /></tr></thead>
          <tbody>
            {docs.map(d => (
              <tr key={d.id} data-testid="kb-doc" data-doc={d.filename} data-status={d.status} data-quarantined={String(d.quarantined)}>
                <td className="font-mono" style={{ fontSize: 12 }}>
                  {d.filename}
                  <div className="text-muted" style={{ fontSize: 10 }}>
                    {d.type} · {(d.size / 1024).toFixed(1)} KB{d.pages ? ` · ${d.pages} pages` : ''}
                  </div>
                </td>
                <td>
                  <span className={`badge ${STATUS_BADGE[d.status] ?? 'badge-default'}`} data-testid="kb-doc-status">{d.status}</span>
                  {d.quarantined && <span className="badge badge-danger" data-testid="kb-doc-quarantined" style={{ marginLeft: 4 }}>quarantined</span>}
                  {d.error && <div style={{ color: 'var(--accent-red)', fontSize: 11 }}>{d.error}</div>}
                  {d.embedding_error && <div style={{ color: 'var(--accent-amber)', fontSize: 11 }}>embedding: {d.embedding_error}</div>}
                </td>
                <td>{d.chunk_count}</td>
                <td data-testid="kb-doc-flags" style={{ fontSize: 11 }}>
                  {d.flags.length === 0 ? <span className="text-muted">none</span> : d.flags.map((f, i) => (
                    <div key={i} style={{ color: 'var(--accent-amber)' }}>
                      <ShieldAlert size={11} /> <strong>{SIGNAL_LABEL[f.signal] ?? f.signal}</strong>: {f.reason}
                    </div>
                  ))}
                </td>
                <td style={{ whiteSpace: 'nowrap' }}>
                  {can('admin') && (
                    <>
                      <button className="btn btn-ghost btn-sm" data-testid="kb-doc-quarantine"
                              onClick={() => void act(() => quarantineDocument(kb.id, d.id, !d.quarantined, 'from the UI'))}>
                        {d.quarantined ? 'Release' : 'Quarantine'}
                      </button>
                      <button className="btn btn-ghost btn-sm" data-testid="kb-doc-delete" title="Delete (removes its chunks and vectors)"
                              onClick={() => {
                                if (window.confirm(`Delete ${d.filename}? Its chunks and vectors are removed.`)) {
                                  void act(() => deleteDocument(kb.id, d.id))
                                }
                              }}>
                        <Trash2 size={13} />
                      </button>
                    </>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  )
}

function TestSearch({ kbId }: { kbId: string }) {
  const [query, setQuery] = useState('')
  const [topK, setTopK] = useState(5)
  const [res, setRes] = useState<SearchResponse | null>(null)
  const [err, setErr] = useState<string | null>(null)
  const run = async () => {
    setErr(null)
    try { setRes(await searchKB(kbId, query, topK)) } catch (e) { setErr(apiErrorMessage(e)); setRes(null) }
  }
  return (
    <div className="card mb-3" data-testid="kb-search">
      <div className="form-label">Test a query</div>
      <form onSubmit={e => { e.preventDefault(); void run() }} style={{ display: 'flex', gap: 8 }}>
        <input className="form-input" placeholder="e.g. how many days of annual leave?" aria-label="Query" value={query}
               onChange={e => setQuery(e.target.value)} data-testid="kb-search-input" />
        <input className="form-input" type="number" min={1} max={20} aria-label="Top k" value={topK}
               onChange={e => setTopK(Math.max(1, Math.min(20, Number(e.target.value) || 5)))} style={{ width: 70 }} />
        <button className="btn btn-primary btn-sm" disabled={!query.trim()} data-testid="kb-search-btn"><Search size={13} /> Search</button>
      </form>
      {err && <div style={{ color: 'var(--accent-red)' }} data-testid="kb-search-error">{err}</div>}
      {res && (
        <div style={{ marginTop: 8 }}>
          <div className="text-muted" style={{ fontSize: 11 }} data-testid="kb-search-mode">
            mode: {res.mode_used}{res.fallback_reason ? ` (${res.fallback_reason})` : ''} · label: {res.label.integrity}, {res.label.confidentiality}
          </div>
          <KnowledgeResultsView results={res.results} label={res.label} />
        </div>
      )}
    </div>
  )
}

function Settings({ kb, onChange }: { kb: KnowledgeBase; onChange: () => Promise<unknown> }) {
  const { can } = useAuth()
  const admin = can('admin')
  const builder = can('build')
  const flowsQ = useQuery({ queryKey: ['flows'], queryFn: listFlows, enabled: builder })
  const [allowed, setAllowed] = useState<string[]>(kb.allowed_flows)
  const [level, setLevel] = useState<Level>(kb.confidentiality)
  const [mode, setMode] = useState<SearchMode>(kb.search_mode)
  const [provider, setProvider] = useState<string>(kb.embedding_provider ?? '')
  const [msg, setMsg] = useState<string | null>(null)
  const provQ = useQuery({ queryKey: ['kb-embedders', kb.confidentiality], queryFn: () => embeddingProviders(kb.confidentiality),
                           enabled: builder })
  const flowIds = useMemo(() => {
    const ids = new Set([...(flowsQ.data ?? []).map(f => f.id), ...kb.allowed_flows])
    return Array.from(ids).sort()
  }, [flowsQ.data, kb.allowed_flows])
  if (!builder) return null
  const save = async () => {
    setMsg(null)
    try {
      await updateKB(kb.id, { allowed_flows: allowed, ...(admin && level !== kb.confidentiality ? { confidentiality: level } : {}) })
      await onChange()
      setMsg('Saved.')
    } catch (e) { setMsg(apiErrorMessage(e)) }
  }
  const saveEmbedding = async () => {
    setMsg(null)
    try {
      await setEmbedding(kb.id, { search_mode: mode, embedding_provider: provider || null })
      await onChange()
      setMsg('Search settings saved.')
    } catch (e) { setMsg(apiErrorMessage(e)) }
  }
  return (
    <div className="card mb-3" data-testid="kb-settings">
      <div className="form-label">Settings</div>
      <div style={{ display: 'grid', gridTemplateColumns: 'minmax(0,1fr) minmax(0,1fr)', gap: 12 }}>
        <div>
          <label className="form-label" style={{ fontSize: 11 }}>Confidentiality {admin ? '' : '(admin only)'}</label>
          <select className="form-select" value={level} disabled={!admin} data-testid="kb-settings-level"
                  onChange={e => setLevel(e.target.value as Level)}>
            {LEVELS.map(l => <option key={l} value={l}>{l}</option>)}
          </select>
          <label className="form-label" style={{ fontSize: 11, marginTop: 8 }}>Allowed flows (only these flows may search it)</label>
          <div data-testid="kb-settings-flows" style={{ maxHeight: 160, overflowY: 'auto', fontSize: 12 }}>
            {flowIds.length === 0 && <div className="text-muted">No flows yet.</div>}
            {flowIds.map(id => (
              <label key={id} style={{ display: 'block' }}>
                <input type="checkbox" checked={allowed.includes(id)} data-testid={`kb-flow-${id}`}
                       onChange={e => setAllowed(a => (e.target.checked ? [...a, id] : a.filter(x => x !== id)))} />{' '}
                <span className="font-mono">{id}</span>
              </label>
            ))}
          </div>
          <button className="btn btn-primary btn-sm mt-2" onClick={() => void save()} data-testid="kb-settings-save">Save</button>
        </div>
        <div>
          <label className="form-label" style={{ fontSize: 11 }}>Search mode {admin ? '' : '(admin only)'}</label>
          <select className="form-select" value={mode} disabled={!admin} data-testid="kb-settings-mode"
                  onChange={e => setMode(e.target.value as SearchMode)}>
            <option value="keyword">keyword (BM25, offline, no model)</option>
            <option value="semantic">semantic (embeddings)</option>
            <option value="hybrid">hybrid (keyword + embeddings)</option>
          </select>
          <label className="form-label" style={{ fontSize: 11, marginTop: 8 }}>Embedding provider</label>
          <select className="form-select" value={provider} disabled={!admin || mode === 'keyword'} data-testid="kb-settings-provider"
                  onChange={e => setProvider(e.target.value)}>
            <option value="">(none)</option>
            {(provQ.data?.providers ?? []).map(p => (
              <option key={p.name} value={p.name} disabled={p.allowed_for_level === false}>
                {p.display_name}{p.allowed_for_level === false ? ' (not allowed for this level: local only)' : ''}
              </option>
            ))}
          </select>
          <div className="text-muted" style={{ fontSize: 11, marginTop: 4 }}>
            Secret knowledge bases (confidential ones too when data residency is on, and every one in offline mode) only
            use embedding providers verified as local at every call.
          </div>
          {admin && (
            <div style={{ display: 'flex', gap: 8, marginTop: 8 }}>
              <button className="btn btn-primary btn-sm" onClick={() => void saveEmbedding()} data-testid="kb-settings-embedding-save">
                Save search settings
              </button>
              <button className="btn btn-ghost btn-sm" data-testid="kb-delete"
                      onClick={() => {
                        if (window.confirm(`Delete knowledge base ${kb.name} and all its documents?`)) {
                          void deleteKB(kb.id).then(() => { window.location.href = '/knowledge' })
                        }
                      }}>
                <Trash2 size={13} /> Delete knowledge base
              </button>
            </div>
          )}
        </div>
      </div>
      {msg && <div className="mt-2" data-testid="kb-settings-msg">{msg}</div>}
    </div>
  )
}
