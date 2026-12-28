// src/pages/Packs.tsx — 5.3 Packs: upload a pack (.agentpack v2) or an Agent Skills folder zip, read the preview
// (signature, every sink and destination, static analysis under the CURRENT policy and with the pack's proposals,
// required secrets / connections / models, policy proposals, SKILL.md findings with line numbers), install as DRAFTS,
// then the setup wizard (secrets into the vault, connections, models that satisfy the capability and T-13, flow tests
// in test mode). Installed packs: upgrade (widening items need re-approval) and uninstall (with a preview). Admins
// approve policy proposals one by one and manage the publisher trust store. A signature proves origin, not safety.

import ThreatTicker from '../theme/ThreatTicker'
import { useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Package, ShieldCheck, ShieldAlert, Upload, Trash2 } from 'lucide-react'
import {
  addTrust, b64ToBuffer, decidePolicy, importSkill, installOfficialPack, installPack, listOfficialPacks, listPacks,
  listPolicy, listTrust, modelOptions, previewOfficialPack, previewPack, removeTrust, setupPack, uninstallPack,
  uninstallPreview, upgradePack,
  type Finding, type InstalledPack, type OfficialPack, type PackPreview, type SkillReport, type TestsResult,
  type UninstallPreview,
} from '../api/packs'
import { useAuth } from '../components/AuthContext'
import EmptyState from '../components/EmptyState'

const detail = (e: unknown): string => {
  const d = (e as { response?: { data?: { detail?: unknown } } })?.response?.data?.detail
  if (typeof d === 'string') return d
  if (d && typeof d === 'object' && 'error' in d) return String((d as { error: unknown }).error)
  return 'Request failed'
}
const VERDICT: Record<string, string> = {
  ok_under_current_policy: 'OK under the current policy',
  blocked_under_current_policy: 'BLOCKED under the current policy (passes only with this pack\'s own proposals)',
  blocked: 'BLOCKED (also with the proposals)',
}

function Findings({ items, testid }: { items: Finding[]; testid: string }) {
  if (!items.length) return null
  return (
    <ul data-testid={testid} style={{ margin: '4px 0', paddingLeft: 18 }}>
      {items.map((f, i) => (
        <li key={i} data-testid="finding" data-signal={f.signal} data-line={f.line}>
          <code>{f.file ? `${f.file}:` : ''}{f.line}</code> {f.reason} — <code data-untrusted="true">{f.excerpt}</code>
        </li>
      ))}
    </ul>
  )
}

function SignatureBadge({ s, testid = 'pack-signature' }: { s: PackPreview['signature']; testid?: string }) {
  const ok = s.state === 'trusted'
  return (
    <span className={`badge ${ok ? 'badge-success' : s.state === 'invalid' ? 'badge-danger' : 'badge-warning'}`}
          data-testid={testid} data-state={s.state}>
      {ok ? <ShieldCheck size={12} /> : <ShieldAlert size={12} />} {s.label}
      {s.fingerprint ? ` (${s.fingerprint})` : ''}
    </span>
  )
}

function PreviewView({ pv, report }: { pv: PackPreview; report: SkillReport | null }) {
  return (
    <div className="card" data-testid="pack-preview" data-pack={pv.manifest.id} style={{ display: 'grid', gap: 10 }}>
      <div>
        <h3 style={{ margin: 0 }}>{pv.manifest.name} <code>{pv.manifest.version}</code></h3>
        <div className="text-muted">{pv.manifest.publisher} · {pv.manifest.license} · {pv.files} files</div>
        <SignatureBadge s={pv.signature} />
        <div className="text-muted" style={{ fontSize: 12 }}>A signature proves who published the pack, not that it is
          safe. Nothing in it is trusted or enabled until approved.</div>
      </div>
      {report && (
        <div data-testid="skill-report">
          <strong>Imported skill: {report.skill.name}</strong>
          <div>Findings in third-party text ({report.findings.length}):</div>
          <Findings items={report.findings} testid="skill-findings" />
          <div>Proposed tools: {report.tools.length
            ? report.tools.map(t => `${t.tool}${t.sink ? ' (sink)' : ''}`).join(', ') : 'none'}</div>
          {report.unsupported.length > 0 &&
            <div data-testid="skill-unsupported">Not supported: {report.unsupported.join(', ')}</div>}
          {report.scripts.map(s => (
            <details key={s.path} data-testid="skill-script" data-converted={String(s.converted)}>
              <summary><code>{s.path}</code> — {s.converted
                ? `disabled node ${s.node} (agent with only python_exec, not connected; never run on import)` : s.reason}</summary>
              <pre style={{ maxHeight: 200, overflow: 'auto' }}>{s.code}</pre>
            </details>
          ))}
        </div>
      )}
      <div>
        <strong>Flows (installed as drafts)</strong>
        <table className="table" data-testid="pack-flows">
          <thead><tr><th>Flow</th><th>Sinks</th><th>Destinations</th><th>Static analysis</th></tr></thead>
          <tbody>
            {pv.flows.map(f => (
              <tr key={f.id} data-testid="pack-flow" data-flow={f.id} data-verdict={f.analysis.verdict}>
                <td><code>{f.id}</code></td>
                <td>{f.sinks.map(s => `${s.node}: ${s.type}`).join(', ') || 'none'}</td>
                <td>{f.destinations.map(d => `${d.arg}=${d.value}`).join(', ') || 'none'}</td>
                <td>{VERDICT[f.analysis.verdict]}
                  {f.analysis.current.violations.map((v, i) => (
                    <div key={i} className="text-muted" style={{ fontSize: 12 }}>{v.node_id}.{v.target_arg}: {v.reason}</div>
                  ))}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {pv.flows.flatMap(f => f.code).map(c => (
          <details key={c.node}><summary>Code in <code>{c.node}</code> ({c.type}, sandboxed)</summary><pre>{c.code}</pre></details>
        ))}
      </div>
      {pv.templates.map(t => (
        <div key={t.path}><code>{t.path}</code> ({t.chars} chars, untrusted)
          <Findings items={t.findings} testid="template-findings" /></div>
      ))}
      {pv.kb_docs.length > 0 &&
        <div>Knowledge seed documents (untrusted): {pv.kb_docs.map(d => d.path).join(', ')}</div>}
      <div data-testid="pack-proposals">
        <strong>Policy proposals</strong> (pending until an admin approves each one; no effect before that)
        {pv.policy_proposals.length === 0 ? <div className="text-muted">none</div> : (
          <ul>{pv.policy_proposals.map(p => (
            <li key={p.key} data-status={p.status}>+ {p.kind}{p.list ? `[${p.list}]` : ''}: <code>{p.value}</code>
              {' '}({p.status.replace(/_/g, ' ')}) {p.reason}</li>
          ))}</ul>
        )}
      </div>
      <div>
        <strong>Needs</strong>
        <ul>
          {pv.required_secrets.map(s => (
            <li key={s.name}>secret <code>{s.name}</code> {s.present ? '(already in the vault)' : ''} — {s.description}</li>
          ))}
          {pv.required_connections.map(c => (
            <li key={c.provider}>connection {c.provider} ({c.scopes.join(', ') || 'no scopes'})</li>
          ))}
          {pv.model_requirements.map(m => (
            <li key={`${m.flow}.${m.node}`}>model for {m.flow}.{m.node}: {m.capabilities.join(', ') || 'any'}</li>
          ))}
          {pv.mcp_servers.map(m => (
            <li key={m.name}>MCP server <code>{m.name}</code> ({m.command || m.url}, sha256 {m.sha256.slice(0, 12)}…,
              needs admin review)</li>
          ))}
        </ul>
      </div>
    </div>
  )
}

function Wizard({ pack, preview, onDone }: { pack: InstalledPack; preview: PackPreview; onDone: () => void }) {
  const [secrets, setSecrets] = useState<Record<string, string>>({})
  const [models, setModels] = useState<Record<string, string>>({})
  const [conns, setConns] = useState<Record<string, string>>({})
  const [result, setResult] = useState<TestsResult | null>(null)
  const [err, setErr] = useState('')
  const opts = useQuery({ queryKey: ['pack-models', pack.id], queryFn: () => modelOptions(pack.id) })
  const save = useMutation({
    mutationFn: () => setupPack(pack.id, {
      secrets: Object.fromEntries(Object.entries(secrets).filter(([, v]) => v)), models, connections: conns,
      run_tests: true,
    }),
    onSuccess: r => { setResult(r.tests ?? null); setErr(''); setSecrets({}) },
    onError: e => setErr(detail(e)),
  })
  return (
    <div className="card" data-testid="pack-wizard" style={{ display: 'grid', gap: 10 }}>
      <h3 style={{ margin: 0 }}>Set up {pack.name}</h3>
      <div><strong>1. Keys</strong> (stored in the vault, never shown again)
        {preview.required_secrets.length === 0 && <div className="text-muted">No secrets needed.</div>}
        {preview.required_secrets.map(s => (
          <label key={s.name} style={{ display: 'block' }}>{s.name}{' '}
            <input type="password" aria-label={`Secret ${s.name}`} data-testid={`wizard-secret-${s.name}`}
                   value={secrets[s.name] ?? ''} onChange={e => setSecrets({ ...secrets, [s.name]: e.target.value })} />
          </label>
        ))}
      </div>
      <div><strong>2. Connections</strong>
        {preview.required_connections.length === 0 && <div className="text-muted">No connections needed.</div>}
        {preview.required_connections.map(c => (
          <label key={c.provider} style={{ display: 'block' }}>{c.provider} ({c.scopes.join(', ')}){' '}
            <select data-testid={`wizard-conn-${c.provider}`} value={conns[c.provider] ?? ''}
                    onChange={e => setConns({ ...conns, [c.provider]: e.target.value })}>
              <option value="">— connect later in Settings › Connections —</option>
              {c.available.map(a => <option key={a.id} value={a.id}>{a.label || a.id}</option>)}
            </select>
          </label>
        ))}
      </div>
      <div><strong>3. Models</strong> (only models that fit the node's needs; secret data → local models only)
        {(opts.data ?? []).map(o => {
          const key = `${o.flow}.${o.node}`
          return (
            <label key={key} style={{ display: 'block' }}>
              {key} {o.capabilities.length ? `(${o.capabilities.join(', ')})` : ''}{' '}
              <select data-testid={`wizard-model-${key}`} value={models[key] ?? o.current ?? ''}
                      onChange={e => setModels({ ...models, [key]: e.target.value })}>
                <option value="">— default routing —</option>
                {o.models.map(m => (
                  <option key={m.id} value={m.id} disabled={!m.allowed} title={m.reason ?? ''}>
                    {m.display_name}{m.allowed ? '' : ` — ${m.reason}`}
                  </option>
                ))}
              </select>
            </label>
          )
        })}
      </div>
      <div>
        <button className="btn btn-primary" data-testid="wizard-save" disabled={save.isPending}
                onClick={() => save.mutate()}>
          Save and run the pack's tests
        </button>
        {err && <span className="text-danger" data-testid="wizard-error"> {err}</span>}
      </div>
      {result && (
        <div data-testid="wizard-tests" data-passed={String(result.passed)}>
          Tests (test mode, MOCK sinks): {result.passed === null
            ? 'no tests in this pack' : result.passed ? 'all passed' : 'some failed'}
          {Object.entries(result.flows ?? {}).map(([fid, r]) => (
            <div key={fid}><code>{fid}</code>: {Object.entries(r.counts).map(([k, v]) => `${k} ${v}`).join(', ')}</div>
          ))}
          <div className="text-muted">The flows stay drafts: publishing goes through the normal publish gate.</div>
          <button className="btn btn-secondary btn-sm" data-testid="wizard-done" onClick={onDone}>Done</button>
        </div>
      )}
    </div>
  )
}

export default function Packs() {
  const { can } = useAuth()
  const qc = useQueryClient()
  const isAdmin = can('admin')
  const [upload, setUpload] = useState<ArrayBuffer | null>(null)
  const [officialId, setOfficialId] = useState<string | null>(null)
  const [preview, setPreview] = useState<PackPreview | null>(null)
  const [report, setReport] = useState<SkillReport | null>(null)
  const [confirm, setConfirm] = useState(false)
  const [kbConf, setKbConf] = useState('internal')
  const [reapprove, setReapprove] = useState<string[]>([])
  const [installed, setInstalled] = useState<InstalledPack | null>(null)
  const [msg, setMsg] = useState('')
  const [uninstall, setUninstall] = useState<{ id: string; pv: UninstallPreview } | null>(null)
  const [trustPub, setTrustPub] = useState('')
  const [trustKey, setTrustKey] = useState('')
  const packs = useQuery({ queryKey: ['packs'], queryFn: listPacks })
  const official = useQuery({ queryKey: ['packs-official'], queryFn: listOfficialPacks })
  const policy = useQuery({ queryKey: ['pack-policy'], queryFn: listPolicy })
  const trust = useQuery({ queryKey: ['pack-trust'], queryFn: listTrust })
  const refresh = () => {
    qc.invalidateQueries({ queryKey: ['packs'] })
    qc.invalidateQueries({ queryKey: ['packs-official'] })
    qc.invalidateQueries({ queryKey: ['pack-policy'] })
  }
  const unverified = preview ? preview.signature.state !== 'trusted' : false
  const pending = useMemo(() => (policy.data ?? []).filter(e => e.state === 'pending'), [policy.data])

  const readFile = async (f: File | undefined, skill: boolean) => {
    setMsg(''); setOfficialId(null); setPreview(null); setReport(null); setInstalled(null); setConfirm(false); setReapprove([])
    if (!f) return
    const buf = await f.arrayBuffer()
    try {
      if (skill) {
        const r = await importSkill(buf)
        setUpload(b64ToBuffer(r.pack_base64)); setPreview(r.preview); setReport(r.report)
      } else {
        setUpload(buf); setPreview(await previewPack(buf))
      }
    } catch (e) { setMsg(detail(e)) }
  }
  const openOfficialPreview = async (id: string) => {
    setMsg(''); setUpload(null); setOfficialId(id); setPreview(null); setReport(null); setInstalled(null)
    setConfirm(false); setReapprove([])
    try {
      setPreview(await previewOfficialPack(id))
    } catch (e) { setMsg(detail(e)) }
  }
  const startOfficialInstall = async (p: OfficialPack) => {
    setMsg(''); setUpload(null); setOfficialId(p.id); setReport(null); setInstalled(null); setConfirm(false); setReapprove([])
    try {
      const pv = await previewOfficialPack(p.id)
      setPreview(pv)
      if (pv.signature.state === 'trusted' && !pv.installed && pv.kb_docs.length === 0) {
        const rec = await installOfficialPack(p.id, { confirm: false, kbConfidentiality: kbConf })
        setInstalled(rec)
        setMsg('Installed as drafts.')
        refresh()
      }
    } catch (e) { setMsg(detail(e)) }
  }
  const install = useMutation({
    mutationFn: () => {
      if (preview?.installed) {
        return upgradePack(preview.manifest.id, upload!, { confirm, reapprove })
      }
      if (officialId) {
        return installOfficialPack(officialId, { confirm, kbConfidentiality: kbConf })
      }
      return installPack(upload!, { confirm, kbConfidentiality: kbConf })
    },
    onSuccess: p => {
      setInstalled(p)
      setMsg(preview?.installed ? `Upgraded to ${p.version}.` : 'Installed as drafts.')
      refresh()
    },
    onError: e => setMsg(detail(e)),
  })
  const decide = useMutation({
    mutationFn: (a: { id: string; ok: boolean }) => decidePolicy(a.id, a.ok), onSuccess: refresh,
    onError: e => setMsg(detail(e)),
  })
  const doUninstall = useMutation({
    mutationFn: (id: string) => uninstallPack(id),
    onSuccess: () => { setUninstall(null); setMsg('Uninstalled.'); refresh() },
    onError: e => setMsg(detail(e)),
  })
  const trustAdd = useMutation({
    mutationFn: () => addTrust(trustPub, trustKey),
    onSuccess: () => { setTrustKey(''); setTrustPub(''); qc.invalidateQueries({ queryKey: ['pack-trust'] }) },
    onError: e => setMsg(detail(e)),
  })
  const trustDel = useMutation({
    mutationFn: (fp: string) => removeTrust(fp), onSuccess: () => qc.invalidateQueries({ queryKey: ['pack-trust'] }),
  })
  const widening = preview?.upgrade?.widening ?? []

  return (
    <div className="page" data-testid="packs-page" style={{ display: 'grid', gap: 16 }}>
      <h2><Package size={18} /> Packs</h2>
      <ThreatTicker />
      <div className="card" data-testid="official-packs" style={{ display: 'grid', gap: 10 }}>
        <h3 style={{ margin: 0 }}>Official</h3>
        <div className="text-muted" style={{ fontSize: 12 }}>
          Bundled workflows inspected by the same 5.3 preview and install gate (drafts only; proposals stay pending until an admin approves).
        </div>
        {(official.data ?? []).length === 0 ? <div className="text-muted">No bundled official packs found.</div> : (
          <div style={{ display: 'grid', gap: 10, gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))' }}>
            {(official.data ?? []).map(p => (
              <div key={p.id} className="card" data-testid="official-pack-card" data-pack={p.id}
                   style={{ display: 'grid', gap: 6, margin: 0 }}>
                <div>
                  <strong>{p.name}</strong> <code>{p.version}</code>
                </div>
                <div style={{ fontSize: 13 }}>{p.description}</div>
                <div className="text-muted" style={{ fontSize: 12 }}>
                  Connections: {p.required_connections.length
                    ? p.required_connections.map(c => `${c.provider} (${c.scopes.join(', ') || 'default'})`).join(', ')
                    : 'none'}
                </div>
                <div><SignatureBadge s={p.signature} testid="official-pack-signature" /></div>
                <div style={{ display: 'flex', gap: 6, marginTop: 4 }}>
                  <button className="btn btn-secondary btn-sm" data-testid={`official-preview-${p.id}`}
                          onClick={() => openOfficialPreview(p.id)}>Preview</button>
                  <button className="btn btn-primary btn-sm" data-testid={`official-install-${p.id}`}
                          disabled={p.installed !== null || !can('build')}
                          onClick={() => startOfficialInstall(p)}>
                    {p.installed ? `Installed (${p.installed})` : 'Install'}
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
      <div className="card" style={{ display: 'grid', gap: 8 }}>
        <label><Upload size={14} /> Upload a pack (.agentpack){' '}
          <input type="file" accept=".agentpack,.zip" data-testid="pack-file-input"
                 onChange={e => readFile(e.target.files?.[0], false)} /></label>
        <label><Upload size={14} /> Import an Agent Skill (zipped folder with SKILL.md){' '}
          <input type="file" accept=".zip" data-testid="skill-file-input"
                 onChange={e => readFile(e.target.files?.[0], true)} /></label>
        <div className="text-muted" style={{ fontSize: 12 }}>Nothing is fetched from URLs and nothing in an upload is
          executed.</div>
        {msg && <div data-testid="packs-msg">{msg}</div>}
      </div>

      {preview && <PreviewView pv={preview} report={report} />}

      {preview && !installed && preview.signature.state !== 'invalid' && (
        <div className="card" data-testid="pack-install" style={{ display: 'grid', gap: 8 }}>
          {preview.upgrade && (
            <div data-testid="pack-upgrade">
              Upgrade {preview.upgrade.from} → {preview.upgrade.to}.{' '}
              {widening.length === 0 ? 'Nothing widens permissions.' : 'These items widen permissions and need re-approval:'}
              {widening.map(k => (
                <label key={k} style={{ display: 'block' }}>
                  <input type="checkbox" checked={reapprove.includes(k)}
                         onChange={e => setReapprove(e.target.checked ? [...reapprove, k] : reapprove.filter(x => x !== k))} />
                  {' '}<code>{k}</code>
                </label>
              ))}
            </div>
          )}
          {!preview.upgrade && preview.kb_docs.length > 0 && (
            <label>Knowledge base confidentiality{' '}
              <select data-testid="pack-kb-conf" value={kbConf} onChange={e => setKbConf(e.target.value)}>
                {['public', 'internal', 'confidential', 'secret'].map(c => <option key={c}>{c}</option>)}
              </select>
            </label>
          )}
          {unverified && (
            <label data-testid="pack-confirm">
              <input type="checkbox" checked={confirm} onChange={e => setConfirm(e.target.checked)} disabled={!isAdmin} />
              {' '}This pack is <strong>{preview.signature.label}</strong>. I reviewed it and want to install it anyway
              {!isAdmin && ' (only an admin can)'}
            </label>
          )}
          <button className="btn btn-primary" data-testid="pack-install-btn"
                  disabled={install.isPending || (unverified && !confirm) || widening.some(k => !reapprove.includes(k))}
                  onClick={() => install.mutate()}>
            {preview.upgrade ? 'Upgrade' : 'Install as drafts'}
          </button>
        </div>
      )}

      {installed && preview && (
        <Wizard pack={installed} preview={preview}
                onDone={() => { setInstalled(null); setPreview(null); setReport(null) }} />
      )}

      <div className="card">
        <h3 style={{ marginTop: 0 }}>Installed packs</h3>
        {(packs.data ?? []).length === 0 ? <EmptyState testid="packs-empty" title="No packs installed">
          Pick an official pack above and click Preview: you see every sink and destination before anything is installed.
        </EmptyState> : (
          <table className="table" data-testid="packs-installed">
            <thead><tr><th>Pack</th><th>Version</th><th>Signature</th><th>Flows</th><th>Proposals</th><th /></tr></thead>
            <tbody>
              {(packs.data ?? []).map(p => (
                <tr key={p.id} data-testid="pack-row" data-pack={p.id}>
                  <td>{p.name} <code>{p.id}</code></td><td>{p.version}</td><td>{p.signature.label}</td>
                  <td>{p.flows.join(', ')}</td>
                  <td>{p.proposals ? `${p.proposals.pending} pending, ${p.proposals.approved} approved` : ''}</td>
                  <td>
                    <button className="btn btn-secondary btn-sm" data-testid="pack-uninstall"
                            onClick={async () => setUninstall({ id: p.id, pv: await uninstallPreview(p.id) })}>
                      <Trash2 size={12} /> Uninstall…
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        {uninstall && (
          <div data-testid="pack-uninstall-preview" style={{ marginTop: 8 }}>
            Uninstalling <code>{uninstall.id}</code>: {uninstall.pv.flows.map(f => `${f.id} (${f.action})`).join(', ')};{' '}
            {uninstall.pv.policy.map(p => `${p.kind} ${p.value}: ${p.action}`).join(', ') || 'no policy entries'}.
            {' '}Run history stays.{' '}
            <button className="btn btn-danger btn-sm" data-testid="pack-uninstall-confirm"
                    onClick={() => doUninstall.mutate(uninstall.id)}>Uninstall</button>{' '}
            <button className="btn btn-secondary btn-sm" onClick={() => setUninstall(null)}>Cancel</button>
          </div>
        )}
      </div>

      <div className="card" data-testid="pack-approvals">
        <h3 style={{ marginTop: 0 }}>Policy proposals waiting for an admin</h3>
        {pending.length === 0 ? <div className="text-muted">None.</div> : (
          <table className="table">
            <tbody>
              {pending.map(e => (
                <tr key={e.id} data-testid="pack-proposal" data-proposal={e.id}>
                  <td><code>{e.pack_id}</code></td><td>{e.kind}{e.list ? `[${e.list}]` : ''}</td>
                  <td><code>{e.value}</code></td><td>{e.reason}</td>
                  <td>{isAdmin ? (
                    <>
                      <button className="btn btn-primary btn-sm" data-testid="proposal-approve"
                              onClick={() => decide.mutate({ id: e.id, ok: true })}>Approve</button>{' '}
                      <button className="btn btn-secondary btn-sm" data-testid="proposal-reject"
                              onClick={() => decide.mutate({ id: e.id, ok: false })}>Reject</button>
                    </>
                  ) : 'admin only'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      <div className="card" data-testid="pack-trust">
        <h3 style={{ marginTop: 0 }}>Trusted publisher keys</h3>
        <table className="table">
          <tbody>
            {(trust.data ?? []).map(k => (
              <tr key={k.id} data-active={String(k.active)}>
                <td>{k.publisher}</td><td><code>{k.id}</code></td><td>{k.active ? 'trusted' : 'removed'}</td>
                <td>{isAdmin && k.active && (
                  <button className="btn btn-secondary btn-sm" onClick={() => trustDel.mutate(k.id)}>Remove</button>
                )}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {isAdmin && (
          <div style={{ display: 'flex', gap: 6 }}>
            <input placeholder="Publisher" aria-label="Publisher" value={trustPub} onChange={e => setTrustPub(e.target.value)} />
            <input placeholder="Public key (base64, from pack_signing_key.pub)" aria-label="Public key" value={trustKey}
                   onChange={e => setTrustKey(e.target.value)} style={{ flex: 1 }} />
            <button className="btn btn-primary btn-sm" disabled={!trustPub || !trustKey}
                    onClick={() => trustAdd.mutate()}>Add</button>
          </div>
        )}
      </div>
    </div>
  )
}
