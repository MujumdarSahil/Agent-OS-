// src/pages/DataMap.tsx — 6.3: Govern > Data map (per-flow and org-wide, exportable JSON/CSV)

import ThreatTicker from '../theme/ThreatTicker'
import SafetyIcon from '../components/SafetyIcon'
import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Download, RefreshCw } from 'lucide-react'
import { exportDataMap, getDataMap } from '../api/compliance'
import EmptyState from '../components/EmptyState'

function downloadText(content: string, filename: string, mime: string) {
  const url = URL.createObjectURL(new Blob([content], { type: mime }))
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  a.click()
  URL.revokeObjectURL(url)
}

export default function DataMap() {
  const [selectedFlow, setSelectedFlow] = useState<string>('')
  const [exportErr, setExportErr] = useState<string | null>(null)

  const orgQ = useQuery({
    queryKey: ['compliance-data-map-all'],
    queryFn: () => getDataMap(),
  })

  const filteredQ = useQuery({
    queryKey: ['compliance-data-map', selectedFlow],
    queryFn: () => getDataMap(selectedFlow || undefined),
  })

  const data = filteredQ.data
  const allFlows = orgQ.data?.flows ?? []
  const entries = data?.entries ?? []

  const handleExport = async (fmt: 'json' | 'csv') => {
    setExportErr(null)
    try {
      const content = await exportDataMap(fmt, selectedFlow || undefined)
      const suffix = selectedFlow ? `-${selectedFlow}` : ''
      downloadText(
        content,
        `agentos-data-map${suffix}.${fmt}`,
        fmt === 'csv' ? 'text/csv;charset=utf-8' : 'application/json;charset=utf-8',
      )
    } catch (err: unknown) {
      setExportErr(err instanceof Error ? err.message : 'Export failed')
    }
  }

  return (
    <div data-testid="data-map-page">
      <div className="page-header" style={{ display: 'flex', alignItems: 'center', gap: 12, flexWrap: 'wrap' }}>
        <div>
          <h2>Data map</h2>
          <p>Published flow lineage: data labels and PII types, destinations, models, and approval gates.</p>
        </div>
        <div className="ml-auto flex items-center gap-2" style={{ flexWrap: 'wrap' }}>
          <select
            className="form-select"
            aria-label="Filter by published flow"
            data-testid="datamap-flow-filter"
            value={selectedFlow}
            onChange={e => setSelectedFlow(e.target.value)}
            style={{ width: 220 }}
          >
            <option value="">All published flows (org-wide)</option>
            {allFlows.map(f => (
              <option key={f.flow_id} value={f.flow_id}>
                {f.flow_name || f.flow_id} (v{f.version})
              </option>
            ))}
          </select>
          <button
            className="btn btn-ghost btn-sm"
            data-testid="datamap-refresh"
            onClick={() => { orgQ.refetch(); filteredQ.refetch() }}
          >
            <RefreshCw size={13} /> Refresh
          </button>
          <button
            className="btn btn-secondary btn-sm"
            data-testid="datamap-export-json"
            onClick={() => void handleExport('json')}
          >
            <Download size={13} /> Export JSON
          </button>
          <button
            className="btn btn-secondary btn-sm"
            data-testid="datamap-export-csv"
            onClick={() => void handleExport('csv')}
          >
            <Download size={13} /> Export CSV
          </button>
        </div>
      </div>
      <ThreatTicker />

      {exportErr && (
        <div className="card mb-3" style={{ color: 'var(--accent-red)', fontSize: 13 }} role="alert">
          {exportErr}
        </div>
      )}

      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))', gap: 12, marginBottom: 16 }}>
        <div className="card" style={{ padding: 14 }}>
          <div className="text-muted" style={{ fontSize: 12 }}>Published flows mapped</div>
          <div data-testid="datamap-flow-count" style={{ fontSize: 22, fontWeight: 700 }}>{data?.flow_count ?? 0}</div>
        </div>
        <div className="card" style={{ padding: 14 }}>
          <div className="text-muted" style={{ fontSize: 12 }}>Destination mappings</div>
          <div data-testid="datamap-entry-count" style={{ fontSize: 22, fontWeight: 700 }}>{data?.entry_count ?? 0}</div>
        </div>
        <div className="card" style={{ padding: 14 }}>
          <div className="text-muted" style={{ fontSize: 12 }}>Approval-gated sinks</div>
          <div style={{ fontSize: 22, fontWeight: 700 }}>{entries.filter(e => e.approval_required).length}</div>
        </div>
      </div>

      <div className="card" style={{ padding: 0, overflowX: 'auto' }}>
        {filteredQ.isLoading ? (
          <div className="text-muted" style={{ padding: 16 }}>Loading data map…</div>
        ) : entries.length === 0 ? (
          <div style={{ padding: 16 }}>
            <EmptyState
              testid="datamap-empty"
              title="No published flow destinations mapped"
              action={{ label: 'Go to Flows', to: '/flows' }}
            >
              Publish a flow with an external send, write, or destructive step to see its data lineage here.
            </EmptyState>
          </div>
        ) : (
          <table className="table" style={{ width: '100%', fontSize: 13 }} data-testid="datamap-table">
            <thead>
              <tr>
                <th>Flow</th>
                <th>Sources &amp; Labels</th>
                <th>PII types</th>
                <th>Destination</th>
                <th>Models</th>
                <th>Approval / Declassification</th>
              </tr>
            </thead>
            <tbody>
              {entries.map((e, i) => (
                <tr key={`${e.flow_id}-${e.sink_node_id}-${e.sink_type}-${i}`} data-testid="datamap-row">
                  <td>
                    <div style={{ fontWeight: 600 }}>{e.flow_name || e.flow_id}</div>
                    <div className="text-muted" style={{ fontSize: 12 }}>
                      <code>{e.flow_id}</code> · v{e.version} · {e.environment}
                    </div>
                  </td>
                  <td>
                    <div>
                      <span className="badge badge-default" data-safety={e.label_integrity === 'trusted' ? 'trusted' : 'untrusted'}>
                        <SafetyIcon kind={e.label_integrity === 'trusted' ? 'trusted' : 'untrusted'} />{e.label_integrity}
                      </span>{' '}
                      <span className="badge badge-default">{e.label_confidentiality}</span>
                    </div>
                    <div className="text-muted" style={{ fontSize: 12, marginTop: 4 }}>
                      {e.data_sources.join(', ') || 'flow input'}
                    </div>
                  </td>
                  <td>
                    {e.pii_types.length > 0 ? (
                      e.pii_types.join(', ')
                    ) : (
                      <span className="text-muted" title={e.pii_note ?? ''}>None tagged (2.0 labels)</span>
                    )}
                  </td>
                  <td>
                    <div style={{ fontWeight: 600 }}>{e.destination}</div>
                    <div className="text-muted" style={{ fontSize: 12 }}>
                      <code>{e.sink_node_id}</code> ({e.sink_type} · {e.side_effect})
                    </div>
                  </td>
                  <td>
                    {e.models.length > 0
                      ? e.models.map(m => `${m.node_id}: ${m.model}`).join(', ')
                      : <span className="text-muted">None (direct)</span>}
                  </td>
                  <td>
                    {e.approval_required ? (
                      <span style={{ color: 'var(--accent-teal)' }}>
                        Approval: {e.approvals.map(a => a.node_id).join(', ')}
                      </span>
                    ) : (
                      <span className="text-muted">No approval gate</span>
                    )}
                    {e.declassifiers.length > 0 && (
                      <div className="text-muted" style={{ fontSize: 12 }}>
                        Declassifiers: {e.declassifiers.map(d => `${d.node_id} (${d.node_type})`).join(', ')}
                      </div>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  )
}
