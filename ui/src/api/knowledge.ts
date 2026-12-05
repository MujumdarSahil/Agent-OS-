// src/api/knowledge.ts — 4.5 knowledge bases (/api/v2/knowledge). Every change is audited on the server.
// Search results are UNTRUSTED document text: the UI shows them as plain text only.

import { api } from './client'

export type Level = 'public' | 'internal' | 'confidential' | 'secret'
export type SearchMode = 'keyword' | 'semantic' | 'hybrid'
export const LEVELS: Level[] = ['public', 'internal', 'confidential', 'secret']
export const ADMIN_LEVELS: Level[] = ['confidential', 'secret']

export interface DocFlag { signal: string; reason: string; chunks: number[] }

export interface KBDocument {
  id: string
  kb_id: string
  filename: string
  type: string
  size: number
  sha256: string
  uploaded_by: string | null
  uploaded_at: number
  status: 'processing' | 'ready' | 'flagged' | 'failed'
  chunk_count: number
  pages: number | null
  flags: DocFlag[]
  quarantined: boolean
  quarantined_by: string | null
  quarantine_reason: string | null
  error: string | null
  embedded_with: string | null
  embedding_error: string | null
}

export interface KnowledgeBase {
  id: string
  name: string
  description: string
  confidentiality: Level
  allowed_flows: string[]
  created_by: string | null
  created_at: number
  search_mode: SearchMode
  embedding_provider: string | null
  max_documents: number
  document_count: number
  chunk_count: number
  flagged_count: number
  quarantined_count: number
  failed_count: number
  documents?: KBDocument[]
}

export interface SearchResult {
  text: string
  doc: string
  page: number | null
  score: number
  doc_id: string
  chunk_id: string
  flags: string[]
  doc_flags: string[]
}

export interface SearchResponse {
  results: SearchResult[]
  mode_used: SearchMode
  fallback_reason: string | null
  label: { integrity: string; confidentiality: string; sources: string[] }
}

export interface EmbeddingProvider {
  name: string
  display_name: string
  type: string
  model: string
  local_type: boolean
  base_url: string | null
  allowed_for_level: boolean | null
}

const K = '/v2/knowledge'

export const listKBs = () => api.get<KnowledgeBase[]>(K).then(r => r.data)
export const getKB = (id: string) => api.get<KnowledgeBase>(`${K}/${id}`).then(r => r.data)
export const createKB = (b: { name: string; description?: string; confidentiality?: Level; allowed_flows?: string[] }) =>
  api.post<KnowledgeBase>(K, b).then(r => r.data)
export const updateKB = (id: string, b: Partial<Pick<KnowledgeBase, 'name' | 'description' | 'confidentiality' | 'allowed_flows'>>) =>
  api.put<KnowledgeBase>(`${K}/${id}`, b).then(r => r.data)
export const setEmbedding = (id: string, b: { search_mode: SearchMode; embedding_provider: string | null }) =>
  api.put<KnowledgeBase>(`${K}/${id}/embedding`, b).then(r => r.data)
export const deleteKB = (id: string) => api.delete(`${K}/${id}`).then(r => r.data)
export const deleteDocument = (kb: string, doc: string) => api.delete(`${K}/${kb}/documents/${doc}`).then(r => r.data)
export const quarantineDocument = (kb: string, doc: string, quarantined: boolean, reason = '') =>
  api.post<KBDocument>(`${K}/${kb}/documents/${doc}/quarantine`, { quarantined, reason }).then(r => r.data)
export const searchKB = (kb: string, query: string, top_k = 5) =>
  api.post<SearchResponse>(`${K}/${kb}/search`, { query, top_k }).then(r => r.data)
export const embeddingProviders = (level?: Level) =>
  api.get<{ providers: EmbeddingProvider[]; mock_mode: boolean }>(`${K}/embedding-providers`, { params: level ? { level } : {} })
    .then(r => r.data)

/** Raw file body (no multipart); progress 0..1 through onProgress. */
export const uploadDocument = (kb: string, file: File, onProgress?: (p: number) => void) =>
  api.post<KBDocument>(`${K}/${kb}/documents`, file, {
    params: { filename: file.name },
    headers: { 'Content-Type': 'application/octet-stream' },
    onUploadProgress: e => { if (onProgress && e.total) onProgress(e.loaded / e.total) },
    timeout: 120_000,
  }).then(r => r.data)

export const SIGNAL_LABEL: Record<string, string> = {
  instruction: 'instruction-like text',
  hidden_text: 'hidden text',
  exfil_pattern: 'exfiltration pattern',
  lookalike: 'look-alike address',
}
