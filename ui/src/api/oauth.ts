// src/api/oauth.ts — 5.1 OAuth provider apps and connections (/api/v2/oauth/*). The client secret is write-only
// (responses say client_secret_set); no token, code or secret is ever sent to the browser.

import { api } from './client'

export type Purpose = 'send' | 'read' | 'send+read' | 'api'
export type ConnStatus = 'active' | 'insufficient_scopes' | 'needs_reauth' | 'revoked'

export interface OAuthApp {
  id: string
  provider: 'google' | 'slack' | 'microsoft' | 'github' | 'generic'
  display_name: string
  client_id: string
  client_secret_set: boolean
  tenant: string | null
  github_scope: 'public_repo' | 'repo'
  created_by: string
}

export interface OAuthConnection {
  id: string
  app_id: string
  provider: OAuthApp['provider']
  name: string
  purpose: Purpose
  account: string
  requested_scopes: string[]
  granted_scopes: string[]
  status: ConnStatus
  status_reason: string
  confidentiality: 'public' | 'internal' | 'confidential' | 'secret'
  created_by: string
  shared_with: string[]
  created_at: number
  last_used_at: number | null
  expires_at: number | null
  usable: boolean
}

export interface ProviderInfo {
  name: string
  title: string
  purposes: Record<string, { request?: string[]; required?: string[] }>
  needs_tenant?: boolean
}

export const getProviders = () =>
  api.get<{ redirect_uri: string; providers: ProviderInfo[] }>('/v2/oauth/providers').then(r => r.data)
export const listApps = () => api.get<{ apps: OAuthApp[] }>('/v2/oauth/apps').then(r => r.data.apps)
export const createApp = (body: Record<string, unknown>) => api.post<OAuthApp>('/v2/oauth/apps', body).then(r => r.data)
export const deleteApp = (id: string) => api.delete(`/v2/oauth/apps/${encodeURIComponent(id)}`).then(r => r.data)
export const listConnections = () =>
  api.get<{ connections: OAuthConnection[] }>('/v2/oauth/connections').then(r => r.data.connections)
export const startConnection = (body: { app_id: string; purpose: Purpose; name: string; confidentiality: string }) =>
  api.post<{ authorize_url: string; connection_id: string }>('/v2/oauth/connections/start', body).then(r => r.data)
export const reauthorize = (id: string) =>
  api.post<{ authorize_url: string; connection_id: string }>(`/v2/oauth/connections/${id}/reauthorize`).then(r => r.data)
export const disconnect = (id: string) =>
  api.post<{ revoked_at_provider: boolean | null; tokens_deleted: boolean }>(`/v2/oauth/connections/${id}/disconnect`)
    .then(r => r.data)
export const shareConnection = (id: string, users: string[]) =>
  api.put<OAuthConnection>(`/v2/oauth/connections/${id}/sharing`, { users }).then(r => r.data)

export const CALLBACK_RESULTS: Record<string, string> = {
  connected: 'Connected.',
  insufficient_scopes: 'Connected, but some permissions were not granted: the connection cannot be used. Re-authorize and grant all requested permissions.',
  state_wrong_session: 'Refused: the authorization was started in a different browser session.',
  state_unknown: 'Refused: unknown or already used authorization. Start again.',
  state_expired: 'Refused: the authorization expired (10 minutes). Start again.',
  provider_denied: 'The provider refused the authorization.',
  exchange_failed: 'The token exchange failed. Check the provider app (client id, secret, redirect URI).',
  provider_unreachable: 'The provider could not be reached (offline mode or network).',
}
