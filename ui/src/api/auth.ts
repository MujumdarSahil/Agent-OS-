// src/api/auth.ts — 3.4 access: setup, login, me, own password and API tokens, users (admin), legacy token (admin).
// The server enforces every permission; the UI only hides or disables what the caller cannot do.

import { api } from './client'

export type Role = 'viewer' | 'approver' | 'builder' | 'admin'
// 6.5: instance_admin = admin of workspace "default" (users, SSO, legacy token, sandbox, system settings);
// super_admin = the instance's workspaces (browser session of a flagged user only)
export type Capability = 'self' | 'read' | 'review' | 'approve' | 'build' | 'admin' | 'instance_admin' | 'super_admin'
export const ROLES: Role[] = ['viewer', 'approver', 'builder', 'admin']

export interface AuthStatus {
  setup_required: boolean
  version: string
  roles: Record<Role, string>
  // 6.4: which single sign-on buttons to show; password_login 'break_glass' = only break-glass accounts may use it
  sso?: { oidc: boolean; saml: boolean; oidc_label: string; saml_label: string; password_login: 'all' | 'break_glass' }
  signup?: boolean // an admin turned self sign-up on (new accounts wait for approval)
}

/** Admin-set access policy: self sign-up (off by default) and whether admins must use MFA (off by default). */
export interface AccessPolicy {
  allow_signup: boolean
  require_admin_mfa: boolean
  require_admin_mfa_forced: boolean // AGENTOS_REQUIRE_ADMIN_MFA=1 on the server: cannot be turned off here
}

/** 6.4: password accepted but a second factor is needed (enrol = set up TOTP first). The token is not a session. */
export interface MfaChallenge {
  mfa_required: true
  mfa_token: string
  enrol: boolean
}

export interface MfaEnrolment {
  secret: string
  otpauth_uri: string
  digits: number
  period: number
}

export interface MfaStatus {
  enrolled: boolean
  method: 'totp' | null
  recovery_codes_left: number
  required: boolean
}

export interface Me {
  kind: 'session' | 'pat' | 'legacy'
  role: Role
  user_id: string | null
  username: string | null
  display_name: string | null
  token_name: string | null
  capabilities: Capability[]
  csrf_token: string | null
  separation_of_duties: boolean
  workspace_id?: string | null // 6.5: the workspace this session / token acts in (null: no membership)
  super_admin?: boolean
}

export interface User {
  id: string
  username: string
  display_name: string
  role: Role
  disabled: boolean
  pending?: boolean // a sign-up request waiting for an admin (no access until approved)
  break_glass?: boolean // 6.4: may use a password while SSO is on (MFA always)
  sso?: string | null // 6.4: "oidc" | "saml" | "scim" when the account comes from the IdP
  created_at: string | null
  updated_at: string | null
  password_changed_at: string | null
}

export interface ApiToken {
  token_id: string
  user_id: string
  name: string
  prefix: string
  created_at: string
  expires_at: string
  last_used_at: string | null
  revoked_at: string | null
  active: boolean
}

export interface LegacyTokenStatus {
  enabled: boolean
  source: 'env' | 'file'
  path: string | null
  can_rotate: boolean
}

export const getAuthStatus = () => api.get<AuthStatus>('/v2/auth/status').then(r => r.data)
export const getMe = () => api.get<Me>('/v2/auth/me').then(r => r.data)
export const login = (username: string, password: string) =>
  api.post<{ user: User; me: Me } | MfaChallenge>('/v2/auth/login', { username, password }).then(r => r.data)
export const isMfaChallenge = (r: unknown): r is MfaChallenge =>
  typeof r === 'object' && r !== null && (r as MfaChallenge).mfa_required === true

// 6.4 MFA during login (the pending token from login; never stored by the page)
export const mfaVerify = (mfaToken: string, code: string) =>
  api.post<{ user: User; me: Me }>('/v2/auth/mfa/verify', { mfa_token: mfaToken, code }).then(r => r.data)
export const mfaEnrolStart = (mfaToken: string) =>
  api.post<MfaEnrolment>('/v2/auth/mfa/enrol/start', { mfa_token: mfaToken }).then(r => r.data)
export const mfaEnrolConfirm = (mfaToken: string, code: string) =>
  api
    .post<{ user: User; me: Me; recovery_codes: string[] }>('/v2/auth/mfa/enrol/confirm', { mfa_token: mfaToken, code })
    .then(r => r.data)
// 6.4 MFA for the signed-in user (browser session only)
export const getMyMfa = () => api.get<MfaStatus>('/v2/auth/mfa').then(r => r.data)
export const mfaSetup = () => api.post<MfaEnrolment>('/v2/auth/mfa/setup', {}).then(r => r.data)
export const mfaSetupConfirm = (code: string) =>
  api.post<{ recovery_codes: string[] }>('/v2/auth/mfa/setup/confirm', { code }).then(r => r.data)
export const mfaDisable = (code: string) => api.post('/v2/auth/mfa/disable', { code }).then(r => r.data)
export const mfaNewRecoveryCodes = (code: string) =>
  api.post<{ recovery_codes: string[] }>('/v2/auth/mfa/recovery-codes', { code }).then(r => r.data)
export const resetUserMfa = (userId: string) => api.post(`/v2/users/${userId}/mfa/reset`).then(r => r.data)
/** 6.4: full-page navigation to the IdP (the server sets a short-lived binding cookie and redirects). */
export const SSO_OIDC_START = '/api/v2/auth/sso/oidc/start'
export const SSO_SAML_START = '/api/v2/auth/sso/saml/start'
/** First admin: only while no user exists, and only with the local API token (sent once, never stored). */
export const setup = (localToken: string, username: string, displayName: string, password: string) =>
  api
    .post<{ user: User; me: Me }>(
      '/v2/auth/setup',
      { username, display_name: displayName || null, password },
      { headers: { Authorization: `Bearer ${localToken}` } },
    )
    .then(r => r.data)
export const logout = () => api.post('/v2/auth/logout').then(r => r.data)
/** Self sign-up: creates a pending account (no session, no access) that an admin approves and gives a role. */
export const signup = (username: string, displayName: string, password: string) =>
  api
    .post<{ status: 'pending'; username: string; message: string }>('/v2/auth/signup', {
      username, display_name: displayName || null, password,
    })
    .then(r => r.data)
export const changePassword = (currentPassword: string, newPassword: string) =>
  api.post('/v2/auth/password', { current_password: currentPassword, new_password: newPassword }).then(r => r.data)

export const listMyTokens = () => api.get<ApiToken[]>('/v2/auth/tokens').then(r => r.data)
export const createMyToken = (name: string, expiresInDays: number) =>
  api.post<ApiToken & { token: string }>('/v2/auth/tokens', { name, expires_in_days: expiresInDays }).then(r => r.data)
export const revokeMyToken = (tokenId: string) => api.delete<ApiToken>(`/v2/auth/tokens/${tokenId}`).then(r => r.data)

export const listUsers = () => api.get<User[]>('/v2/users').then(r => r.data)
export const createUser = (u: { username: string; display_name?: string; role: Role; password: string }) =>
  api.post<User>('/v2/users', u).then(r => r.data)
export const updateUser = (
  id: string,
  patch: { display_name?: string; role?: Role; disabled?: boolean; break_glass?: boolean },
) =>
  api.put<User>(`/v2/users/${id}`, patch).then(r => r.data)
export const resetPassword = (id: string, newPassword: string) =>
  api.post(`/v2/users/${id}/password`, { new_password: newPassword }).then(r => r.data)

export const approveUser = (id: string, role: Role) =>
  api.post<User>(`/v2/users/${id}/approve`, { role }).then(r => r.data)
export const rejectUser = (id: string) =>
  api.post<{ rejected: boolean; username: string }>(`/v2/users/${id}/reject`).then(r => r.data)
export const getAccessPolicy = () => api.get<AccessPolicy>('/v2/access/policy').then(r => r.data)
export const setAccessPolicy = (patch: Partial<Pick<AccessPolicy, 'allow_signup' | 'require_admin_mfa'>>) =>
  api.put<AccessPolicy>('/v2/access/policy', patch).then(r => r.data)

export const getLegacyToken = () => api.get<LegacyTokenStatus>('/v2/access/legacy-token').then(r => r.data)
export const setLegacyTokenEnabled = (enabled: boolean) =>
  api.put<LegacyTokenStatus>('/v2/access/legacy-token', { enabled }).then(r => r.data)
export const rotateLegacyToken = () =>
  api.post<{ token: string; path: string; note: string }>('/v2/access/legacy-token/rotate').then(r => r.data)

// 6.4 SSO admin config. The client secret is write-only: the API only says whether one is set.
export interface SsoRoleRule { group: string; role: Role }
export interface SsoOidcConfig {
  enabled: boolean
  display_name: string
  issuer: string
  client_id: string
  has_client_secret: boolean
  authorization_endpoint: string
  token_endpoint: string
  jwks_uri: string
  scopes: string[]
  groups_claim: string
  allowed_algs: string[]
}
export interface SsoSamlConfig {
  enabled: boolean
  display_name: string
  idp_entity_id: string
  idp_sso_url: string
  idp_x509_cert: string // the IdP's PUBLIC signing certificate (PEM); private keys are refused by the server
  sp_entity_id: string
  groups_attribute: string
  email_attribute: string
}
export interface SsoConfig {
  oidc: SsoOidcConfig
  saml: SsoSamlConfig
  role_rules: SsoRoleRule[]
  default_role: Role | null
  jit_create: boolean
  link_by_email: boolean
  break_glass_enabled: boolean
  redirect_uri?: string
  saml_acs_url?: string | null
}
export type SsoConfigPatch = Partial<Omit<SsoConfig, 'oidc' | 'saml'>> &
  { oidc?: Partial<SsoOidcConfig>; saml?: Partial<SsoSamlConfig> }

// 6.4 SCIM tokens: the token itself is returned ONCE, by create; lists carry metadata only.
export interface ScimToken {
  id: string; name: string; created_at: string | null; created_by: string | null; last_used_at: string | null
  revoked: boolean
}
export const listScimTokens = () =>
  api.get<{ tokens: ScimToken[]; scim_base_url: string }>('/v2/sso/scim/tokens').then(r => r.data)
export const createScimToken = (name: string) =>
  api.post<ScimToken & { token: string }>('/v2/sso/scim/tokens', { name }).then(r => r.data)
export const revokeScimToken = (id: string) =>
  api.delete<ScimToken>(`/v2/sso/scim/tokens/${encodeURIComponent(id)}`).then(r => r.data)
export const getSsoConfig = () => api.get<SsoConfig>('/v2/sso/config').then(r => r.data)
export const putSsoConfig = (patch: SsoConfigPatch) => api.put<SsoConfig>('/v2/sso/config', patch).then(r => r.data)
export const putOidcClientSecret = (clientSecret: string) =>
  api.put<{ ok: boolean; has_client_secret: boolean }>('/v2/sso/oidc/client-secret', { client_secret: clientSecret })
    .then(r => r.data)

export const ROLE_LABEL: Record<Role, string> = {
  viewer: 'Viewer',
  approver: 'Approver',
  builder: 'Builder',
  admin: 'Admin',
}
