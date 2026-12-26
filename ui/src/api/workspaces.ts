// src/api/workspaces.ts — 6.5 workspaces: my workspaces + explicit switch, members of the current workspace (its
// admins, by exact username or email), and the super-admin's instance view. The server enforces every permission.

import { api } from './client'
import type { Role } from './auth'

export interface MyWorkspace {
  id: string
  name: string
  role: Role
  current: boolean
}

export interface Member {
  user_id: string
  username: string
  display_name: string
  role: Role
  disabled: boolean
  added_at: string | null
}

export interface InstanceWorkspace {
  id: string
  name: string
  status: 'active' | 'archived'
  created_at: string | null
  created_by: string | null
  members: number
}

export const listMyWorkspaces = () =>
  api.get<{ workspaces: MyWorkspace[]; current: string | null; bound_by: string }>('/v2/workspaces').then(r => r.data)
export const switchWorkspace = (workspaceId: string) =>
  api.post<{ current: string; role: Role }>('/v2/auth/workspace', { workspace_id: workspaceId }).then(r => r.data)

export const listMembers = () =>
  api.get<{ workspace_id: string; members: Member[] }>('/v2/workspace/members').then(r => r.data)
export const setMember = (user: string, role: Role) =>
  api.put('/v2/workspace/members', { user, role }).then(r => r.data)
export const removeMember = (userId: string) => api.delete(`/v2/workspace/members/${userId}`).then(r => r.data)

export const listInstanceWorkspaces = () =>
  api.get<{ workspaces: InstanceWorkspace[] }>('/v2/super/workspaces').then(r => r.data)
export const createWorkspace = (id: string, name: string, admin?: string) =>
  api.post<InstanceWorkspace>('/v2/super/workspaces', { id, name, admin: admin || null }).then(r => r.data)
export const setWorkspaceStatus = (id: string, status: 'active' | 'archived') =>
  api.put(`/v2/super/workspaces/${id}/status`, { status }).then(r => r.data)
export const bootstrapMember = (id: string, user: string, role: Role) =>
  api.put(`/v2/super/workspaces/${id}/members`, { user, role }).then(r => r.data)
