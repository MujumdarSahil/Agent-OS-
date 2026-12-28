// src/api/preferences.ts - UI themes: the signed-in user's own theme and effects level (GET/PUT /api/v2/me/preferences)
import { api } from './client'

export type EffectsSetting = 'full' | 'subtle' | 'off'
export interface ThemeInfo { id: string; name: string; description: string }
export interface Preferences {
  theme: string
  effects: EffectsSetting
  persisted?: boolean // false for the legacy local token (no user account to save it for)
  themes?: ThemeInfo[] // what this server offers (the one theme list lives there)
}

export const getPreferences = () => api.get<Preferences>('/v2/me/preferences').then(r => r.data)
export const savePreferences = (p: { theme?: string; effects?: EffectsSetting }) =>
  api.put<Preferences>('/v2/me/preferences', p).then(r => r.data)
