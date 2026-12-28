// src/theme/ThemeContext.ts - the current look and how to change it (provided by ThemeProvider inside the app shell).
import { createContext, useContext } from 'react'
import type { EffectsSetting, ThemeInfo } from '../api/preferences'
import { DEFAULT_LOOK, type Look } from './theme'

export interface ThemeValue {
  look: Look
  level: EffectsSetting // the effects really shown (reduced motion and calm pages included)
  themes: ThemeInfo[]
  saveError: string | null
  choose: (change: Partial<Look>) => void
}

export const ThemeCtx = createContext<ThemeValue>({
  look: DEFAULT_LOOK, level: 'off', themes: [], saveError: null, choose: () => undefined,
})

export const useTheme = () => useContext(ThemeCtx)
