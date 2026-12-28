// src/theme/theme.ts - which theme is on, kept on <html> as data-theme and data-effects.
// localStorage holds only the last theme and effects level of this browser, so main.tsx can set the theme before
// React renders. The server value (per user) wins as soon as it is loaded.

import type { EffectsSetting } from '../api/preferences'

export interface Look { theme: string; effects: EffectsSetting }

export const DEFAULT_LOOK: Look = { theme: 'classic', effects: 'full' }
const KEY = 'agentos.look'
const EFFECTS: EffectsSetting[] = ['full', 'subtle', 'off']

/** The themes that have motion and screen effects. The others are colours only. */
const WITH_EFFECTS = new Set(['redops'])

/** Anything that is not a plain theme id and a known level falls back to the default. */
export function parseLook(v: unknown): Look {
  const o = (v && typeof v === 'object' ? v : {}) as Partial<Look>
  return {
    theme: typeof o.theme === 'string' && /^[a-z][a-z0-9-]{0,31}$/.test(o.theme) ? o.theme : DEFAULT_LOOK.theme,
    effects: EFFECTS.includes(o.effects as EffectsSetting) ? (o.effects as EffectsSetting) : DEFAULT_LOOK.effects,
  }
}

export function cachedLook(): Look {
  try {
    return parseLook(JSON.parse(localStorage.getItem(KEY) || 'null'))
  } catch {
    return DEFAULT_LOOK // storage blocked or damaged
  }
}

/** Pages that never get motion: the flow editor (performance) and the approval link page (a person decides there). */
export function isCalmPath(path: string): boolean {
  return path === '/approvals/r' || (/^\/flows\/[^/]+\/?$/.test(path) && !/^\/flows\/describe\/?$/.test(path))
}

/** What is really shown: "full" drops to "subtle" (no motion) on calm pages and with prefers-reduced-motion. */
export function effectiveEffects(look: Look, path: string, reducedMotion: boolean): EffectsSetting {
  if (!WITH_EFFECTS.has(look.theme)) return 'off'
  return look.effects === 'full' && (reducedMotion || isCalmPath(path)) ? 'subtle' : look.effects
}

export const REDUCED_MOTION = '(prefers-reduced-motion: reduce)'

export function applyLook(look: Look, path = window.location.pathname): void {
  const el = document.documentElement
  el.dataset.theme = look.theme
  el.dataset.effects = effectiveEffects(look, path, window.matchMedia(REDUCED_MOTION).matches)
}

export function rememberLook(look: Look): void {
  try {
    localStorage.setItem(KEY, JSON.stringify({ theme: look.theme, effects: look.effects }))
  } catch {
    // storage blocked: the theme still applies, it is only not remembered before login
  }
}
