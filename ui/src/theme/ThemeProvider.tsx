// src/theme/ThemeProvider.tsx - loads the user's theme, applies it, saves changes, and draws the effects layer.
// Appearance only: nothing here changes a label, a check or a permission.

import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, useSyncExternalStore, type ReactNode } from 'react'
import { useLocation } from 'react-router-dom'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { getPreferences, savePreferences, type Preferences } from '../api/preferences'
import { useAuth } from '../components/AuthContext'
import BootSequence from './BootSequence'
import CodeRain from './CodeRain'
import { ThemeCtx, type ThemeValue } from './ThemeContext'
import { applyLook, cachedLook, effectiveEffects, parseLook, REDUCED_MOTION, rememberLook, type Look } from './theme'

function subscribeMotion(cb: () => void): () => void {
  const mq = window.matchMedia(REDUCED_MOTION)
  mq.addEventListener('change', cb)
  return () => mq.removeEventListener('change', cb)
}

export default function ThemeProvider({ children }: { children: ReactNode }) {
  const { me } = useAuth()
  const { pathname } = useLocation()
  const qc = useQueryClient()
  const key = useMemo(() => ['me-preferences', me?.user_id ?? null], [me?.user_id]) // never another user's choice
  const q = useQuery({ queryKey: key, queryFn: getPreferences, staleTime: Infinity, gcTime: Infinity, retry: false })
  const [cached] = useState(cachedLook)
  const [saveError, setSaveError] = useState<string | null>(null)
  const [booting, setBooting] = useState(false)
  const saves = useRef<Promise<unknown>>(Promise.resolve())
  const reduced = useSyncExternalStore(subscribeMotion, () => window.matchMedia(REDUCED_MOTION).matches)

  const theme = q.data ? parseLook(q.data).theme : cached.theme
  const effects = q.data ? parseLook(q.data).effects : cached.effects
  const look = useMemo<Look>(() => ({ theme, effects }), [theme, effects])
  const level = effectiveEffects(look, pathname, reduced)

  useLayoutEffect(() => applyLook(look, pathname), [look, pathname, reduced])
  useEffect(() => { if (q.data) rememberLook(look) }, [q.data, look])

  const choose = useCallback((change: Partial<Look>) => {
    const next = { ...look, ...change }
    void qc.cancelQueries({ queryKey: key }) // a slow first load must not undo the click
    qc.setQueryData<Preferences>(key, old => ({ ...old, ...next }))
    if (next.theme !== look.theme && effectiveEffects(next, pathname, reduced) === 'full') setBooting(true)
    setSaveError(null)
    // one save at a time, in click order, so the last click is what the server keeps
    saves.current = saves.current.then(() => savePreferences(change)).catch(() => {
      setSaveError('Not saved on the server. This look stays on in this browser until you reload.')
    })
  }, [look, key, qc, pathname, reduced])

  const themes = useMemo(() => (Array.isArray(q.data?.themes) ? q.data.themes : []), [q.data?.themes])
  const value = useMemo<ThemeValue>(() => ({ look, level, themes, saveError, choose }), [look, level, themes, saveError, choose])
  const bootDone = useCallback(() => setBooting(false), [])
  return (
    <ThemeCtx.Provider value={value}>
      {level !== 'off' && <div className="fx-glow" data-testid="fx-glow" aria-hidden="true" />}
      {level === 'full' && <CodeRain />}
      {children}
      {level !== 'off' && <div className="fx-screen" data-testid="fx-screen" aria-hidden="true" />}
      {level === 'full' && <div className="fx-vignette" data-testid="fx-vignette" aria-hidden="true" />}
      {booting && level === 'full' && <BootSequence onDone={bootDone} />}
    </ThemeCtx.Provider>
  )
}
