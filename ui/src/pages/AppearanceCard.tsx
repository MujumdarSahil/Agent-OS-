// src/pages/AppearanceCard.tsx - Settings > Appearance: theme and effects level, applied at once and saved per user.
// The preview swatch carries data-theme itself, so it shows the theme's real tokens without a second colour list.

import { Palette } from 'lucide-react'
import type { EffectsSetting } from '../api/preferences'
import { useTheme } from '../theme/ThemeContext'

const EFFECTS: { id: EffectsSetting; name: string; detail: string }[] = [
  { id: 'full', name: 'Full', detail: 'Glow, scanlines, code rain, title glitch, event ticker and the intro' },
  { id: 'subtle', name: 'Subtle', detail: 'Colours, glow and scanlines, nothing moves' },
  { id: 'off', name: 'Off', detail: 'Colours only' },
]

export default function AppearanceCard() {
  const { look, themes, saveError, choose } = useTheme()
  if (!themes.length) return null // not loaded, or a server without this feature
  return (
    <div className="card" data-testid="appearance-card">
      <div className="flex items-center gap-2 mb-4">
        <Palette size={18} color="var(--accent-brand)" />
        <h3 style={{ fontWeight: 700, fontSize: 15 }}>Appearance</h3>
      </div>
      <p className="text-muted text-xs mb-4">
        Saved for your user only. A theme changes how AgentOS looks, never what it allows, blocks or asks you to approve.
      </p>
      <fieldset className="look-group">
        <legend className="form-label">Theme</legend>
        {themes.map(t => (
          <label key={t.id} className="look-option" data-testid={`theme-${t.id}`} data-selected={look.theme === t.id}>
            <input type="radio" name="theme" value={t.id} checked={look.theme === t.id} onChange={() => choose({ theme: t.id })} />
            <span className="look-swatch" data-theme={t.id} aria-hidden="true"><i /><i /><i /></span>
            <span><strong>{t.name}</strong><small>{t.description}</small></span>
          </label>
        ))}
      </fieldset>
      <fieldset className="look-group">
        <legend className="form-label">Effects (Red Ops only)</legend>
        {EFFECTS.map(e => (
          <label key={e.id} className="look-option" data-testid={`effects-${e.id}`} data-selected={look.effects === e.id}>
            <input type="radio" name="effects" value={e.id} checked={look.effects === e.id} onChange={() => choose({ effects: e.id })} />
            <span><strong>{e.name}</strong><small>{e.detail}</small></span>
          </label>
        ))}
      </fieldset>
      <p className="text-muted text-xs">
        If your system asks for reduced motion, nothing moves whatever you choose here. The flow editor never uses motion.
      </p>
      {saveError && <p role="alert" data-testid="appearance-error" style={{ color: 'var(--accent-red)', fontSize: 12, marginTop: 8 }}>{saveError}</p>}
    </div>
  )
}
