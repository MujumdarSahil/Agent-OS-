// src/theme/BootSequence.tsx - the short intro when a user switches to Red Ops (at most 2.5 s; Esc or a click skips it).
// Decoration, not a status check: the lines are fixed text and nothing is measured. Hidden from screen readers.

import { useEffect, useState } from 'react'

const LINES = [
  '> agentos --theme red-ops',
  '[ OK ] vault sealed',
  '[ OK ] tool proxy armed: every agent call mediated',
  '[ OK ] sink rules loaded',
  '> access granted_',
]
const TEXT = LINES.join('\n')
const TYPE_MS = 1900
const END_MS = 2400

export default function BootSequence({ onDone }: { onDone: () => void }) {
  const [shown, setShown] = useState(0)
  useEffect(() => {
    const start = performance.now()
    const tick = window.setInterval(() => {
      setShown(Math.min(TEXT.length, Math.ceil(((performance.now() - start) / TYPE_MS) * TEXT.length)))
    }, 30)
    const end = window.setTimeout(onDone, END_MS)
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') onDone() }
    window.addEventListener('keydown', onKey)
    return () => {
      window.clearInterval(tick)
      window.clearTimeout(end)
      window.removeEventListener('keydown', onKey)
    }
  }, [onDone])
  return (
    <div className="fx-boot" data-testid="fx-boot" aria-hidden="true" onClick={onDone}>
      <pre>{TEXT.slice(0, shown)}</pre>
      <span>Esc or click to skip</span>
    </div>
  )
}
