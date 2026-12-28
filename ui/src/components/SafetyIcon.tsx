// src/components/SafetyIcon.tsx - the shape next to a security label (lock, warning, ban), so a theme never relies on
// colour alone. Hidden in the classic theme (index.css). Decorative: the text label carries the meaning.
import { Ban, Lock, TriangleAlert } from 'lucide-react'

export type Safety = 'trusted' | 'untrusted' | 'blocked'

const ICONS = { trusted: Lock, untrusted: TriangleAlert, blocked: Ban }

export default function SafetyIcon({ kind, size = 10 }: { kind: Safety; size?: number }) {
  const Icon = ICONS[kind]
  return <Icon className="safety-icon" size={size} aria-hidden="true" />
}
