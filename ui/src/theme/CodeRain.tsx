// src/theme/CodeRain.tsx - the one canvas of the Red Ops theme: falling glyphs behind the app (z-index -1, no pointer
// events). Decoration only: the words are fixed text, never data. Paused while the tab is hidden.

import { useEffect, useRef } from 'react'

const WORDS = ['01', 'ACCESS', 'DENIED', 'BLOCKED', '#', '$', '%', '<', '>', '[', ']', '0110', '1001']
const CELL = 16
const FRAME_MS = 45

const randomWord = () => WORDS[Math.floor(Math.random() * WORDS.length)]

export default function CodeRain() {
  const ref = useRef<HTMLCanvasElement>(null)
  useEffect(() => {
    const canvas = ref.current
    const ctx = canvas?.getContext('2d')
    if (!canvas || !ctx) return
    const colour = getComputedStyle(document.documentElement).getPropertyValue('--accent-brand').trim()
    let columns: { y: number; word: string; at: number }[] = []
    const resize = () => {
      canvas.width = window.innerWidth
      canvas.height = window.innerHeight
      const rows = Math.ceil(canvas.height / CELL)
      columns = Array.from({ length: Math.ceil(canvas.width / CELL) }, () => (
        { y: Math.floor(Math.random() * rows * 2) - rows, word: randomWord(), at: 0 }))
    }
    const draw = () => {
      ctx.globalCompositeOperation = 'destination-out' // fade the old glyphs, keep the canvas transparent
      ctx.globalAlpha = 0.09
      ctx.fillRect(0, 0, canvas.width, canvas.height)
      ctx.globalCompositeOperation = 'source-over'
      ctx.globalAlpha = 1
      ctx.fillStyle = colour
      ctx.font = `${CELL - 3}px ui-monospace, Consolas, monospace`
      columns.forEach((c, i) => {
        if (c.y >= 0) ctx.fillText(c.word[c.at], i * CELL, c.y * CELL)
        c.y += 1
        c.at += 1
        if (c.at >= c.word.length) { c.word = randomWord(); c.at = 0 }
        if (c.y * CELL > canvas.height && Math.random() > 0.96) c.y = -Math.floor(Math.random() * 20)
      })
      ctx.fillStyle = 'black' // only its alpha is used by destination-out
    }
    let timer: number | null = null
    const sync = () => {
      if (document.hidden && timer !== null) { window.clearInterval(timer); timer = null }
      if (!document.hidden && timer === null) timer = window.setInterval(draw, FRAME_MS)
      canvas.dataset.running = String(timer !== null)
    }
    resize()
    sync()
    window.addEventListener('resize', resize)
    document.addEventListener('visibilitychange', sync)
    return () => {
      if (timer !== null) window.clearInterval(timer)
      window.removeEventListener('resize', resize)
      document.removeEventListener('visibilitychange', sync)
    }
  }, [])
  return <canvas ref={ref} className="fx-rain" data-testid="fx-rain" aria-hidden="true" />
}
