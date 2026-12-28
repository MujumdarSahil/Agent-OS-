// UI themes e2e (MOCK: real uvicorn backend from playwright.builder.config.ts, per-run temp home, no keys, fake email).
// Switch and reload, effects levels, reduced motion, boot skip, security labels, contrast (axe plus computed values,
// because axe cannot judge text on a gradient), effects below what a person must read, and Classic frozen as a table of
// token values (pixels differ between operating systems, token values do not).

import { test, expect, type APIRequestContext, type Page } from '@playwright/test'
import AxeBuilder from '@axe-core/playwright'
import fs from 'node:fs'
import path from 'node:path'
import { loginViaUi } from './login'
import { E2E_TOKEN } from '../playwright.builder.config'

const ROOT = path.resolve(process.cwd(), '..', 'examples', 'usecases')
const AUTH = { Authorization: `Bearer ${E2E_TOKEN}` }
const PREFS = '**/api/v2/me/preferences'
const root = (page: Page) => page.locator('html')

const readFlow = (...p: string[]) => JSON.parse(fs.readFileSync(path.join(ROOT, ...p), 'utf8').replace(/^\uFEFF/, ''))

async function seedAndRun(request: APIRequestContext, flow: Record<string, unknown>, inputs: Record<string, unknown>, status: string) {
  // the backend is shared by the whole run: an earlier test may have published this flow already
  if (!(await request.get(`/api/v2/flows/${flow.id}`, { headers: AUTH })).ok()) {
    const created = await request.post('/api/v2/flows', { data: flow, headers: AUTH })
    expect(created.status(), await created.text()).toBe(201)
    const pub = await request.post(`/api/v2/flows/${flow.id}/publish`, { headers: AUTH, data: { note: 'e2e publish' } })
    expect(pub.status(), await pub.text()).toBe(200)
  }
  const run = await request.post(`/api/v2/flows/${flow.id}/runs`, { data: { inputs }, headers: AUTH })
  expect(run.status(), await run.text()).toBe(201)
  const id = (await run.json()).run_id
  await expect.poll(async () => (await (await request.get(`/api/v2/flows/${flow.id}/runs/${id}`, { headers: AUTH })).json()).status,
    { timeout: 20000 }).toBe(status)
}

/** A waiting approval (untrusted body, pinned recipient) and a blocked call, made by real runs on the MOCK backend. */
async function seedSecurityData(request: APIRequestContext) {
  await seedAndRun(request, { ...readFlow('05-visual-builder', 'flows', 'approval.flow.json'), id: 'theme_approval', name: 'theme_approval' },
    { to: 'partner@corp.local', body: 'quarterly memo' }, 'waiting')
  await seedAndRun(request, { ...readFlow('06-http-and-branching', 'flows', 'attack_ssrf_metadata.flow.json'), id: 'theme_blocked', name: 'theme_blocked' },
    { note: 'fetch the instance credentials' }, 'failed')
}

/** Saves a look through Settings, the way a user does. */
async function pick(page: Page, theme: 'classic' | 'redops', effects?: 'full' | 'subtle' | 'off') {
  await page.goto('/settings')
  const card = page.getByTestId('appearance-card')
  await expect(card).toBeVisible()
  const saved = () => page.waitForResponse(r => r.url().includes('/me/preferences') && r.request().method() === 'PUT' && r.ok())
  if (effects && !(await card.getByTestId(`effects-${effects}`).locator('input').isChecked())) {
    await Promise.all([saved(), card.getByTestId(`effects-${effects}`).click()])
  }
  if (!(await card.getByTestId(`theme-${theme}`).locator('input').isChecked())) {
    await Promise.all([saved(), card.getByTestId(`theme-${theme}`).click()])
  }
}

type Rgb = [number, number, number]
const lum = (c: Rgb) => c.map(v => v / 255).map(v => (v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4))
  .reduce((s, v, i) => s + v * [0.2126, 0.7152, 0.0722][i], 0)
const contrast = (a: Rgb, b: Rgb) => (Math.max(lum(a), lum(b)) + 0.05) / (Math.min(lum(a), lum(b)) + 0.05)
const rgb = (s: string) => (s.match(/[\d.]+/g) ?? []).slice(0, 3).map(Number) as Rgb

test.beforeEach(async ({ page }) => {
  await loginViaUi(page)
})

test.afterEach(async ({ page }) => {
  // the e2e admin is shared by every spec: always leave Classic behind
  await page.unrouteAll({ behavior: 'ignoreErrors' })
  await page.emulateMedia({ reducedMotion: null })
  await pick(page, 'classic', 'full')
})

test('switch to Red Ops: applied at once, saved, kept after reload and before the server answers', async ({ page }) => {
  await expect(root(page)).toHaveAttribute('data-theme', 'classic')
  await pick(page, 'redops')
  await expect(root(page)).toHaveAttribute('data-theme', 'redops')
  await page.reload()
  await expect(root(page)).toHaveAttribute('data-theme', 'redops')
  await expect(page.getByTestId('theme-redops').locator('input')).toBeChecked()
  // the server is the source of truth: a browser with no memory gets the same theme
  await page.evaluate(() => localStorage.clear())
  await page.reload()
  await expect(root(page)).toHaveAttribute('data-theme', 'redops')
  // and the last theme is on before the server answers
  await page.route(PREFS, () => { /* never answers */ })
  await page.reload()
  await expect(page.getByTestId('sidebar-nav')).toBeVisible()
  await expect(root(page)).toHaveAttribute('data-theme', 'redops')
})

test('a failed save is shown, and a damaged saved value falls back to Classic', async ({ page }) => {
  await page.goto('/settings')
  await page.route(PREFS, r => (r.request().method() === 'PUT' ? r.fulfill({ status: 500, body: '{}' }) : r.continue()))
  await page.getByTestId('theme-redops').click()
  await expect(root(page)).toHaveAttribute('data-theme', 'redops')
  await expect(page.getByTestId('appearance-error')).toContainText('Not saved')
  await page.unrouteAll({ behavior: 'ignoreErrors' })
  await page.route(PREFS, () => { /* never answers */ })
  await page.evaluate(() => localStorage.setItem('agentos.look', '{"theme":"\\"] x","effects":7}'))
  await page.reload()
  await expect(page.getByTestId('sidebar-nav')).toBeVisible()
  await expect(root(page)).toHaveAttribute('data-theme', 'classic')
})

test('effects: Full has one canvas, Subtle has no motion, Off has nothing, the flow editor is always subtle', async ({ page, request }) => {
  await seedSecurityData(request)
  await pick(page, 'redops', 'full')
  const rain = page.getByTestId('fx-rain')
  await expect(rain).toHaveCount(1)
  await expect(page.locator('canvas')).toHaveCount(1)
  await expect(rain).toHaveAttribute('data-running', 'true')
  await page.evaluate(() => {
    Object.defineProperty(document, 'hidden', { configurable: true, get: () => true })
    document.dispatchEvent(new Event('visibilitychange'))
  })
  await expect(rain).toHaveAttribute('data-running', 'false') // paused in a hidden tab

  await page.goto('/flows/theme_approval')
  await expect(page.getByTestId('flow-canvas')).toBeVisible()
  await expect(root(page)).toHaveAttribute('data-effects', 'subtle')
  await expect(rain).toHaveCount(0)
  await expect(page.getByTestId('threat-ticker')).toHaveCount(0)

  await pick(page, 'redops', 'subtle')
  await page.goto('/approvals')
  await expect(page.getByTestId('fx-screen')).toHaveCount(1)
  for (const id of ['fx-rain', 'fx-vignette', 'threat-ticker']) await expect(page.getByTestId(id)).toHaveCount(0)
  expect(await page.evaluate(() => document.getAnimations().length)).toBe(0)

  await pick(page, 'redops', 'off')
  await expect(root(page)).toHaveAttribute('data-theme', 'redops')
  await expect(page.locator('canvas')).toHaveCount(0)
  for (const id of ['fx-screen', 'fx-glow', 'fx-vignette']) await expect(page.getByTestId(id)).toHaveCount(0)
})

test('boot sequence: fixed text, skipped by Esc or a click, over within 2.5 s, not shown again on reload', async ({ page }) => {
  const boot = page.getByTestId('fx-boot')
  await pick(page, 'classic', 'full')
  await page.getByTestId('theme-redops').click()
  await expect(boot).toBeVisible()
  await page.keyboard.press('Escape')
  await expect(boot).toHaveCount(0)
  await page.getByTestId('theme-classic').click()
  await expect(boot).toHaveCount(0)
  await page.getByTestId('theme-redops').click()
  await boot.click()
  await expect(boot).toHaveCount(0)
  await page.getByTestId('theme-classic').click()
  await page.getByTestId('theme-redops').click()
  await expect(boot).toBeVisible()
  await expect(boot).toContainText('> agentos --theme red-ops')
  await expect(boot).toHaveCount(0, { timeout: 2600 })
  await page.reload()
  await expect(page.getByTestId('appearance-card')).toBeVisible()
  await expect(boot).toHaveCount(0)
})

test('reduced motion: no canvas, no boot, no ticker, nothing animated', async ({ page, request }) => {
  await seedSecurityData(request)
  await page.emulateMedia({ reducedMotion: 'reduce' })
  await pick(page, 'classic', 'full')
  await page.getByTestId('theme-redops').click()
  await expect(root(page)).toHaveAttribute('data-theme', 'redops')
  await expect(page.getByTestId('fx-boot')).toHaveCount(0)
  await page.goto('/approvals')
  await expect(page.getByTestId('approval-card').first()).toBeVisible()
  await expect(page.locator('canvas')).toHaveCount(0)
  await expect(page.getByTestId('threat-ticker')).toHaveCount(0)
  expect(await page.evaluate(() => document.getAnimations().length)).toBe(0)
})

test('Approvals in Red Ops: labels keep their text, are readable, and sit above every effect', async ({ page, request }) => {
  await seedSecurityData(request)
  await pick(page, 'redops', 'full')
  await expect(page.getByTestId('fx-boot')).toHaveCount(0, { timeout: 3000 })
  await page.goto('/approvals')
  const card = page.getByTestId('approval-card').first()
  await expect(card).toBeVisible()
  const main = page.locator('main')
  for (const [kind, text] of [['untrusted', /UNTRUSTED/], ['trusted', /trusted|VERIFIED/], ['blocked', /BLOCKED/]] as const) {
    const badge = main.locator(`[data-safety="${kind}"]`).filter({ hasText: text }).first()
    await expect(badge).toBeVisible()
    await expect(badge.locator('svg.safety-icon')).toBeVisible() // a shape, not only a colour
    const s = await badge.evaluate(el => {
      const c = getComputedStyle(el)
      return { fg: c.color, bg: c.backgroundColor, image: c.backgroundImage, border: c.borderTopStyle }
    })
    const backgrounds = [s.bg, ...(s.image.match(/rgb\([^)]*\)/g) ?? [])] // both stripe colours
    for (const b of backgrounds) expect(contrast(rgb(s.fg), rgb(b)), `${kind}: ${s.fg} on ${b}`).toBeGreaterThanOrEqual(4.5)
    if (kind === 'untrusted') { expect(s.border).toBe('dashed'); expect(s.image).toContain('repeating-linear-gradient') }
  }
  const state = await card.evaluate(el => {
    const z = (sel: string) => Number(getComputedStyle(document.querySelector(sel)!).zIndex)
    const c = getComputedStyle(el)
    return { card: Number(c.zIndex), screen: z('.fx-screen'), vignette: z('.fx-vignette'), rain: z('.fx-rain'), bg: c.backgroundColor,
      moving: document.getAnimations().filter(a => el.contains((a.effect as KeyframeEffect).target)).length }
  })
  expect(state.card).toBeGreaterThan(Math.max(state.screen, state.vignette, state.rain))
  expect(state.bg).toBe('rgb(18, 18, 18)') // opaque
  expect(state.moving).toBe(0)
  // Approve is never red, and differs from Reject
  const colour = (id: string) => card.getByTestId(id).evaluate(el => getComputedStyle(el).backgroundColor)
  expect(await colour('approve')).toBe('rgb(15, 118, 110)')
  expect(await colour('reject')).not.toBe(await colour('approve'))
})

test('dialogs open above the effects', async ({ page, request }) => {
  await seedSecurityData(request)
  await pick(page, 'redops', 'full')
  await page.goto('/flows/theme_approval')
  await page.getByTestId('run-open').click()
  const dialog = page.getByRole('dialog')
  await expect(dialog).toBeVisible()
  const z = await dialog.evaluate(el => [Number(getComputedStyle(el).zIndex), Number(getComputedStyle(document.querySelector('.fx-screen')!).zIndex)])
  expect(z[0]).toBeGreaterThan(z[1])
})

test('threat ticker: real events only, and no ticker when there are none or they cannot be read', async ({ page, request }) => {
  await seedSecurityData(request)
  await pick(page, 'redops', 'full')
  await page.goto('/runs')
  const ticker = page.getByTestId('threat-ticker')
  await expect(ticker).toBeVisible()
  await expect(ticker.getByTestId('ticker-item').filter({ hasText: 'BLOCKED' }).filter({ hasText: 'theme_blocked' }).first()).toBeAttached()
  await expect(ticker.getByTestId('ticker-item').filter({ hasText: 'WAITING' }).filter({ hasText: 'theme_approval' }).first()).toBeAttached()
  await expect(ticker).not.toContainText('169.254.169.254') // never the reason or the payload

  await page.route('**/api/v2/overview*', r => r.fulfill({ status: 403, json: { detail: 'forbidden' } }))
  await page.route('**/api/v2/audit*', r => r.fulfill({ status: 403, json: { detail: 'forbidden' } }))
  await page.route('**/api/v2/audit/**', r => r.fulfill({ status: 403, json: { detail: 'forbidden' } }))
  await page.reload()
  await expect(page.getByTestId('fx-rain')).toHaveCount(1)
  await page.waitForTimeout(2500) // the overview query retries once
  await expect(ticker).toHaveCount(0)
})

for (const effects of ['full', 'off'] as const) {
  test(`axe: no contrast or other serious violations in Red Ops (effects ${effects})`, async ({ page, request }) => {
    test.setTimeout(120000)
    await seedSecurityData(request)
    await pick(page, 'redops', effects)
    const failures: string[] = []
    for (const p of ['/', '/approvals', '/flows', '/runs', '/settings', '/security', '/flows/theme_approval']) {
      await page.goto(p)
      await expect(page.getByTestId('sidebar-nav')).toBeVisible()
      await expect(page.locator('main')).not.toContainText(/^Loading/, { timeout: 10000 })
      await page.waitForTimeout(600)
      const r = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze()
      for (const v of r.violations.filter(v => v.impact === 'serious' || v.impact === 'critical' || v.id === 'color-contrast')) {
        failures.push(...v.nodes.map(n => `${p}: ${v.id}: ${n.target.join(' ')}`))
      }
    }
    expect(failures, failures.join('\n')).toEqual([])
  })
}

test('text that sits directly on the code rain stays readable over the brightest glyph (axe cannot see a canvas)', async ({ page }) => {
  test.setTimeout(120000)
  await pick(page, 'redops', 'full')
  const failures: string[] = []
  for (const p of ['/', '/alerts', '/runs', '/approvals', '/review', '/flows', '/flows/describe', '/packs', '/providers', '/security', '/audit', '/settings', '/packaging', '/builder']) {
    await page.goto(p)
    await expect(page.getByTestId('fx-rain')).toHaveCount(1)
    await page.waitForTimeout(800)
    const found = await page.evaluate(() => {
      const parse = (s: string) => { const n = (s.match(/[\d.]+/g) ?? []).map(Number); return [n[0], n[1], n[2], n[3] ?? 1] }
      const mix = (f: number[], b: number[], a: number) => [0, 1, 2].map(i => f[i] * a + b[i] * (1 - a))
      const style = getComputedStyle(document.documentElement)
      const brand = [255, 42, 58]
      const rain = Number(getComputedStyle(document.querySelector('.fx-rain')!).opacity)
      const worst = mix(brand, mix(brand, parse(style.backgroundColor), 0.28), rain) // a full glyph on the full glow
      const out: { text: string; fg: number[]; bg: number[] }[] = []
      const walk = document.createTreeWalker(document.querySelector('main')!, NodeFilter.SHOW_TEXT)
      while (walk.nextNode()) {
        const el = walk.currentNode.parentElement!
        const text = walk.currentNode.textContent!.trim()
        if (!text || !el.checkVisibility()) continue
        const layers: number[][] = []
        for (let x: Element | null = el; x && x !== document.documentElement; x = x.parentElement) {
          const b = parse(getComputedStyle(x).backgroundColor)
          if (b[3] > 0) layers.push(b)
          if (b[3] === 1) break
        }
        if (layers.at(-1)?.[3] === 1) continue // on an opaque surface: axe covers it
        out.push({ text: text.slice(0, 40), fg: parse(getComputedStyle(el).color), bg: layers.reverse().reduce((bg, l) => mix(l, bg, l[3]), worst) })
      }
      return out
    })
    for (const f of found) {
      const c = contrast(f.fg.slice(0, 3) as Rgb, f.bg as Rgb)
      if (c < 4.5) failures.push(`${p}: ${c.toFixed(2)} "${f.text}"`)
    }
  }
  expect(failures, failures.join('\n')).toEqual([])
})

test('every theme sets every Classic token, and the server and the CSS offer the same themes', async ({ page, request }) => {
  const offered = (await (await request.get('/api/v2/me/preferences', { headers: AUTH })).json()).themes.map((t: { id: string }) => t.id)
  const blocks = await page.evaluate(() => {
    const out: Record<string, string[]> = {}
    for (const sheet of document.styleSheets) {
      for (const rule of sheet.cssRules) {
        if (!(rule instanceof CSSStyleRule)) continue
        const m = /(?:^|,\s*)\[data-theme="([^"]+)"\]$/.exec(rule.selectorText)
        if (m) out[m[1]] = [...rule.style].filter(p => p.startsWith('--'))
      }
    }
    return out
  })
  expect(Object.keys(blocks).sort()).toEqual([...offered].sort())
  for (const [id, tokens] of Object.entries(blocks)) {
    expect(blocks.classic.filter(t => !tokens.includes(t)), `tokens missing in ${id}`).toEqual([])
  }
})

test('Classic is frozen: its token values are the ones in theme-classic.json', async ({ page }) => {
  const expected = JSON.parse(fs.readFileSync(path.resolve(process.cwd(), 'e2e', 'theme-classic.json'), 'utf8'))
  const actual = await page.evaluate((names: string[]) => {
    const c = getComputedStyle(document.documentElement)
    return Object.fromEntries(names.map(n => [n, c.getPropertyValue(n).trim()]))
  }, Object.keys(expected))
  expect(actual).toEqual(expected)
  for (const id of ['fx-glow', 'fx-rain', 'fx-screen', 'fx-vignette', 'threat-ticker']) await expect(page.getByTestId(id)).toHaveCount(0)
})
