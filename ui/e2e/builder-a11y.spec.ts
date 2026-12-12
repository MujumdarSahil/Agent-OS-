// 5.7b UI polish (MOCK: real uvicorn backend, FileStorage, AGENTOS_MOCK_LLM=1).
// axe on every main page (zero serious/critical WCAG 2.1 A/AA violations), in the dark theme and with the OS set
// to light (the UI is dark-only; the light run checks nothing breaks), at 1280 px with no horizontal overflow,
// plus the keyboard path: skip link, visible focus ring, focus moves into <main>.

import { test, expect, type Page } from '@playwright/test'
import AxeBuilder from '@axe-core/playwright'
import { loginViaUi } from './login'

const PAGES = [
  '/', '/metrics', '/alerts', '/runs', '/approvals', '/review', '/flows', '/flows/describe', '/agents', '/squads',
  '/triggers', '/knowledge', '/packs', '/providers', '/tools', '/mcp-servers', '/notifications',
  '/settings/connections', '/settings/integrations', '/security', '/audit', '/data-map', '/compliance', '/settings',
]

async function seriousViolations(page: Page) {
  const r = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze()
  return r.violations
    .filter(v => v.impact === 'serious' || v.impact === 'critical')
    .flatMap(v => v.nodes.map(n => {
      const d = n.any[0]?.data as { fgColor?: string; bgColor?: string; contrastRatio?: number } | undefined
      const c = d?.fgColor ? ` [${d.fgColor} on ${d.bgColor} = ${d.contrastRatio}]` : ''
      return `${v.id} (${v.impact}): ${n.target.join(' ')}${c}`
    }))
}

async function settle(page: Page) {
  await expect(page.getByTestId('sidebar-nav')).toBeVisible()
  // pages poll, so there is no network idle: wait until no loading text is left, then a short settle
  await expect(page.locator('main')).not.toContainText(/^Loading/, { timeout: 10000 }).catch(() => {})
  await page.waitForTimeout(500)
}

for (const scheme of ['dark', 'light'] as const) {
  test.describe(`a11y (${scheme} OS setting, 1280x800)`, () => {
    test.use({ colorScheme: scheme, viewport: { width: 1280, height: 800 } })

    test('every main page: no serious/critical axe violations, no horizontal overflow', async ({ page }) => {
      test.setTimeout(300000)
      await loginViaUi(page)
      const failures: string[] = []
      for (const p of PAGES) {
        await page.goto(p)
        await settle(page)
        for (const v of await seriousViolations(page)) failures.push(`${p}: ${v}`)
        const overflow = await page.evaluate(() => {
          const w = document.documentElement.clientWidth
          const px = document.documentElement.scrollWidth - w
          if (px <= 1) return null
          // name the innermost elements that stick out, so the failure says what to fix
          const out = (e: Element) => e.getBoundingClientRect().right > w + 1
          const name = (e: Element) => `${e.tagName.toLowerCase()}${e.id ? '#' + e.id : ''}${e.getAttribute('data-testid') ? '[' + e.getAttribute('data-testid') + ']' : ''}${e.classList.length ? '.' + [...e.classList].join('.') : ''}`
          const leaves = [...document.querySelectorAll('main *')].filter(e => out(e) && ![...e.children].some(out))
          const tags = leaves.slice(0, 3).map(e => `${e.parentElement ? name(e.parentElement) + ' > ' : ''}${name(e)}`)
          return `${px}px (${tags.join(' | ') || '?'})`
        })
        if (overflow) failures.push(`${p}: horizontal overflow ${overflow} at 1280 px`)
      }
      expect(failures, failures.join('\n')).toEqual([])
    })
  })
}

test('login page: no serious/critical axe violations', async ({ page }) => {
  await page.goto('/')
  await expect(page.getByTestId('login-page')).toBeVisible()
  expect(await seriousViolations(page)).toEqual([])
})

test('keyboard: skip link, visible focus ring, focus moves into main', async ({ page }) => {
  await page.setViewportSize({ width: 1280, height: 800 })
  await loginViaUi(page)
  await page.goto('/flows')
  await settle(page)
  await page.evaluate(() => (document.activeElement as HTMLElement | null)?.blur())
  await page.keyboard.press('Tab')
  const skip = page.getByTestId('skip-link')
  await expect(skip).toBeFocused()
  await expect(skip).toBeInViewport()
  expect(await skip.evaluate(el => getComputedStyle(el).outlineStyle)).not.toBe('none')
  await page.keyboard.press('Enter')
  await expect(page.locator('#main-content')).toBeFocused()
  await page.keyboard.press('Tab')
  const ring = await page.evaluate(() => {
    const el = document.activeElement as HTMLElement | null
    if (!el || el === document.body) return 'none'
    const s = getComputedStyle(el)
    return s.outlineStyle !== 'none' && s.outlineWidth !== '0px' ? 'outline' : (s.boxShadow !== 'none' ? 'shadow' : 'none')
  })
  expect(ring).not.toBe('none')
  expect(await page.evaluate(() => !!document.activeElement?.closest('main'))).toBe(true)
})
