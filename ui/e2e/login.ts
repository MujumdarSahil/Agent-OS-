// 3.4: builder e2e specs log in through the login page. The e2e admin is created once through the first-run
// setup endpoint with the throwaway e2e local token (fixed, non-secret, only for the temp e2e backend).
// 6.4: admins must use MFA when SSO is off. The first UI login enrols a throwaway TOTP secret through the login
// page (the enrolment step); later logins enter a code. The secret lives only in the per-run temp e2e project dir
// (never the repo), with the last TOTP step used, so a restarted worker can still log in and never replays a code.
// After a login the session cookies are reused, so most specs do not need a fresh code.

import { expect, request, type BrowserContext, type Page } from '@playwright/test'
import { createHmac } from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
import { E2E_TOKEN } from '../playwright.builder.config'

export const E2E_ADMIN = { username: 'e2e-admin', password: 'e2e-orchard-lantern-42' }
const BASE = `http://localhost:${Number(process.env.AGENTOS_E2E_UI_PORT || 5174)}`
const STATE = path.join(process.env.AGENTOS_E2E_PROJECT || '.', 'e2e-admin-mfa.json')
let ensured = false
let cookies: Awaited<ReturnType<BrowserContext['cookies']>> | null = null

type MfaState = { secret: string; lastStep: number }

function readState(): MfaState | null {
  try {
    return JSON.parse(fs.readFileSync(STATE, 'utf8')) as MfaState
  } catch {
    return null
  }
}

function base32(s: string): Buffer {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
  let bits = ''
  for (const ch of s.replace(/=+$/, '').toUpperCase()) bits += alphabet.indexOf(ch).toString(2).padStart(5, '0')
  const out: number[] = []
  for (let i = 0; i + 8 <= bits.length; i += 8) out.push(parseInt(bits.slice(i, i + 8), 2))
  return Buffer.from(out)
}

/** RFC 6238 TOTP (SHA-1, 6 digits, 30 s), same parameters as the server. */
function totp(secret: string, step: number): string {
  const msg = Buffer.alloc(8)
  msg.writeBigUInt64BE(BigInt(step))
  const h = createHmac('sha1', base32(secret)).update(msg).digest()
  const o = h[h.length - 1] & 0x0f
  const n = ((h[o] & 0x7f) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3]
  return String(n % 1_000_000).padStart(6, '0')
}

/** A code for a TOTP step never used before (waits for the next 30 s step when needed: replay is refused). */
async function freshCode(page: Page, st: MfaState): Promise<string> {
  let step = Math.floor(Date.now() / 30000)
  if (step <= st.lastStep) {
    await page.waitForTimeout((st.lastStep + 1) * 30000 - Date.now() + 500)
    step = Math.floor(Date.now() / 30000)
  }
  fs.writeFileSync(STATE, JSON.stringify({ ...st, lastStep: step }), 'utf8')
  return totp(st.secret, step)
}

async function ensureAdmin(): Promise<void> {
  if (ensured) return
  const ctx = await request.newContext({ baseURL: BASE }) // own cookie jar: the page still logs in via the UI
  const r = await ctx.post('/api/v2/auth/setup', {
    data: { username: E2E_ADMIN.username, password: E2E_ADMIN.password },
    headers: { Authorization: `Bearer ${E2E_TOKEN}` },
  })
  expect([200, 409]).toContain(r.status()) // 409: an earlier spec already created it
  await ctx.dispose()
  ensured = true
}

export async function loginViaUi(page: Page): Promise<void> {
  await ensureAdmin()
  if (cookies) {
    await page.context().addCookies(cookies)
    await page.goto('/')
    const nav = page.getByTestId('sidebar-nav')
    const form = page.getByTestId('login-page')
    await expect(nav.or(form)).toBeVisible()
    if (await nav.isVisible()) return
    cookies = null // the session ended (logout, expiry): log in again below
  }
  await page.goto('/')
  await expect(page.getByTestId('login-page')).toBeVisible()
  await page.fill('#auth-username', E2E_ADMIN.username)
  await page.fill('#auth-password', E2E_ADMIN.password)
  await page.click('#login-submit')
  const nav = page.getByTestId('sidebar-nav')
  const enrol = page.getByTestId('mfa-enrol-step')
  const code = page.getByTestId('mfa-step')
  await expect(nav.or(enrol).or(code)).toBeVisible()
  if (await enrol.isVisible()) {
    const secret = ((await page.getByTestId('mfa-secret').textContent()) || '').trim()
    expect(secret).toMatch(/^[A-Z2-7]+=*$/)
    await page.fill('#mfa-code', await freshCode(page, { secret, lastStep: 0 }))
    await page.click('#mfa-submit')
    await expect(page.getByTestId('mfa-recovery-codes')).toBeVisible()
    await page.click('#mfa-continue')
  } else if (await code.isVisible()) {
    const st = readState()
    expect(st, 'the e2e admin has MFA but this run did not enrol it').not.toBeNull()
    await page.fill('#mfa-code', await freshCode(page, st!))
    await page.click('#mfa-submit')
  }
  await expect(nav).toBeVisible()
  cookies = await page.context().cookies()
}
