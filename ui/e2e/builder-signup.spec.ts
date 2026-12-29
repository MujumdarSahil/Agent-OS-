// Sign-up with admin approval, and admin password sign-in without MFA (MOCK: real uvicorn backend from
// playwright.builder.config.ts, per-run temp home, throwaway passwords). Use case 39 covers the same through the API.

import { test, expect } from '@playwright/test'
import { randomBytes } from 'node:crypto'
import { loginViaUi } from './login'
import { E2E_TOKEN } from '../playwright.builder.config'

const AUTH = { Authorization: `Bearer ${E2E_TOKEN}` }

test('admin signs in with a password only; a sign-up waits for approval, then works with the chosen role', async ({ page, browser, request }) => {
  // the e2e admin signs in through the login page; with admin MFA optional (the default) no MFA step appears
  await loginViaUi(page)
  await expect(page.getByTestId('sidebar-nav')).toBeVisible()

  // sign-up is off by default: the sign-in page has no "Create an account"
  const visitor = await browser.newContext()
  const v = await visitor.newPage()
  await v.goto('/')
  await expect(v.getByTestId('login-page')).toBeVisible()
  await expect(v.locator('#show-signup')).toHaveCount(0)

  // the admin turns sign-up on in Settings
  await page.goto('/settings')
  const policy = page.getByTestId('access-policy')
  await expect(policy).toBeVisible()
  const allow = page.getByTestId('policy-allow-signup')
  if (!(await allow.isChecked())) await allow.click()
  await expect(allow).toBeChecked()

  // a visitor requests an account
  const username = `e2e-signup-${randomBytes(3).toString('hex')}`
  const password = `Su-${randomBytes(12).toString('base64url')}-7q`
  await v.reload()
  await v.click('#show-signup')
  await expect(v.getByTestId('signup-form')).toBeVisible()
  await v.fill('#auth-username', username)
  await v.fill('#setup-display', 'E2E Applicant')
  await v.fill('#auth-password', password)
  await v.fill('#setup-confirm', password)
  await v.click('#signup-submit')
  await expect(v.getByTestId('signup-done')).toContainText('An admin must approve your account')

  // the pending account cannot sign in
  await v.click('#signup-back')
  await v.fill('#auth-username', username)
  await v.fill('#auth-password', password)
  await v.click('#login-submit')
  await expect(v.getByTestId('auth-error')).toContainText('waiting for an admin to approve it')

  // the admin approves it as a builder
  await page.reload()
  const row = page.getByTestId(`pending-row-${username}`)
  await expect(row).toBeVisible()
  await row.locator('select').selectOption('builder')
  await page.getByTestId(`pending-approve-${username}`).click()
  await expect(page.getByTestId(`user-row-${username}`)).toBeVisible()
  await expect(row).toHaveCount(0)

  // now it signs in, with exactly that role
  await v.fill('#auth-username', username)
  await v.fill('#auth-password', password)
  await v.click('#login-submit')
  await expect(v.getByTestId('sidebar-nav')).toBeVisible()
  const me = await v.request.get('/api/v2/auth/me')
  expect((await me.json()).role).toBe('builder')
  await visitor.close()

  // leave the shared backend as other specs expect it: sign-up off
  const off = await request.put('/api/v2/access/policy', { data: { allow_signup: false }, headers: AUTH })
  expect(off.status(), await off.text()).toBe(200)
})
