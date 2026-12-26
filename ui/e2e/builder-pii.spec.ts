// 6.2 PII tags in the run inspector (MOCK: real uvicorn backend, AGENTOS_MOCK_LLM=1, in-process worker,
// MockTransport for send_email). The email address is SYNTHETIC. The API returns storage tokens in place of
// detected PII; the UI shows them as «pii:<type> <hint>» and shows a pii:<type> tag next to the value's label.

import { test, expect } from '@playwright/test'
import fs from 'node:fs'
import path from 'node:path'
import { loginViaUi } from './login'
import { E2E_TOKEN } from '../playwright.builder.config'

const AUTH = { Authorization: `Bearer ${E2E_TOKEN}` }
const SHOTS = path.resolve(process.cwd(), 'test-results', 'shots-6.2')
fs.mkdirSync(SHOTS, { recursive: true })
const EMAIL = 'jane.roe.62@customer-mail.example' // synthetic

const FLOW = {
  id: 'pii_redact_e2e', name: 'pii_redact_e2e', entrypoint: 'trig',
  nodes: {
    trig: { id: 'trig', type: 'manual_trigger', config: {}, pinned_args: {} },
    red: { id: 'red', type: 'redact', config: { types: ['email'], mode: 'mask' }, pinned_args: {} },
    send: { id: 'send', type: 'send_email', config: {}, pinned_args: { to: 'support@corp.local', subject: 'Ticket' } },
  },
  edges: [
    { source: 'trig', target: 'red', arg_mapping: { text: 'payload' } },
    { source: 'red', target: 'send', arg_mapping: { body: 'text' } },
  ],
  loops: {},
}

test.beforeEach(async ({ page }) => {
  await loginViaUi(page)
})

test('PII is tagged on values, shown as a token, and gone after the redact node', async ({ page, request }) => {
  const created = await request.post('/api/v2/flows', { data: FLOW, headers: AUTH })
  expect(created.status(), await created.text()).toBe(201)
  const published = await request.post(`/api/v2/flows/${FLOW.id}/publish`, { headers: AUTH, data: { note: 'e2e' } })
  expect(published.status(), await published.text()).toBe(200)
  await page.goto(`/flows/${FLOW.id}`)
  await page.getByTestId('run-open').click()
  await page.getByTestId('run-input').fill(JSON.stringify({ text: `Please call back, reach me at ${EMAIL}` }))
  await page.getByTestId('run-flow').click()
  await expect(page.getByTestId('run-status')).toHaveText('succeeded')

  // the trigger output carries the pii:email tag, and the value is shown as a token, never the address
  await page.locator('.react-flow__node[data-id="trig"]').click()
  const insp = page.getByTestId('node-inspector')
  await expect(insp).toHaveAttribute('data-node', 'trig')
  const out = insp.locator('[data-testid="node-io-output-row"][data-key="payload"]')
  await expect(out.locator('[data-testid="pii-tag"][data-pii-type="email"]')).toBeVisible()
  await expect(out).toContainText('pii:email')
  await expect(out).not.toContainText(EMAIL)

  // after the redact node: masked text, no PII tag
  await page.locator('.react-flow__node[data-id="red"]').click()
  await expect(insp).toHaveAttribute('data-node', 'red')
  const red = insp.locator('[data-testid="node-io-output-row"][data-key="text"]')
  await expect(red).toContainText('[pii:email *@customer-mail.example]')
  await expect(red.getByTestId('pii-tag')).toHaveCount(0)
  expect(await page.locator('body').innerText()).not.toContain(EMAIL)
  await page.screenshot({ path: path.join(SHOTS, '6.2-pii-tags.png') })
})
