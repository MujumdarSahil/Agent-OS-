// 6.1 e2e (MOCK: real uvicorn backend from playwright.builder.config.ts, AGENTOS_MOCK_LLM=1, per-run temp home).
// Settings > Company rules: validate, "test against existing flows" (what would change), save a version (the
// published flow is then "blocked by company rule"), and the flow editor shows the rule on the node it applies to.
// The rules are reset to an empty list at the end so later specs on the same backend are not affected.

import { test, expect, type APIRequestContext } from '@playwright/test'
import { loginViaUi } from './login'
import { E2E_TOKEN } from '../playwright.builder.config'

const AUTH = { Authorization: `Bearer ${E2E_TOKEN}` }
const RULES = `rules:
  - id: competitor-domains
    kind: restrict_destinations
    destination: email_domain
    description: Never email the competitor
    deny: [rival.example]
`
const FLOW = {
  id: 'cr_rival_e2e', name: 'Company rules e2e', entrypoint: 'trig',
  nodes: {
    trig: { id: 'trig', type: 'manual_trigger', config: {}, pinned_args: {} },
    send: { id: 'send', type: 'send_email', config: {},
            pinned_args: { to: 'ceo@rival.example', subject: 'Prices', body: 'Our price list' } },
  },
  edges: [{ source: 'trig', target: 'send', arg_mapping: {} }],
  loops: {},
}

async function resetRules(request: APIRequestContext) {
  const r = await request.put('/api/v2/company-rules', { headers: AUTH, data: { yaml: 'rules: []\n', comment: 'e2e reset' } })
  expect(r.status(), await r.text()).toBe(200)
}

test.beforeEach(async ({ page }) => {
  await loginViaUi(page)
})

test('company rules: validate, preview, save, blocked flow and the node note in the editor', async ({ page, request }) => {
  const created = await request.post('/api/v2/flows', { data: FLOW, headers: AUTH })
  expect(created.status(), await created.text()).toBe(201)
  const published = await request.post(`/api/v2/flows/${FLOW.id}/publish`, { headers: AUTH, data: { note: 'e2e' } })
  expect(published.status(), await published.text()).toBe(200)
  try {
    await page.getByTestId('nav-settings-company-rules').click()
    await expect(page.getByTestId('company-rules-page')).toBeVisible()

    const editor = page.getByTestId('company-rules-editor')
    await editor.fill('rules: [{id: x, kind: allow}]')
    await page.getByTestId('validate-rules').click()
    await expect(page.getByTestId('rules-check')).toContainText('kind')  // refused: "allow" is not a rule kind

    await editor.fill(RULES)
    await page.getByTestId('validate-rules').click()
    await expect(page.getByTestId('rules-check')).toHaveText('Valid: 1 rule(s).')
    await page.getByTestId('preview-rules').click()
    const row = page.getByTestId('preview-row').filter({ hasText: FLOW.id })
    await expect(row).toContainText('Blocked by company rule')
    await expect(row).toContainText('competitor-domains')

    await page.getByTestId('rules-comment').fill('e2e: block the competitor')
    await page.getByTestId('save-rules').click()
    await expect(page.getByTestId('company-rules-notice')).toContainText('is active')
    await expect(page.getByTestId('blocked-flow').filter({ hasText: FLOW.id })).toBeVisible()
    await expect(page.getByTestId('company-rules-history')).toContainText('e2e: block the competitor')

    await page.goto(`/flows/${FLOW.id}`)
    await page.getByTestId('flow-node-send').dblclick()
    const notes = page.getByTestId('company-rule-notes')
    await expect(notes).toBeVisible()
    await expect(notes.getByTestId('company-rule-note').first()).toHaveAttribute('data-effect', 'deny')
    await expect(notes).toContainText('competitor-domains')
    await expect(notes).toContainText('blocks this step')
    await page.getByTestId('flow-node-trig').dblclick()
    await expect(page.getByTestId('company-rule-notes')).toContainText('No company rule applies to this node.')
  } finally {
    await resetRules(request)
  }
})

test('two-person approval: the card shows "0 of 2", one approval keeps the run waiting', async ({ page, request }) => {
  const flow = {
    id: 'two_person_e2e', name: 'Two-person e2e', entrypoint: 'trig',
    nodes: {
      trig: { id: 'trig', type: 'manual_trigger', config: {}, pinned_args: {} },
      gate: { id: 'gate', type: 'approval', pinned_args: { to: 'finance@corp.local' },
              config: { prompt: 'Pay?', required_approvers: 2, approves: { sink_node: 'send', args: ['to', 'body'] } } },
      send: { id: 'send', type: 'send_email', config: {}, pinned_args: { subject: 'Payment' } },
    },
    edges: [{ source: 'trig', target: 'gate', arg_mapping: { body: 'payload' } },
            { source: 'gate', target: 'send', arg_mapping: { to: 'to', body: 'body' } }],
    loops: {},
  }
  expect((await request.post('/api/v2/flows', { data: flow, headers: AUTH })).status()).toBe(201)
  expect((await request.post(`/api/v2/flows/${flow.id}/publish`, { headers: AUTH, data: { note: 'e2e' } })).status()).toBe(200)
  const run = await request.post(`/api/v2/flows/${flow.id}/runs`, { headers: AUTH, data: { inputs: { text: 'pay 10' } } })
  expect([200, 201, 202]).toContain(run.status())
  const runId = (await run.json()).run_id as string

  await page.goto('/approvals')
  const card = page.locator(`[data-testid="run-approval"][data-run-id="${runId}"]`)
  await expect(card.getByTestId('approval-votes')).toContainText('0 of 2', { timeout: 15000 })
  await card.getByTestId('approve').click()
  await expect(page.getByTestId('approval-decided')).toContainText('recorded (1 of 2)')
  await expect(card.getByTestId('approval-votes')).toContainText('1 of 2')
  await expect(card.getByTestId('approval-votes')).toContainText('approved by e2e-admin')
  // the same person cannot give the second approval
  await card.getByTestId('approve').click()
  await expect(card).toContainText('already approved')
  const status = await request.get(`/api/v2/flows/${flow.id}/runs/${runId}`, { headers: AUTH })
  expect((await status.json()).status).toBe('waiting')
  // one reject ends it (no second person needed to stop); leaves no waiting run behind for later specs
  const rej = await request.post(`/api/v2/flows/${flow.id}/runs/${runId}/approve`,
                                 { headers: AUTH, data: { node_id: 'gate', decision: 'reject' } })
  expect(rej.status(), await rej.text()).toBe(200)
})
