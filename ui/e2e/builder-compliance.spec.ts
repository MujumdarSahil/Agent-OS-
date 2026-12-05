// 6.3 compliance UI (MOCK: real uvicorn backend, FileStorage, AGENTOS_MOCK_LLM=1):
// Data map page (filter, JSON/CSV exports), Compliance report (disclaimer, HTML/PDF download),
// Retention settings & sweep, and Right-to-erasure preview/confirm/verify audit log.

import { test, expect } from '@playwright/test'
import { loginViaUi } from './login'
import { E2E_TOKEN } from '../playwright.builder.config'

const AUTH = { Authorization: `Bearer ${E2E_TOKEN}` }

test.beforeEach(async ({ page }) => {
  await loginViaUi(page)
})

test('Compliance: data map, report HTML/PDF, retention, and right-to-erasure', async ({ page, request }) => {
  test.setTimeout(120000)
  const suffix = Date.now()
  const flowId = `e2e_comp_flow_${suffix}`
  const synthEmail = `e2e.synth.${suffix}@example.test`

  // Create & publish a flow via API
  const flowBody = {
    id: flowId,
    name: `Compliance Flow ${suffix}`,
    entrypoint: 'hook',
    nodes: {
      hook: { id: 'hook', type: 'webhook_trigger', config: {} },
      llm1: { id: 'llm1', type: 'llm', config: { model: 'groq/openai/gpt-oss-20b' } },
      gate: { id: 'gate', type: 'approval', config: { prompt: 'Send?', approves: { sink_node: 'send', args: ['body'] } } },
      send: { id: 'send', type: 'send_email', config: {}, pinned_args: { to: 'team@corp.local' } },
    },
    edges: [
      { source: 'hook', target: 'llm1', arg_mapping: { prompt: 'payload' } },
      { source: 'llm1', target: 'gate', arg_mapping: { body: 'completion' } },
      { source: 'gate', target: 'send', arg_mapping: { body: 'body' } },
    ],
  }
  expect((await request.post('/api/v2/flows', { headers: AUTH, data: flowBody })).status()).toBe(201)
  expect((await request.post(`/api/v2/flows/${flowId}/publish`, { headers: AUTH, data: { note: 'e2e pub' } })).status()).toBe(200)

  // Start a run carrying a synthetic identifier and wait for run_started event
  const runRes = await request.post(`/api/v2/flows/${flowId}/runs`, {
    headers: AUTH,
    data: { inputs: { customer_email: synthEmail }, version: 1 },
  })
  expect(runRes.status()).toBe(201)
  const { run_id: runId } = await runRes.json()
  await expect.poll(async () => {
    const evs = await (await request.get(`/api/v2/flows/${flowId}/runs/${runId}/events`, { headers: AUTH })).json()
    return Array.isArray(evs) && evs.some((e: { type: string }) => e.type === 'run_started')
  }, { timeout: 15000 }).toBe(true)

  // 1. Data map page
  await page.getByTestId('nav-data-map').click()
  await expect(page.getByTestId('data-map-page')).toBeVisible()
  await expect(page.getByTestId('datamap-table')).toContainText('team@corp.local')
  await page.getByTestId('datamap-flow-filter').selectOption(flowId)
  await expect(page.getByTestId('datamap-table')).toContainText(flowId)

  const [csvResp] = await Promise.all([
    page.waitForResponse(r => r.url().includes('/api/v2/compliance/data-map/export') && r.url().includes('format=csv')),
    page.getByTestId('datamap-export-csv').click(),
  ])
  expect(csvResp.status()).toBe(200)

  // 2. Compliance Report tab
  await page.getByTestId('nav-compliance').click()
  await expect(page.getByTestId('compliance-page')).toBeVisible()
  await expect(page.getByTestId('compliance-disclaimer')).toContainText('NOT a formal certification')
  await expect(page.getByTestId('report-audit-status')).toContainText(/ok|empty/)

  const [pdfResp] = await Promise.all([
    page.waitForResponse(r => r.url().includes('/api/v2/compliance/report') && r.url().includes('format=pdf')),
    page.getByTestId('report-download-pdf').click(),
  ])
  expect(pdfResp.status()).toBe(200)

  // 3. Retention tab
  await page.getByTestId('tab-compliance-retention').click()
  await expect(page.getByTestId('retention-run-data-days')).toHaveValue('90')
  await page.getByTestId('retention-save').click()
  await page.getByTestId('retention-run-now').click()
  await expect(page.getByTestId('retention-sweep-result')).toBeVisible()

  // 4. Right-to-erasure tab
  await page.getByTestId('tab-compliance-erasure').click()
  await page.getByTestId('erasure-identifier-input').fill(synthEmail)
  await page.getByTestId('erasure-preview-btn').click()
  await expect(page.getByTestId('erasure-preview-card')).toBeVisible()
  await expect(page.getByTestId('erasure-matches-table')).toContainText('runs')

  await page.getByTestId('erasure-confirm-checkbox').check()
  await page.getByTestId('erasure-execute-btn').click()
  await expect(page.getByTestId('erasure-result-card')).toContainText('erasure performed')

  // Verify identifier never appears in audit log export
  const auditExport = await request.get('/api/v2/audit/export', { headers: AUTH })
  expect(auditExport.status()).toBe(200)
  expect(await auditExport.text()).not.toContain(synthEmail)
})
