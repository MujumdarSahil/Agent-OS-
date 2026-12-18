// 5.7b first-run checklist (MOCK: real uvicorn backend, FileStorage, AGENTOS_MOCK_LLM=1).
// Progress is saved per user on the server: tick a step, reload, it is still ticked; hide the checklist, reload,
// it stays hidden; "Show checklist" brings it back. Steps already done on the server (auto) have no checkbox.

import { test, expect } from '@playwright/test'
import { loginViaUi } from './login'

test('onboarding checklist: tick persists across reload, hide and show again', async ({ page }) => {
  await loginViaUi(page)
  await page.goto('/')
  const list = page.getByTestId('onboarding-checklist')
  await expect(list).toBeVisible()
  await expect(list.locator('ol > li')).toHaveCount(4)
  const progress = page.getByTestId('onboarding-progress')
  await expect(progress).toHaveText(/^\d of 4 done$/)
  const before = Number((await progress.textContent())!.split(' ')[0])

  // the first step that is not done yet and can be ticked by hand
  const ids = ['connect_model', 'demo_flow', 'install_pack', 'setup_approvals']
  let target = ''
  for (const id of ids) {
    const done = await page.getByTestId(`onboarding-step-${id}`).getAttribute('data-done')
    if (done === 'false' && await page.getByTestId(`onboarding-mark-${id}`).count()) { target = id; break }
  }
  expect(target, 'a step left to tick on a fresh e2e server').not.toBe('')

  await page.getByTestId(`onboarding-mark-${target}`).click() // controlled checkbox: the state flips after the save
  await expect(page.getByTestId(`onboarding-step-${target}`)).toHaveAttribute('data-done', 'true')
  await expect(progress).toHaveText(`${before + 1} of 4 done`)

  await page.reload()
  await expect(page.getByTestId(`onboarding-step-${target}`)).toHaveAttribute('data-done', 'true')
  await expect(page.getByTestId(`onboarding-mark-${target}`)).toBeChecked()

  // every step links to its page
  await page.getByTestId('onboarding-step-install_pack').getByRole('link').click()
  await expect(page).toHaveURL(/\/packs$/)
  await page.goto('/')

  await page.getByTestId('onboarding-dismiss').click()
  await expect(list).toBeHidden()
  await page.reload()
  await expect(page.getByTestId('sidebar-nav')).toBeVisible()
  await expect(page.getByTestId('onboarding-show')).toBeVisible()
  await expect(list).toBeHidden()

  await page.getByTestId('onboarding-show').click()
  await expect(list).toBeVisible()
  await expect(page.getByTestId(`onboarding-step-${target}`)).toHaveAttribute('data-done', 'true')

  // leave the shared e2e admin as it was for later specs
  await page.getByTestId(`onboarding-mark-${target}`).click()
  await expect(progress).toHaveText(`${before} of 4 done`)
})
