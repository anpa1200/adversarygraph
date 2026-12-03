import { expect, test } from '@playwright/test';
import { mockApi } from './support/mock-api';

test('recheck never replays a saved-layer write after a lost response', async ({ page }) => {
  await mockApi(page);
  await page.route('**/api/attack/versions', route => route.fulfill({ json: [] }));
  await page.route('**/api/cve/related/technique/T1595?*', route => route.fulfill({ json: [] }));
  await page.route('**/api/attack/techniques/T1595?*', route => route.fulfill({ json: {
    attack_id: 'T1595', name: 'Active Scanning', description: '', platforms: [],
    tactics: ['reconnaissance'], data_sources: [], is_subtechnique: false,
  } }));
  let writes = 0;
  await page.route('**/api/layers', async route => {
    if (route.request().method() === 'POST') {
      writes++;
      await route.abort('connectionreset');
    } else {
      await route.fulfill({ json: [] });
    }
  });
  await page.route('**/api/system/selftest', route => route.fulfill({ json: { status: 'ok', checks: [] } }));
  await page.goto('/navigator');
  await page.getByText('Active Scanning', { exact: true }).click();
  await page.getByRole('button', { name: /Save layer/ }).click();
  await page.getByPlaceholder('e.g. MuddyWater CTI analysis').fill('Lost response regression');
  await page.getByRole('button', { name: 'Save', exact: true }).click();
  await expect(page.getByText('API request failed', { exact: true })).toBeVisible();
  expect(writes).toBe(1);
  await page.getByRole('button', { name: 'Recheck', exact: true }).click();
  await expect(page.getByText(/failed action was not replayed/)).toBeVisible();
  expect(writes).toBe(1);
  await expect(page.getByRole('heading', { name: 'Save layer', exact: true })).toBeVisible();
  await expect(page.getByText('Check passed', { exact: true })).toHaveCount(0);
});
