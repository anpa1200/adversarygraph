import { expect, test } from '@playwright/test';
import { mockApi } from './support/mock-api';

const options = [
  ['Light', 'light', 'light'],
  ['New Dark', 'new-dark', 'dark'],
  ['New Light', 'new-light', 'light'],
  ['Dark', 'dark', 'dark'],
] as const;

test('four appearance options persist and keep workspace controls intact', async ({ page }) => {
  await mockApi(page);
  await page.goto('/discover');
  const root = page.locator('html');
  const trigger = page.locator('summary').filter({ hasText: 'Appearance' });
  await expect(root).toHaveAttribute('data-appearance', 'dark');
  for (const [label, key, scheme] of options) {
    await trigger.click();
    const group = page.getByRole('group', { name: 'Appearance options' });
    await expect(group.getByRole('button')).toHaveCount(4);
    await group.getByRole('button', { name: label, exact: true }).click();
    await expect(root).toHaveAttribute('data-appearance', key);
    await expect(root).toHaveCSS('color-scheme', scheme);
    await expect(trigger).toBeFocused();
    await expect(page.getByRole('heading', { name: 'Discover Intelligence' })).toBeVisible();
    if (key === 'new-dark' || key === 'new-light') {
      await expect(page.getByRole('heading', { name: 'Threat intelligence that turns into detection.' })).toBeVisible();
      await expect(page.locator('.app-main')).toHaveCSS('background-color',
        key === 'new-dark' ? 'rgb(21, 21, 21)' : 'rgb(245, 245, 244)');
    }
    await page.reload();
    await expect(root).toHaveAttribute('data-appearance', key);
    await expect(trigger).toContainText(label);
  }
});

test('new layout remains usable on a narrow viewport', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await mockApi(page);
  await page.goto('/discover');
  const trigger = page.locator('summary').filter({ hasText: 'Appearance' });
  await trigger.focus();
  await trigger.press('Enter');
  await page.getByRole('button', { name: 'New Light', exact: true }).click();
  await page.getByRole('button', { name: /Search actors, techniques, or reports/ }).click();
  const search = page.getByPlaceholder('Search actor, alias, TTP, report, publisher, or evidence...');
  await expect(search).toBeVisible();
  await search.press('Escape');
  await expect(search).toBeHidden();
  const navigation = page.getByRole('button', { name: 'Navigation', exact: true });
  await navigation.click();
  await expect(navigation).toHaveAttribute('aria-expanded', 'true');
  await page.getByRole('navigation', { name: 'Primary' }).getByRole('link', { name: 'CVE Library' }).click();
  await expect(page).toHaveURL(/cve/);
  await expect(navigation).toHaveAttribute('aria-expanded', 'false');
  await expect(page.locator('html')).toHaveAttribute('data-appearance', 'new-light');
  expect(await page.locator('body').evaluate(body => body.scrollWidth)).toBeLessThanOrEqual(390);
});

test('unknown stored preferences select original dark without crashing', async ({ page }) => {
  await mockApi(page);
  await page.addInitScript(() => localStorage.setItem('adversarygraph.appearance.v1', 'unknown'));
  await page.goto('/discover');
  await expect(page.locator('html')).toHaveAttribute('data-appearance', 'dark');
  const trigger = page.locator('summary').filter({ hasText: 'Appearance' });
  await trigger.click();
  await page.getByRole('button', { name: 'Dark', exact: true }).press('Escape');
  await expect(page.getByRole('group', { name: 'Appearance options' })).toBeHidden();
  await expect(trigger).toBeFocused();
});
