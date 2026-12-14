import { expect, test, type Page } from '@playwright/test';
import { mockApi } from './support/mock-api';

async function mockMember(page: Page, currentUser: () => string, extra: Record<string, unknown> = {}) {
  await page.route('**/api/auth/status', route => route.fulfill({
    json: { auth_enabled: true, native_login_enabled: true, user_count: 2, bootstrap_required: false },
  }));
  await page.route('**/api/auth/me', route => route.fulfill({
    json: {
      auth_enabled: true,
      user_id: currentUser(),
      name: 'Analyst',
      roles: ['viewer'],
      permissions: ['read', 'run_analysis'],
      modules: ['discover', 'threat_radar', 'asset_surface', 'malware_analysis', 'virustotal'],
      ...extra,
    },
  }));
}

test.beforeEach(async ({ page }) => {
  await mockApi(page);
});

test('a member can hide and restore shortcuts without changing permissions or workspace state', async ({ page }) => {
  let account = 'member-one';
  await mockMember(page, () => account, {
    deployment_modules: ['discover', 'threat_radar', 'asset_surface', 'emb3d', 'malware_analysis'],
    disabled_deployment_modules: ['malware_analysis'],
  });
  const writes: string[] = [];
  page.on('request', request => {
    if (new URL(request.url()).pathname.startsWith('/api/') && !['GET', 'HEAD', 'OPTIONS'].includes(request.method())) writes.push(request.url());
  });
  await page.goto('/discover');
  const sidebar = page.getByRole('navigation', { name: 'Primary' });
  const home = page.getByRole('main');
  await expect(sidebar.getByRole('link', { name: 'Asset Surface' })).toBeVisible();
  await expect(home.getByRole('link', { name: /Asset Surface/ })).toBeVisible();

  await sidebar.getByRole('link', { name: 'My modules' }).click();
  const asset = page.getByRole('checkbox', { name: 'Asset Surface' });
  await expect(asset).toBeChecked();
  await expect(page.getByRole('checkbox', { name: 'Malware Analysis' })).toHaveCount(0); // disabled globally
  await expect(page.getByRole('checkbox', { name: 'VirusTotal Lookup' })).toHaveCount(0); // uninstalled
  await expect(page.getByRole('checkbox', { name: 'EMB3D' })).toHaveCount(0); // not granted
  await expect(sidebar.getByRole('link', { name: 'Admin Panel' })).toHaveCount(0);
  await asset.uncheck();
  await expect(sidebar.getByRole('link', { name: 'Asset Surface' })).toHaveCount(0);
  await sidebar.getByRole('link', { name: 'Discover' }).click();
  await expect(home.getByRole('link', { name: /Asset Surface/ })).toHaveCount(0);
  await page.reload();
  await expect(home.getByRole('link', { name: /Threat Radar/ })).toBeVisible();
  await expect(home.getByRole('link', { name: /Asset Surface/ })).toHaveCount(0);

  await page.goto('/asset-surface');
  await expect(page.getByRole('heading', { name: /asset.*surface/i }).first()).toBeVisible();

  account = 'member-two';
  await page.goto('/my-modules');
  await expect(asset).toBeChecked();
  account = 'member-one';
  await page.reload();
  await expect(asset).not.toBeChecked();
  await page.getByRole('button', { name: 'Reset my view' }).click();
  await expect(asset).toBeChecked();
  await expect(sidebar.getByRole('link', { name: 'Asset Surface' })).toBeVisible();
  expect(writes).toEqual([]);
});

test('the existing sign-in-off deployment uses a browser-only view', async ({ page }) => {
  await page.goto('/discover');
  const sidebar = page.getByRole('navigation', { name: 'Primary' });
  await sidebar.getByRole('link', { name: 'My modules' }).click();
  await page.getByRole('checkbox', { name: 'Threat Radar' }).uncheck();
  await sidebar.getByRole('link', { name: 'Discover' }).click();
  await expect(page.getByRole('heading', { name: 'Discover Intelligence' })).toBeVisible();
  await expect(sidebar.getByRole('link', { name: 'Threat Radar' })).toHaveCount(0);
  await expect(page.getByRole('main').getByRole('button', { name: /^Threat radar/i })).toHaveCount(0);
  await expect(page.getByRole('main').getByRole('button', { name: /^Map asset surface/i })).toBeVisible();
  await page.reload();
  await expect(page.getByRole('heading', { name: 'Discover Intelligence' })).toBeVisible();
  await expect(sidebar.getByRole('link', { name: 'Threat Radar' })).toHaveCount(0);
});

test('members without analysis permissions cannot enable modules from My modules', async ({ page }) => {
  await mockMember(page, () => 'readonly', { permissions: ['read'] });
  await page.goto('/my-modules');
  await expect(page.getByText('No configurable modules are available to this account.')).toBeVisible();
  await expect(page.getByRole('checkbox')).toHaveCount(0);
});
