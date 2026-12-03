import { expect, test, type Page } from '@playwright/test';
import { mockApi } from './support/mock-api';

const tacticNames = ['Reconnaissance', 'Resource Development', 'Initial Access', 'Execution', 'Persistence', 'Privilege Escalation', 'Stealth', 'Defense Impairment', 'Credential Access', 'Discovery', 'Lateral Movement', 'Collection', 'Command and Control', 'Exfiltration', 'Impact'];
const tactics = tacticNames.map((name, index) => ({
  name, shortname: name.toLowerCase().replaceAll(' ', '-'), attack_id: `TA${String(index + 1).padStart(4, '0')}`,
}));
const parents = Array.from({ length: 40 }, (_, index) => ({
  attack_id: `T${1000 + index}`, name: `Technique ${index + 1}`, description: 'Layout regression fixture.',
  platforms: ['Windows'], tactics: tactics.map(tactic => tactic.shortname), is_subtechnique: false, parent_attack_id: null,
}));
const child = { ...parents[0], attack_id: 'T1000.001', name: 'Expanded sub-technique', is_subtechnique: true, parent_attack_id: 'T1000' };

test.beforeEach(async ({ page }) => {
  await mockApi(page);
  await page.route('**/api/cve/related/technique/**', route => route.fulfill({ json: [] }));
  await page.route('**/api/attack/versions', route => route.fulfill({ json: [] }));
  await page.route('**/api/attack/tactics?**', route => route.fulfill({ json: tactics }));
  await page.route('**/api/attack/techniques?**', route => route.fulfill({ json: [...parents, child] }));
  await page.route('**/api/attack/techniques/T1000?**', route => route.fulfill({ json: { ...parents[0], groups: [], data_sources: [], subtechniques: [child] } }));
});

async function openMatrix(page: Page, path = '/navigator') {
  await page.goto(path);
  await expect(page.getByTestId('attack-matrix-viewport')).toBeVisible();
  const dismiss = page.getByRole('button', { name: 'Dismiss self-test popup', exact: true });
  if (await dismiss.isVisible()) await dismiss.click();
}

for (const width of [931, 1280, 1920]) {
  test(`Navigator fits its viewport and all columns can be recovered at ${width}px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 800 });
    await openMatrix(page);
    const viewport = page.getByTestId('attack-matrix-viewport');
    const canvas = page.getByTestId('attack-matrix-canvas');
    await expect(viewport).toBeVisible();
    await expect(page.getByTestId('matrix-tactic-header')).toHaveCount(15);
    const bounds = await viewport.boundingBox();
    expect(bounds!.height).toBeGreaterThan(300);
    expect(bounds!.y + bounds!.height).toBeLessThanOrEqual(800);
    await expect.poll(() => page.getByTestId('app-route-scroll').evaluate(el => el.scrollHeight - el.clientHeight)).toBeLessThanOrEqual(1);
    await page.getByRole('button', { name: 'Fit width', exact: true }).click();
    const fitted = await canvas.boundingBox();
    expect(fitted!.x).toBeGreaterThanOrEqual(bounds!.x);
    expect(fitted!.x + fitted!.width).toBeLessThanOrEqual(bounds!.x + bounds!.width);
    const headersFit = await page.getByTestId('matrix-tactic-header').evaluateAll(headers => headers.every(header => {
      const bounds = header.getBoundingClientRect();
      return [...header.children].every(child => {
        const rect = child.getBoundingClientRect();
        return rect.top >= bounds.top && rect.bottom <= bounds.bottom;
      });
    }));
    expect(headersFit).toBe(true);
    await page.getByRole('button', { name: 'Reset view', exact: true }).click();
    await expect(page.getByLabel('Matrix zoom')).toHaveText('82%');
  });
}

test('ordinary wheel pans without zooming, bounded panning and reset retain access to the matrix', async ({ page }) => {
  await openMatrix(page);
  const viewport = page.getByTestId('attack-matrix-viewport');
  const canvas = page.getByTestId('attack-matrix-canvas');
  await expect(viewport).toBeVisible();
  const bounds = (await viewport.boundingBox())!;
  const initial = (await canvas.boundingBox())!;
  await page.mouse.move(bounds.x + bounds.width / 2, bounds.y + bounds.height / 2);
  await page.mouse.wheel(0, 200);
  await expect.poll(async () => (await canvas.boundingBox())!.y).toBeLessThan(initial.y);
  await expect(page.getByLabel('Matrix zoom')).toHaveText('82%');
  await page.mouse.wheel(100000, 100000);
  await expect.poll(async () => (await canvas.boundingBox())!.x).toBeLessThan(initial.x);
  const bottomRight = (await canvas.boundingBox())!;
  expect(bottomRight.x + bottomRight.width).toBeGreaterThanOrEqual(bounds.x + bounds.width - 17);
  expect(bottomRight.y + bottomRight.height).toBeGreaterThanOrEqual(bounds.y + bounds.height - 17);
  await page.getByRole('button', { name: 'Zoom in', exact: true }).click();
  await expect(page.getByLabel('Matrix zoom')).toHaveText('98%');
  await page.getByRole('button', { name: 'Reset view', exact: true }).click();
  await expect.poll(async () => Math.round((await canvas.boundingBox())!.x)).toBe(Math.round(initial.x));
  await expect.poll(async () => Math.round((await canvas.boundingBox())!.y)).toBe(Math.round(initial.y));
});

test('selection badges and sub-technique controls fit; opening details and resizing preserve the viewport', async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await openMatrix(page);
  await page.getByRole('button', { name: 'T1000 Technique 1', exact: true }).first().click();
  await expect(page.getByRole('button', { name: '✓ In my TTPs', exact: true })).toBeVisible();
  await expect(page.getByTestId('matrix-tactic-header').first()).toContainText('1↑');
  await page.getByTestId('matrix-tactic-header').first().getByRole('button').click();
  await expect(page.getByRole('button', { name: 'T1000.001 Expanded sub-technique', exact: true }).first()).toBeVisible();
  expect(await page.getByTestId('matrix-tactic-header').first().evaluate(header => {
    const bounds = header.getBoundingClientRect();
    return [...header.children].every(child => {
      const rect = child.getBoundingClientRect();
      return rect.top >= bounds.top && rect.bottom <= bounds.bottom;
    });
  })).toBe(true);
  await page.setViewportSize({ width: 1280, height: 720 });
  await page.getByRole('button', { name: 'Fit width', exact: true }).click();
  const viewport = (await page.getByTestId('attack-matrix-viewport').boundingBox())!;
  const canvas = (await page.getByTestId('attack-matrix-canvas').boundingBox())!;
  expect(viewport.y + viewport.height).toBeLessThanOrEqual(720);
  expect(canvas.x + canvas.width).toBeLessThanOrEqual(viewport.x + viewport.width);
});

test('Attack Simulation also keeps the shared matrix within the viewport', async ({ page }) => {
  await page.setViewportSize({ width: 1280, height: 800 });
  await openMatrix(page, '/attack-simulation');
  await expect(page.getByTestId('matrix-tactic-header')).toHaveCount(15);
  await page.getByRole('button', { name: 'Fit width', exact: true }).click();
  const bounds = (await page.getByTestId('attack-matrix-viewport').boundingBox())!;
  expect(bounds.height).toBeGreaterThan(200);
  expect(bounds.y + bounds.height).toBeLessThanOrEqual(800);
});
