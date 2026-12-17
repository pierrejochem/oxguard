// @ts-check
// Automated accessibility checks on every screen and dialog, both themes (demo data).
const { test, expect } = require('@playwright/test');
const AxeBuilder = require('@axe-core/playwright').default;

const PAGES = ['overview', 'jails', 'jails/sshd', 'bans', 'firewall', 'filters', 'config', 'settings'];

async function check(page, label) {
  // let entrance animations finish, axe would otherwise measure half-transparent text
  await page.waitForFunction(() => document.getAnimations().every((a) => a.playState !== 'running' || a.effect?.getTiming().iterations === Infinity));
  const r = await new AxeBuilder({ page }).analyze();
  const bad = r.violations.filter((v) => v.impact === 'serious' || v.impact === 'critical');
  expect(bad.map((v) => `${v.id}: ${v.nodes.slice(0, 3).map((n) => n.target.join(' ')).join(', ')}`), label).toEqual([]);
}
async function open(page, hash, theme) {
  await page.addInitScript((t) => { localStorage.setItem('oxguard.theme', t); localStorage.setItem('oxguard.refresh', '0'); }, theme);
  await page.goto('/?mock=1#/' + hash);
  await expect(page.getByRole('heading', { level: 1 })).toBeVisible();
  await expect(page.locator('.skeleton')).toHaveCount(0);
}

for (const theme of ['dark', 'light']) {
  for (const [name, size] of /** @type {const} */ ([['desktop', { width: 1440, height: 900 }], ['phone', { width: 390, height: 844 }]])) {
    test.describe(`${theme} ${name}`, () => {
      test.use({ viewport: size });
      for (const p of PAGES) test(`page ${p}`, async ({ page }) => { await open(page, p, theme); await check(page, p); });
    });
  }
  test(`${theme} dialogs`, async ({ page }) => {
    await open(page, 'bans', theme);
    await page.locator('tbody tr').first().getByRole('button', { name: /^Unban / }).click();
    await check(page, 'confirm');
    await page.keyboard.press('Escape');
    await page.locator('tbody tr').first().getByRole('button', { name: /^Log lines/ }).click();
    await check(page, 'log lines');
    await page.keyboard.press('Escape');
    await page.locator('tbody tr').first().getByRole('button', { name: /^WHOIS for / }).click();
    await expect(page.getByRole('dialog').getByText('Example Hosting B.V.')).toBeVisible();
    await check(page, 'whois');
    await page.keyboard.press('Escape');
    await page.keyboard.press('Control+k');
    await check(page, 'palette');
    await page.keyboard.press('Escape');
    await page.goto('/#/config?new=1');
    await expect(page.getByRole('dialog', { name: 'New jail' })).toBeVisible();
    await check(page, 'new jail');
  });
}

test('phone filter sheet', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await open(page, 'bans', 'light');
  await page.getByRole('button', { name: 'Filters' }).click();
  await check(page, 'filter sheet');
});

test('reduced motion and forced colors still render the shell', async ({ page }) => {
  await page.emulateMedia({ reducedMotion: 'reduce', forcedColors: 'active' });
  await open(page, 'bans', 'dark');
  await expect(page.getByRole('navigation', { name: 'Main' })).toBeVisible();
  await expect(page.locator('tbody tr')).toHaveCount(10);
});
