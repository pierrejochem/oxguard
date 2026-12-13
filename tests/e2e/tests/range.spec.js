// @ts-check
// Overview: selecting a range on the "Failures and bans" chart and reading its log entries (demo data).
const { test, expect } = require('@playwright/test');

const chart = (page) => page.getByRole('img', { name: /^Failures and bans over time/ });
const bar = (page) => page.getByTestId('range-summary');
const entries = (page) => page.getByRole('region', { name: 'Log entries' });
const rows = (page) => entries(page).locator('tbody tr');
const pagerText = (page) => entries(page).getByRole('navigation', { name: 'Pagination' }).locator('span').first();
const from = (page) => page.getByRole('combobox', { name: 'From' });
const to = (page) => page.getByRole('combobox', { name: 'To' });
const counts = async (page) => {
  const m = /: (\d+) failures, (\d+) bans/.exec((await bar(page).textContent()) || '');
  return m ? { failures: Number(m[1]), bans: Number(m[2]) } : null;
};

async function open(page, { refresh = 0, width = 1440, height = 900 } = {}) {
  await page.setViewportSize({ width, height });
  await page.addInitScript((r) => localStorage.setItem('oxguard.refresh', String(r)), refresh);
  await page.goto('/?mock=1#/overview');
  await expect(rows(page).first()).toBeVisible();
}
/** Drag across the chart between two fractions of its width. */
async function drag(page, a, b) {
  const box = await chart(page).boundingBox();
  if (!box) throw new Error('no chart');
  await page.mouse.move(box.x + box.width * a, box.y + box.height / 2);
  await page.mouse.down();
  await page.mouse.move(box.x + box.width * b, box.y + box.height / 2, { steps: 5 });
  await page.mouse.up();
}

/** Serve the demo backend with a small server limit and a counter of history requests. */
async function instrumented(page, limit = 5000) {
  await page.route('**/assets/mock.js', async (route) => {
    const res = await route.fetch();
    const body = (await res.text())
      .replace('out.slice(0, 5000)', `out.slice(0, ${limit})`)
      .replace('function history(from, to, window) {', 'function history(from, to, window) { globalThis.__history = (globalThis.__history || 0) + 1;');
    await route.fulfill({ response: res, body });
  });
}
const requests = (page) => page.evaluate(() => globalThis.__history);

test('the summary counts the chart, not just the entries the server sent', async ({ page }) => {
  await instrumented(page, 20);
  await open(page);
  const m = /(\d+) failures and (\d+) bans/.exec((await chart(page).getAttribute('aria-label')) || '');
  expect(await counts(page)).toEqual({ failures: Number(m?.[1]), bans: Number(m?.[2]) });
  await expect(entries(page)).toContainText(/newest 20 of \d+/);
});

test('a selection in the past is not fetched again on every refresh', async ({ page }) => {
  await instrumented(page);
  await open(page, { refresh: 1 });
  await from(page).selectOption({ index: 5 });
  await to(page).selectOption({ index: 14 });
  await page.waitForTimeout(800);
  const before = await requests(page);
  await page.waitForTimeout(2500);
  expect(await requests(page)).toBe(before);
});

test('quick keyboard steps ask the server once', async ({ page }) => {
  await instrumented(page);
  await open(page);
  const before = await requests(page);
  await chart(page).focus();
  for (let i = 0; i < 8; i++) await page.keyboard.press('Shift+ArrowLeft');
  await page.waitForTimeout(800);
  expect((await requests(page)) - before).toBe(1);
  await page.keyboard.press('Escape');
  await page.waitForTimeout(800);
  const cleared = await requests(page);
  await page.keyboard.press('Escape'); // nothing left to clear
  await page.waitForTimeout(800);
  expect(await requests(page)).toBe(cleared);
});

test('only a selection is announced, not every refresh', async ({ page }) => {
  await open(page, { refresh: 1 });
  await expect(bar(page)).not.toHaveAttribute('aria-live', /.*/);
  const said = page.getByTestId('range-announce');
  await expect(said).toHaveAttribute('aria-live', 'polite');
  await page.waitForTimeout(2500);
  await expect(said).toHaveText('');
  await drag(page, 0.55, 0.75);
  await expect(said).toHaveText(/^\d\d:\d\d to \d\d:\d\d: /);
});

test('a selection that left the chart window is dropped', async ({ page }) => {
  await page.clock.install();
  await open(page, { refresh: 10 });
  await from(page).selectOption({ index: 5 });
  await expect(bar(page)).toHaveText(/^\d\d:\d\d to/);
  await page.clock.fastForward('02:00:00');
  await page.clock.runFor(30000);
  await expect(bar(page)).toHaveText(/^Whole window:/);
  await expect(from(page)).not.toHaveValue('');
});

test('a late answer for the old window does not replace the new one', async ({ page }) => {
  await page.route('**/assets/mock.js', async (route) => {
    const res = await route.fetch();
    // answers for the one hour window arrive late from the second one on
    const body = (await res.text()).replace('export async function handle(method, path, body) {',
      "export async function handle(method, path, body) { if (path === '/timeseries?window=3600') { const n = (globalThis.__ts = (globalThis.__ts || 0) + 1); if (n > 2 && n % 2 === 0) await new Promise((r) => setTimeout(r, 1500)); }");
    await route.fulfill({ response: res, body });
  });
  await open(page, { refresh: 2 });
  await page.waitForFunction(() => globalThis.__ts >= 4 && globalThis.__ts % 2 === 0, null, { timeout: 15000 });
  await page.waitForTimeout(400);
  await page.evaluate(() => localStorage.setItem('oxguard.refresh', '0'));
  await page.locator('.segmented label', { hasText: '6h' }).click();
  await page.waitForTimeout(3000);
  const range = Number(await to(page).locator('option').last().getAttribute('value')) - Number(await from(page).locator('option').first().getAttribute('value'));
  expect(range).toBeGreaterThan(5 * 3600);
});

test('without a selection the entries cover the whole window and match the chart', async ({ page }) => {
  await open(page);
  await expect(bar(page)).toHaveText(/^Whole window: \d+ failures, \d+ bans$/);
  const tile = page.locator('.stat', { hasText: 'Failures, last hour' }).locator('.stat-value');
  expect((await counts(page))?.failures).toBe(Number((await tile.textContent())?.replace(/\D/g, '')));
  await expect(entries(page).getByRole('button', { name: /^all / })).toBeVisible();
  await expect(rows(page).filter({ hasText: /Failed password|GET |SASL|password mismatch/ }).first()).toBeVisible();
  await expect(page.getByRole('button', { name: 'Clear selection' })).toBeDisabled();
});

test('dragging selects a range, clearing returns to the whole window', async ({ page }) => {
  await open(page);
  const whole = await counts(page);
  await drag(page, 0.55, 0.75);
  await expect(bar(page)).toHaveText(/^\d\d:\d\d to \d\d:\d\d: \d+ failures, \d+ bans$/);
  await expect(page.locator('.chart .sel')).toHaveCount(1);
  const part = await counts(page);
  expect(part.failures).toBeGreaterThan(0);
  expect(part.failures).toBeLessThan(whole.failures);
  await expect(entries(page).getByRole('button', { name: `failure ${part.failures}` })).toBeVisible();
  await expect(entries(page).getByRole('button', { name: `ban ${part.bans}`, exact: true })).toBeVisible();

  await page.getByRole('button', { name: 'Clear selection' }).click();
  await expect(bar(page)).toHaveText(/^Whole window:/);
  await expect(page.locator('.chart .sel')).toHaveCount(0);
});

test('one click selects a single minute', async ({ page }) => {
  await open(page);
  await chart(page).click({ position: { x: 400, y: 100 } });
  await expect(bar(page)).toHaveText(/^\d\d:\d\d to/);
  const a = await from(page).inputValue(), b = await to(page).inputValue();
  expect(Number(b) - Number(a)).toBe(60);
});

test('the keyboard extends and clears the selection', async ({ page }) => {
  await open(page);
  await chart(page).focus();
  for (const k of ['ArrowLeft', 'ArrowLeft', 'Shift+ArrowLeft', 'Shift+ArrowLeft']) await page.keyboard.press(k);
  await expect(bar(page)).toHaveText(/^\d\d:\d\d to/);
  expect(Number(await to(page).inputValue()) - Number(await from(page).inputValue())).toBe(180);
  await page.keyboard.press('Escape');
  await expect(bar(page)).toHaveText(/^Whole window:/);
  await page.keyboard.press('Enter');
  await expect(bar(page)).toHaveText(/^\d\d:\d\d to/);
});

test('From and To select without dragging', async ({ page }) => {
  await open(page);
  await from(page).selectOption({ index: 30 });
  await to(page).selectOption({ index: 39 });
  await expect(bar(page)).toHaveText(/^\d\d:\d\d to/);
  expect(Number(await to(page).inputValue()) - Number(await from(page).inputValue())).toBe(600);
  // an end before the start moves the start along
  await to(page).selectOption({ index: 10 });
  expect(Number(await to(page).inputValue()) - Number(await from(page).inputValue())).toBe(60);
});

test('the selection and the chart focus survive the refresh, a new window clears it', async ({ page }) => {
  await open(page, { refresh: 1 });
  await chart(page).focus();
  await page.keyboard.press('Shift+ArrowLeft');
  await expect(bar(page)).toHaveText(/^\d\d:\d\d to/);
  const before = await bar(page).textContent();
  await page.waitForTimeout(2500);
  await expect(bar(page)).toHaveText(before);
  await expect(chart(page)).toBeFocused();
  await page.locator('.segmented label', { hasText: '6h' }).click();
  await expect(bar(page)).toHaveText(/^Whole window:/);
});

test('search filters the entries by log text', async ({ page }) => {
  await open(page);
  await page.getByRole('searchbox', { name: 'Search log entries' }).fill('jail:sshd password');
  await expect(rows(page).first()).toContainText('sshd');
  for (const r of await rows(page).all()) await expect(r).toContainText(/password/i);
  await page.getByRole('searchbox', { name: 'Search log entries' }).fill('no-such-text');
  await expect(entries(page)).toContainText('No entries');
});

for (const width of [1440, 1024, 768, 390]) {
  test(`log line and address stay on one line at ${width}px`, async ({ page }) => {
    await open(page, { width });
    const line = entries(page).locator('.logline').first();
    const height = () => line.evaluate((e) => e.getBoundingClientRect().height);
    expect(await height()).toBeLessThan(30);
    const ip = rows(page).first().locator('td[data-label="IP"] > *');
    expect(await ip.evaluate((e) => e.getBoundingClientRect().height)).toBeLessThan(30);
    expect(await line.evaluate((e) => e.getBoundingClientRect().width)).toBeGreaterThan(220);
    expect(await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth)).toBeLessThanOrEqual(0);
  });
}

test('More shows the whole line and it stays open over a refresh', async ({ page }) => {
  await open(page, { refresh: 1 });
  // search for one line: newer entries would otherwise push it off the page
  const first = entries(page).locator('.logrow').first();
  const text = await first.locator('.logline').textContent();
  await page.getByRole('searchbox', { name: 'Search log entries' }).fill(String(text).split(' ').slice(-3).join(' '));
  const row = entries(page).locator('.logrow', { hasText: String(text) });
  const more = row.getByRole('button', { name: /^(More|Less) of this log line$/ });
  await expect(more).toHaveAttribute('aria-expanded', 'false');
  await more.click();
  await expect(more).toHaveAttribute('aria-expanded', 'true');
  await expect(more).toHaveText(/^Less/);
  await page.waitForTimeout(2500);
  await expect(more).toHaveAttribute('aria-expanded', 'true');
});

test('View entries jumps to the log', async ({ page }) => {
  await open(page, { width: 390, height: 844 });
  await page.getByRole('button', { name: 'View entries' }).click();
  await expect(page.getByRole('heading', { name: 'Log entries' })).toBeInViewport();
});

test('chart card and top offenders share one height on a full desktop', async ({ page }) => {
  await open(page);
  const heights = () => page.locator('.overview-top > .card').evaluateAll((c) => c.map((e) => Math.round(e.getBoundingClientRect().height)));
  await expect.poll(async () => { const [a, b] = await heights(); return a - b; }).toBe(0);
  const first = (await heights())[0];
  await page.locator('#top-table').getByRole('button', { name: 'Next page' }).click();
  await expect.poll(async () => Math.abs((await heights())[0] - first)).toBeLessThanOrEqual(2);
});
