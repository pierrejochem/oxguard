// @ts-check
const { test, expect } = require('@playwright/test');
const fs = require('node:fs');
const path = require('node:path');

const DIR = process.env.E2E_DIR;
const TOKEN = process.env.OXGUARD_TOKEN;
const BAD_IP = '203.0.113.7'; // TEST-NET-3, never routable
const QUIET_IP = '203.0.113.8'; // one failure, stays below maxretry

const authLog = path.join(DIR, 'auth.log');
const actionsLog = path.join(DIR, 'actions.log');

function failureLine(ip, port) {
  const d = new Date();
  const mon = d.toLocaleString('en-US', { month: 'short' });
  const day = String(d.getDate()).padStart(2, ' ');
  const time = d.toTimeString().slice(0, 8);
  return `${mon} ${day} ${time} e2ehost sshd[${1000 + port}]: Failed password for invalid user admin from ${ip} port ${port} ssh2\n`;
}

/** Open the dashboard with the API token already stored, like after the prompt. */
async function signedIn(page, hash = '#/overview') {
  await page.addInitScript((t) => sessionStorage.setItem('oxguard.token', t), TOKEN);
  await page.goto('/' + hash);
}

test.describe.configure({ mode: 'serial' });

test('asks for the API token and accepts it', async ({ page }) => {
  await page.goto('/');
  const dialog = page.getByRole('dialog', { name: 'Token required' });
  await expect(dialog).toBeVisible();
  await expect(page.getByText('token needed')).toBeVisible();

  await dialog.getByLabel('API token').fill('wrong-token-wrong-token-wrong-token');
  await dialog.getByRole('button', { name: 'Continue' }).click();
  await expect(page.getByRole('dialog', { name: 'Token required' })).toBeVisible();

  await page.getByLabel('API token').fill(TOKEN);
  await page.getByRole('button', { name: 'Continue' }).click();
  await expect(page.getByRole('heading', { level: 1, name: 'Overview' })).toBeVisible();
  await expect(page.getByText('Jails active')).toBeVisible();

  // the token lives in sessionStorage, so a reload stays signed in
  await page.reload();
  await expect(page.getByText('daemon running')).toBeVisible();
  await expect(page.getByRole('dialog', { name: 'Token required' })).toHaveCount(0);
});

test('navigates every page without errors or foreign requests', async ({ page }) => {
  const errors = [];
  const foreign = [];
  page.on('pageerror', (e) => errors.push(e.message));
  page.on('console', (m) => m.type() === 'error' && errors.push(m.text()));
  const origin = `http://127.0.0.1:${process.env.E2E_PORT}`;
  page.on('request', (r) => {
    if (/^https?:/.test(r.url()) && !r.url().startsWith(origin + '/')) foreign.push(r.url());
  });

  await signedIn(page);
  for (const [name, hash] of [
    ['Overview', 'overview'],
    ['Jails', 'jails'],
    ['Bans', 'bans'],
    ['Firewall', 'firewall'],
    ['Filter tester', 'filters'],
    ['Configuration', 'config'],
    ['Settings', 'settings'],
  ]) {
    const link = page.getByRole('navigation', { name: 'Main' }).getByRole('link', { name });
    await link.click();
    await expect(page).toHaveURL(new RegExp(`#/${hash}$`));
    await expect(page.getByRole('heading', { level: 1, name })).toBeVisible();
    await expect(link).toHaveAttribute('aria-current', 'page');
  }
  expect(foreign, 'the dashboard must not contact other hosts').toEqual([]);
  expect(errors).toEqual([]);
});

test('the firewall setup card keeps keyboard focus over a refresh', async ({ page }) => {
  await page.addInitScript((t) => {
    sessionStorage.setItem('oxguard.token', t);
    localStorage.setItem('oxguard.refresh', '1');
  }, TOKEN);
  await page.goto('/#/firewall');
  const code = page.locator('pre.code').first();
  await expect(code).toBeVisible();
  await code.focus();
  await expect(code).toBeFocused();
  await page.waitForTimeout(2500); // two or more refresh ticks
  await expect(code).toBeFocused();
});

test('shows registry data in the WHOIS dialog (demo data)', async ({ page }) => {
  await page.addInitScript(() => localStorage.setItem('oxguard.refresh', '0'));
  await page.goto('/?mock=1#/bans');
  const row = page.locator('tbody tr').first();
  await row.getByRole('button', { name: /^WHOIS for / }).click();
  const dlg = page.getByRole('dialog', { name: /^WHOIS for / });
  await expect(dlg.getByText('Example Hosting B.V.')).toBeVisible();
  await expect(dlg.locator('dd', { hasText: 'abuse@hosting.example' })).toBeVisible();
  await expect(dlg.getByText('Full answer')).toBeVisible();
});

test('lists the e2e jail and opens its detail page', async ({ page }) => {
  await signedIn(page, '#/jails');
  const link = page.getByRole('link', { name: 'e2e', exact: true });
  await expect(link).toBeVisible();
  await link.click();
  await expect(page.getByRole('heading', { level: 1, name: 'e2e' })).toBeVisible();
  await expect(page.getByText('No bans right now')).toBeVisible();
});

test('shows a brute force as a ban and unbans it from the UI', async ({ page }) => {
  await signedIn(page, '#/bans');
  await expect(page.getByText('No bans right now')).toBeVisible();

  fs.appendFileSync(authLog, failureLine(QUIET_IP, 5001));
  for (const port of [4001, 4002, 4003]) fs.appendFileSync(authLog, failureLine(BAD_IP, port));

  const row = page.getByRole('row').filter({ hasText: BAD_IP });
  await expect(async () => {
    await page.reload();
    await expect(row).toBeVisible({ timeout: 2_000 });
  }).toPass({ timeout: 45_000 });
  await expect(row.getByRole('link', { name: 'e2e' })).toBeVisible();
  await expect(page.getByRole('row').filter({ hasText: QUIET_IP })).toHaveCount(0);
  await expect.poll(() => fs.readFileSync(actionsLog, 'utf8')).toContain(`+${BAD_IP}`);

  // the Firewall page shows the command oxguard ran for this ban
  await page.goto('/#/firewall');
  await expect(page.getByRole('heading', { level: 1, name: 'Firewall' })).toBeVisible();
  const rule = page.getByRole('row').filter({ hasText: BAD_IP });
  await expect(rule).toBeVisible();
  await expect(rule).toContainText(`banned ${BAD_IP} (family: inet4)`);

  // WHOIS is off in this config, so the dialog says how to turn it on and sends nothing
  await page.goto('/#/bans');
  await page.getByRole('row').filter({ hasText: BAD_IP }).getByRole('button', { name: `WHOIS for ${BAD_IP}` }).click();
  const whois = page.getByRole('dialog', { name: `WHOIS for ${BAD_IP}` });
  await expect(whois.getByRole('alert')).toContainText('whois = on');
  await page.keyboard.press('Escape');
  await page.goto('/#/firewall');
  await expect(rule.getByRole('link', { name: 'e2e' })).toBeVisible();
  await expect(page.getByRole('heading', { name: 'Setup commands' })).toBeVisible();
  await expect(page.getByText('e2e · dummy')).toBeVisible();
  await page.goto('/#/bans');
  await expect(row).toBeVisible();

  // search filter
  await page.getByRole('searchbox').or(page.getByPlaceholder(/search|filter/i)).first().fill('198.51.100');
  await expect(row).toHaveCount(0);
  await page.getByRole('searchbox').or(page.getByPlaceholder(/search|filter/i)).first().fill('');
  await expect(row).toBeVisible();

  // unban, with the confirmation dialog
  await page.getByRole('button', { name: `Unban ${BAD_IP} from e2e` }).click();
  const dialog = page.getByRole('dialog', { name: `Unban ${BAD_IP}?` });
  await dialog.getByRole('button', { name: 'Cancel' }).click();
  await expect(row).toBeVisible();

  await page.getByRole('button', { name: `Unban ${BAD_IP} from e2e` }).click();
  await page.getByRole('dialog', { name: `Unban ${BAD_IP}?` }).getByRole('button', { name: 'Unban' }).click();
  await expect(page.getByText(`Unbanned ${BAD_IP}.`)).toBeVisible();
  await expect(row).toHaveCount(0);
  await expect.poll(() => fs.readFileSync(actionsLog, 'utf8')).toContain(`-${BAD_IP}`);
});

test('overview counts the ban and the filter tester matches ssh failures', async ({ page }) => {
  await signedIn(page);
  await expect(page.getByText('Jails active')).toBeVisible();
  await expect(page.getByText(/1 bans in total/)).toBeVisible();

  await page.getByRole('navigation', { name: 'Main' }).getByRole('link', { name: 'Filter tester' }).click();
  await expect(page.getByRole('heading', { level: 1, name: 'Filter tester' })).toBeVisible();
  await page.locator('#ft-filter').selectOption('sshd');
  await expect(page.locator('#ft-fail')).not.toHaveValue('');
  await page.locator('#ft-lines').fill(
    failureLine('198.51.100.9', 4444) + 'Dec  7 12:00:00 e2ehost sshd[1]: Accepted publickey for ci from 198.51.100.1 port 22 ssh2\n',
  );
  await page.getByRole('button', { name: 'Run test' }).click();
  await expect(page.getByText('1 matched')).toBeVisible();
  await expect(page.getByText('1 not matched')).toBeVisible();
});

test('lists the log lines behind the chart, only with the token', async ({ page, request }) => {
  expect((await request.get('/api/v1/history')).status()).toBe(401);
  const now = Math.floor(Date.now() / 1000);
  const res = await request.get(`/api/v1/history?from=${now - 3600}&to=${now + 60}`, { headers: { Authorization: `Bearer ${TOKEN}` } });
  const body = await res.json();
  expect(body.total).toBeGreaterThanOrEqual(4);
  expect(body.entries.map((e) => e.kind)).toContain('failure');

  await signedIn(page);
  const card = page.getByRole('region', { name: 'Log entries' });
  await card.getByRole('searchbox', { name: 'Search log entries' }).fill(`${QUIET_IP} invalid user admin`);
  await expect(card.locator('.logline')).toHaveCount(1);
  await expect(card.locator('.logline')).toContainText(`Failed password for invalid user admin from ${QUIET_IP} port 5001`);

  // "More" opens that line only: the server has to tell the entries apart
  await card.getByRole('searchbox', { name: 'Search log entries' }).fill('');
  await card.getByRole('button', { name: /of this log line$/ }).first().click();
  await card.getByRole('searchbox', { name: 'Search log entries' }).fill('invalid user');
  await expect(card.locator('.logrow')).toHaveCount(4);
  await expect(card.locator('.logrow.open')).toHaveCount(1);
  expect(new Set(body.entries.map((e) => e.id)).size).toBe(body.entries.length);
});

test('shows the country next to a banned IP', async ({ page }) => {
  const ip = '81.2.69.142'; // GB in GeoIP2-Country-Test.mmdb
  await signedIn(page, '#/jails/e2e');
  await page.getByLabel('IP address').fill(ip);
  await page.getByRole('button', { name: 'Ban IP' }).click();
  await page.getByRole('dialog', { name: `Ban ${ip}?` }).getByRole('button', { name: 'Ban IP' }).click();

  const row = page.getByRole('row').filter({ hasText: ip });
  const country = row.locator('abbr');
  await expect(country).toHaveText('GB');
  await expect(country).toHaveAttribute('title', 'United Kingdom');
  await expect(country).toHaveAttribute('aria-label', 'United Kingdom');

  await page.getByRole('button', { name: `Unban ${ip} from e2e` }).click();
  await page.getByRole('dialog', { name: `Unban ${ip}?` }).getByRole('button', { name: 'Unban' }).click();
  await expect(row).toHaveCount(0);
});
