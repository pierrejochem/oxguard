// @ts-check
// Dashboard behaviour against the in-browser demo backend (?mock=1): no daemon state is touched.
const { test, expect } = require('@playwright/test');

const PAGES = ['overview', 'jails', 'jails/sshd', 'bans', 'filters', 'config', 'settings'];
const demo = (page, hash = '#/overview') => page.goto('/?mock=1' + hash);
const rows = (page) => page.locator('main tbody tr');
const search = (page) => page.getByRole('searchbox', { name: 'Search bans' });
const pager = (page) => page.getByRole('navigation', { name: 'Pagination' });
const overflow = (page) => page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);

test.describe('table helpers', () => {
  test('query keys filter bans, unknown keys are free text', async ({ page }) => {
    await demo(page);
    const got = await page.evaluate(async () => {
      const { filterBans, toggleToken } = await import('/assets/table.js');
      const now = 1000000;
      const bans = [
        { ip: '203.0.113.5', country: 'CN', jail: 'sshd', failures: 8, expires_at: now + 120 },
        { ip: '198.51.100.7', country: 'US', jail: 'nginx-botsearch', failures: 3, expires_at: null },
        { ip: '2001:db8::1', country: null, jail: 'sshd', failures: 5, expires_at: now + 90000 },
      ];
      const ips = (q) => filterBans(bans, q, now).map((b) => b.ip);
      return {
        jail: ips('jail:sshd'), jails: ips('jail:sshd jail:nginx-botsearch').length, country: ips('country:cn'),
        cidr: ips('ip:203.0.113.0/24'), cidr6: ips('ip:2001:db8::/32'), prefix: ips('ip:198.51'),
        fail: ips('failures:>4'), perm: ips('is:permanent'), soon: ips('is:expiring'),
        text: ips('botsearch'), name: ips('china'), unknown: ips('foo:bar'), both: ips('jail:sshd failures:>=8'),
        add: toggleToken('jail:sshd', 'country:CN'), remove: toggleToken('jail:sshd country:CN', 'jail:sshd'),
      };
    });
    expect(got).toEqual({
      jail: ['203.0.113.5', '2001:db8::1'], jails: 3, country: ['203.0.113.5'],
      cidr: ['203.0.113.5'], cidr6: ['2001:db8::1'], prefix: ['198.51.100.7'],
      fail: ['203.0.113.5', '2001:db8::1'], perm: ['198.51.100.7'], soon: ['203.0.113.5'],
      text: ['198.51.100.7'], name: ['203.0.113.5'], unknown: [], both: ['203.0.113.5'],
      add: 'jail:sshd country:CN', remove: 'country:CN',
    });
  });

  test('a page that no longer exists clamps to the last one', async ({ page }) => {
    await demo(page);
    const got = await page.evaluate(async () => {
      const { dataTable } = await import('/assets/table.js');
      const t = dataTable({ id: 'x', caption: 'x', columns: [{ key: 'n', label: 'N', type: 'num' }] });
      document.body.append(t.el);
      const data = (n) => Array.from({ length: n }, (_, i) => ({ n: i }));
      t.setRows(data(35));
      t.setPage(4);
      const before = t.state.page;
      t.setRows(data(12));
      return { before, after: t.state.page, shown: t.el.querySelectorAll('tbody tr').length };
    });
    expect(got).toEqual({ before: 4, after: 2, shown: 2 });
  });
});

test.describe('bans', () => {
  test('paginates and remembers the page size', async ({ page }) => {
    await demo(page, '#/bans');
    await expect(page.getByText('214 active bans')).toBeVisible();
    await expect(rows(page)).toHaveCount(10);
    await expect(pager(page)).toContainText('1–10 of 214');
    await pager(page).getByRole('button', { name: 'Next page' }).click();
    await expect(pager(page)).toContainText('11–20 of 214');
    await expect(pager(page).getByRole('button', { name: 'Next page' })).toBeFocused();
    await pager(page).getByLabel('Rows per page').selectOption('50');
    await expect(rows(page)).toHaveCount(50);
    await page.reload();
    await expect(rows(page)).toHaveCount(50);
  });

  test('filters with a query and chips, and clears', async ({ page }) => {
    await demo(page, '#/bans');
    await expect(rows(page)).toHaveCount(10);
    await search(page).fill('jail:recidive is:permanent');
    await expect(page.getByText(/^\d+ of 214 bans match$/)).toBeVisible();
    for (const cell of await page.locator('tbody tr td[data-label="Jail"]').allTextContents()) expect(cell).toBe('recidive');
    await page.getByRole('button', { name: 'Clear all' }).click();
    await expect(page.getByText('214 active bans')).toBeVisible();

    const chip = page.getByRole('group', { name: 'Jail' }).getByRole('button', { name: /^sshd \d+$/ });
    await chip.click();
    await expect(chip).toHaveAttribute('aria-pressed', 'true');
    await expect(search(page)).toHaveValue('jail:sshd');
    await search(page).fill('ip:10.0.0.0/8');
    await expect(page.getByText('No bans match')).toBeVisible();
  });

  test('keeps query, sort and page in the address bar', async ({ page }) => {
    await demo(page, '#/bans');
    await search(page).fill('jail:sshd');
    await page.getByRole('button', { name: 'Failures' }).click();
    await pager(page).getByRole('button', { name: 'Next page' }).click();
    await expect(page).toHaveURL(/#\/bans\?.*q=jail%3Asshd/);
    const url = page.url();
    const first = await rows(page).first().textContent();
    await page.goto('about:blank');
    await page.goto(url);
    await expect(search(page)).toHaveValue('jail:sshd');
    await expect(pager(page)).toContainText('11–20 of');
    await expect(page.getByRole('columnheader', { name: 'Failures' })).toHaveAttribute('aria-sort', 'descending');
    expect((await rows(page).first().textContent())?.split('Unban')[0].slice(0, 12)).toBe(first?.split('Unban')[0].slice(0, 12));
  });

  test('a poll keeps the page, the query and keyboard focus', async ({ page }) => {
    await page.addInitScript(() => localStorage.setItem('oxguard.refresh', '1'));
    await demo(page, '#/bans');
    await pager(page).getByRole('button', { name: 'Next page' }).click();
    await search(page).focus();
    await page.keyboard.type('s');
    await expect(page.getByText(/bans match$/)).toBeVisible(); // the search is debounced
    await pager(page).getByRole('button', { name: 'Next page' }).click();
    await page.waitForTimeout(2500);
    await expect(pager(page)).toContainText('11–20 of');
    await expect(search(page)).toHaveValue('s');
    await expect(pager(page).getByRole('button', { name: 'Next page' })).toBeFocused();
  });

  test('unbans with the keyboard only', async ({ page }) => {
    await demo(page, '#/bans');
    await expect(page.getByText('214 active bans')).toBeVisible();
    await rows(page).first().getByRole('button', { name: /^Unban / }).focus();
    await page.keyboard.press('Enter');
    const dlg = page.getByRole('dialog', { name: /^Unban .*\?$/ });
    await expect(dlg.getByRole('button', { name: 'Cancel' })).toBeFocused();
    await page.keyboard.press('Tab');
    await page.keyboard.press('Enter');
    await expect(page.getByText('213 active bans')).toBeVisible();
  });
});

test.describe('navigation', () => {
  test('command palette opens with Ctrl+K and /, and jumps to a jail', async ({ page }) => {
    await demo(page);
    await expect(page.getByRole('heading', { level: 1, name: 'Overview' })).toBeVisible();
    await page.keyboard.press('Control+k');
    const dlg = page.getByRole('dialog', { name: 'Command palette' });
    const box = dlg.getByRole('combobox');
    await expect(box).toBeFocused();
    await box.fill('recid');
    await expect(dlg.getByRole('option').first()).toHaveAccessibleName(/recidive/);
    await expect(dlg.getByRole('option').first()).toHaveAttribute('aria-selected', 'true');
    await page.keyboard.press('Enter');
    await expect(page.getByRole('heading', { level: 1, name: 'recidive' })).toBeFocused();
    await expect(dlg).toHaveCount(0);
    await page.keyboard.press('/');
    await expect(dlg).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(dlg).toHaveCount(0);
  });

  test('the top offenders table is not clipped', async ({ page }) => {
    await demo(page);
    const wrap = page.getByRole('region', { name: 'Top offenders' }).locator('.table-wrap');
    await expect(wrap).toBeVisible();
    expect(await wrap.evaluate((e) => e.scrollWidth - e.clientWidth)).toBeLessThanOrEqual(0);
  });

  test('the rail collapses and keeps link names', async ({ page }) => {
    await demo(page);
    await page.getByRole('button', { name: 'Collapse navigation' }).click();
    await expect(page.getByRole('button', { name: 'Expand navigation' })).toHaveAttribute('aria-expanded', 'false');
    await expect(page.getByRole('navigation', { name: 'Main' }).getByRole('link', { name: 'Filter tester' })).toBeVisible();
    await page.reload();
    await expect(page.getByRole('button', { name: 'Expand navigation' })).toBeVisible();
  });

  // The theme rules that swap the dark and light logo must not bring the wordmark back.
  for (const [name, scheme, saved] of [['dark', 'dark', null], ['light', 'dark', 'light'], ['system light', 'light', null]]) {
    test(`the collapsed rail shows only the mark, ${name} theme`, async ({ page }) => {
      await page.emulateMedia({ colorScheme: scheme });
      await page.addInitScript((t) => { localStorage.setItem('oxguard.rail', '1'); if (t) localStorage.setItem('oxguard.theme', t); }, saved);
      await demo(page);
      const rail = page.getByRole('complementary', { name: 'Primary' });
      await expect(rail.locator('.brand-mark')).toBeVisible();
      await expect(rail.locator('.brand-full:visible')).toHaveCount(0);
    });
  }

  test('live events filter by kind and pause', async ({ page }) => {
    await demo(page);
    const feed = page.getByRole('list', { name: 'Live events' });
    await expect(feed.getByRole('listitem').first()).toBeVisible();
    await page.getByRole('group', { name: 'Event kind' }).getByRole('button', { name: 'ban', exact: true }).click();
    for (const li of await feed.locator('li:visible').all()) await expect(li.locator('.badge')).toHaveText('ban');
    await page.getByRole('button', { name: 'Pause' }).click();
    const n = await feed.locator('li').count();
    await page.waitForTimeout(3500);
    await expect(feed.locator('li')).toHaveCount(n);
    await expect(page.getByRole('button', { name: 'Resume' })).toHaveAttribute('aria-pressed', 'true');
  });
});

test.describe('phone', () => {
  test.use({ viewport: { width: 390, height: 844 }, hasTouch: true, isMobile: true });

  test('uses a bottom tab bar with a More sheet', async ({ page }) => {
    await demo(page);
    const nav = page.getByRole('navigation', { name: 'Main' });
    await expect(nav.getByRole('link', { name: 'Bans' })).toBeVisible();
    await nav.getByRole('button', { name: 'More' }).click();
    const sheet = page.getByRole('dialog', { name: 'More' });
    await sheet.getByRole('link', { name: 'Filter tester' }).click();
    await expect(sheet).toHaveCount(0);
    await expect(page.getByRole('heading', { level: 1, name: 'Filter tester' })).toBeVisible();
    const box = await nav.getByRole('link', { name: 'Jails' }).boundingBox();
    expect(box?.height).toBeGreaterThanOrEqual(44);
  });

  test('filters and sorts bans in a bottom sheet', async ({ page }) => {
    await demo(page, '#/bans');
    await expect(page.getByRole('group', { name: 'Jail' })).toHaveCount(0); // no chip wall above the list
    await page.getByRole('button', { name: 'Filters' }).click();
    const sheet = page.getByRole('dialog', { name: 'Filter and sort' });
    await sheet.getByRole('button', { name: /^sshd \d+$/ }).click();
    await sheet.getByRole('button', { name: 'Failures' }).click();
    await sheet.getByRole('button', { name: /^Show \d+ bans$/ }).click();
    await expect(sheet).toHaveCount(0);
    await expect(page).toHaveURL(/q=jail%3Asshd.*sort=failures/);
    await page.getByRole('button', { name: 'Remove filter jail:sshd' }).click();
    await expect(page.getByText('214 active bans')).toBeVisible();
  });

  test('shows table rows as labelled cards that keep table semantics', async ({ page }) => {
    await demo(page, '#/bans');
    const row = page.getByRole('row').nth(1);
    await expect(row.getByRole('cell').first()).toBeVisible();
    const [a, b] = await Promise.all([row.locator('td').nth(1).boundingBox(), row.locator('td').nth(2).boundingBox()]);
    expect(b?.y).toBeGreaterThan(a?.y ?? Infinity);
  });
});

for (const width of [360, 768, 1440]) {
  test(`no page scrolls sideways at ${width}px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 900 });
    for (const p of PAGES) {
      await demo(page, '#/' + p);
      await expect(page.getByRole('heading', { level: 1 })).toBeVisible();
      await expect(page.locator('.skeleton')).toHaveCount(0);
      expect(await overflow(page), p).toBeLessThanOrEqual(0);
    }
  });
}

test.describe('review fixes', () => {
  test('palette Enter opens the highlighted result', async ({ page }) => {
    await demo(page);
    await expect(page.getByRole('heading', { level: 1, name: 'Overview' })).toBeVisible();
    await page.keyboard.press('Control+k');
    const options = page.getByRole('dialog', { name: 'Command palette' }).getByRole('option');
    await expect(options.filter({ hasText: 'Open jail' }).first()).toBeVisible();
    await options.filter({ hasText: 'Settings' }).waitFor();
    await page.keyboard.press('ArrowUp'); // wraps to "Switch theme"
    await page.keyboard.press('ArrowUp'); // Settings
    await page.keyboard.press('Enter');
    await expect(page.getByRole('heading', { level: 1, name: 'Settings' })).toBeVisible();
  });

  test('jail detail keeps its search text after an action', async ({ page }) => {
    await demo(page, '#/jails/sshd');
    const find = page.getByRole('searchbox', { name: 'Search bans in this jail' });
    const option = page.getByRole('searchbox', { name: 'Find an option' });
    await find.fill('ip:203.0.113.5');
    await option.fill('ban');
    await page.getByRole('button', { name: 'Stop', exact: true }).click();
    await page.getByRole('dialog').getByRole('button', { name: 'Stop jail' }).click();
    await expect(page.getByRole('button', { name: 'Start', exact: true })).toBeVisible(); // the page was rebuilt
    await expect(find).toHaveValue('ip:203.0.113.5');
    await expect(option).toHaveValue('ban');
  });

  test('palette theme switch works when the theme follows a light system', async ({ page }) => {
    await page.emulateMedia({ colorScheme: 'light' });
    await demo(page);
    await expect(page.getByRole('heading', { level: 1, name: 'Overview' })).toBeVisible();
    await page.keyboard.press('Control+k');
    await page.keyboard.type('switch theme');
    await page.keyboard.press('Enter');
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
    await expect(page.getByRole('button', { name: 'Switch to light theme' })).toBeVisible();
  });

  test('a poll does not re-announce an unchanged ban count', async ({ page }) => {
    await page.addInitScript(() => localStorage.setItem('oxguard.refresh', '1'));
    await demo(page, '#/bans');
    const count = page.getByRole('status').filter({ hasText: 'active bans' });
    await expect(count).toBeVisible();
    const touched = await count.evaluate((el) => new Promise((done) => {
      let n = 0;
      new MutationObserver((ms) => { for (const m of ms) if (m.target === el || el.contains(m.target) || [...m.removedNodes, ...m.addedNodes].some((x) => x === el)) n++; }).observe(document.body, { subtree: true, childList: true, characterData: true });
      setTimeout(() => done(n), 2500);
    }));
    expect(touched).toBe(0);
  });

  test('phone cards do not read the column label twice', async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    await demo(page, '#/bans');
    await expect(page.locator('td[data-label="Failures"]').first()).toHaveAccessibleName(/^\d+$/);
  });
});

test('the palette reopens straight after closing', async ({ page }) => {
  await demo(page);
  await expect(page.getByRole('heading', { level: 1, name: 'Overview' })).toBeVisible();
  await page.keyboard.press('Control+k');
  const dlg = page.getByRole('dialog', { name: 'Command palette' });
  await expect(dlg).toBeVisible();
  // close and press "/" in one task, before the dialog's queued close event runs
  await page.evaluate(() => {
    document.querySelector('dialog[open]').close();
    document.body.dispatchEvent(new KeyboardEvent('keydown', { key: '/', bubbles: true }));
  });
  await expect(dlg).toBeVisible();
});

// CI runners fall back to DejaVu Sans, which is wider than the fonts on most desktops.
test('the overview fits 360px with a wide font', async ({ page }) => {
  await page.setViewportSize({ width: 360, height: 900 });
  await demo(page);
  await expect(page.locator('.sparkline').first()).toBeVisible();
  await expect(page.locator('.logrow').first()).toBeVisible();
  await page.addStyleTag({ content: ':root { --font-sans: "DejaVu Sans", Verdana, sans-serif !important; letter-spacing: 0.02em; }' });
  await expect.poll(() => overflow(page)).toBeLessThanOrEqual(0);
});
