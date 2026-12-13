// nav.js: app shell. Desktop rail, top bar, phone tab bar with a "More" sheet.
import { h, mount, icon, badge, openDialog, fmtNum, fmtDuration } from './ui.js';
import { isMock } from './api.js';
import { getThemePref, applyTheme } from './views2.js';

const TABS = ['overview', 'jails', 'bans'];
const RAIL_KEY = 'oxguard.rail';
const isLight = () => { const p = getThemePref(); return p === 'light' || (p === 'system' && window.matchMedia('(prefers-color-scheme: light)').matches); };
const logos = (cls) => [h('img', { class: 'logo-dark ' + cls, src: '/assets/logo.svg', alt: 'oxguard', width: 108, height: 32 }), h('img', { class: 'logo-light ' + cls, src: '/assets/logo-light.svg', alt: 'oxguard', width: 108, height: 32 })];

export function createShell(routes, { main, onSearch }) {
  const links = new Map(), tabs = new Map();
  let status = null, statusError = null, current = routes[0].path, moreDialog = null;

  const count = h('span', { class: 'tag nav-count', hidden: true });
  const navList = h('ul', { class: 'nav' }, routes.map((r) => {
    const a = h('a', { href: '#/' + r.path, title: r.title }, icon(r.icon), h('span', { class: 'nav-text' }, r.title), r.path === 'bans' ? count : null);
    links.set(r.path, a);
    return h('li', null, a);
  }));

  const collapse = h('button', { class: 'btn btn-icon btn-ghost', type: 'button', 'aria-controls': 'rail', onClick: () => setCollapsed(shell.dataset.rail !== 'collapsed') }, icon('collapse'));
  const railStatus = h('div', { class: 'rail-status', 'aria-live': 'off' });
  const rail = h('aside', { class: 'rail glass', id: 'rail', 'aria-label': 'Primary' },
    h('div', { class: 'rail-head' },
      h('a', { class: 'brand', href: '#/overview', 'aria-label': 'oxguard, overview' }, logos('brand-full'), h('img', { class: 'brand-mark', src: '/assets/favicon.svg', alt: '', width: 28, height: 28 })),
      collapse),
    h('nav', { 'aria-label': 'Main' }, navList), railStatus);

  const crumbs = h('div', { class: 'crumbs' });
  const theme = h('button', { class: 'btn btn-icon btn-ghost', type: 'button', onClick: () => { const next = isLight() ? 'dark' : 'light'; localStorage.setItem('oxguard.theme', next); applyTheme(next); labelTheme(); } }, icon('sun'));
  const labelTheme = () => theme.setAttribute('aria-label', isLight() ? 'Switch to dark theme' : 'Switch to light theme');
  const topbar = h('header', { class: 'topbar glass' },
    h('a', { class: 'topbar-brand', href: '#/overview', 'aria-label': 'oxguard, overview' }, logos('')),
    crumbs,
    h('button', { class: 'btn search-button', type: 'button', onClick: onSearch, 'aria-keyshortcuts': 'Control+K Meta+K /' }, icon('search'), h('span', null, 'Search pages, jails, IPs'), h('kbd', { class: 'kbd', 'aria-hidden': 'true' }, 'Ctrl K')),
    theme);

  const more = h('button', { type: 'button', 'aria-haspopup': 'dialog', onClick: openMore }, icon('more'), h('span', null, 'More'));
  const tabbar = h('nav', { class: 'tabbar glass', 'aria-label': 'Main' }, TABS.map((path) => {
    const r = routes.find((x) => x.path === path);
    const a = h('a', { href: '#/' + path }, icon(r.icon), h('span', null, r.title));
    tabs.set(path, a);
    return a;
  }), more);

  const shell = h('div', { class: 'shell' }, rail, h('div', { class: 'column' }, topbar, main), tabbar);

  function setCollapsed(on) {
    shell.dataset.rail = on ? 'collapsed' : 'open';
    localStorage.setItem(RAIL_KEY, on ? '1' : '0');
    collapse.setAttribute('aria-expanded', String(!on));
    collapse.setAttribute('aria-label', on ? 'Expand navigation' : 'Collapse navigation');
  }
  setCollapsed(localStorage.getItem(RAIL_KEY) === '1');
  labelTheme();

  const toggleTheme = () => theme.click();

  function statusBlock() {
    if (statusError) return badge('danger', statusError);
    if (!status) return null;
    return [h('div', null, badge('ok', 'daemon running')),
      h('div', { class: 'muted ip extra', style: 'margin-top:6px' }, `v${status.version} · up ${fmtDuration(status.uptime_s)}`),
      isMock() ? h('div', { class: 'extra', style: 'margin-top:8px' }, badge('info', 'demo data', true)) : null];
  }

  function openMore() {
    moreDialog = openDialog({
      title: 'More',
      body: h('div', { class: 'stack' },
        h('ul', { class: 'nav sheet-links' }, routes.filter((r) => !TABS.includes(r.path)).map((r) =>
          h('li', null, h('a', { href: '#/' + r.path, 'aria-current': r.path === current ? 'page' : null, onClick: () => moreDialog.close() }, icon(r.icon), r.title)))),
        h('div', null, statusBlock())),
      actions: [h('button', { class: 'btn', type: 'button', onClick: () => moreDialog.close() }, 'Close')],
    });
  }

  return {
    toggleTheme,
    el: shell,
    setRoute(route, name) {
      current = route.path;
      const mark = (a, on) => (on ? a.setAttribute('aria-current', 'page') : a.removeAttribute('aria-current'));
      links.forEach((a, path) => mark(a, path === route.path));
      tabs.forEach((a, path) => mark(a, path === route.path));
      mark(more, !TABS.includes(route.path));
      mount(crumbs, name ? [h('a', { href: '#/' + route.path }, route.title), h('span', { 'aria-hidden': 'true' }, '/'), h('span', { class: 'mono', 'aria-current': 'page' }, name)] : h('span', { 'aria-current': 'page' }, route.title));
    },
    setStatus(st, error) {
      status = st; statusError = error || null;
      mount(railStatus, statusBlock());
      count.hidden = !st;
      if (st) count.textContent = fmtNum(st.banned_current);
    },
  };
}
