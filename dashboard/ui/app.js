// app.js: shell, hash router, auth prompt. Entry point (ES module).
import { api, onUnauthorized, setToken, getToken, isMock } from './api.js';
import { h, mount, icon, field, openDialog, toast } from './ui.js';
import { overview, jails, jailDetail, bans } from './views.js';
import { filterTester, configView, settingsView, applyTheme } from './views2.js';

applyTheme();

const ROUTES = [
  { path: 'overview', title: 'Overview', icon: 'overview', view: overview },
  { path: 'jails', title: 'Jails', icon: 'jails', view: jails, detail: jailDetail },
  { path: 'bans', title: 'Bans', icon: 'bans', view: bans },
  { path: 'filters', title: 'Filter tester', icon: 'filters', view: filterTester },
  { path: 'config', title: 'Configuration', icon: 'config', view: configView, detail: configView },
  { path: 'settings', title: 'Settings', icon: 'settings', view: settingsView },
];

const app = document.getElementById('app');
const main = h('main', { id: 'main', class: 'main', tabindex: '-1' });
const sidebar = h('aside', { class: 'sidebar', id: 'sidebar', 'aria-label': 'Primary' });
const scrim = h('div', { class: 'scrim', hidden: true, onClick: () => toggleNav(false) });
const navToggle = h('button', { class: 'btn btn-icon nav-toggle', type: 'button', 'aria-label': 'Open menu', 'aria-controls': 'sidebar', 'aria-expanded': 'false', onClick: () => toggleNav(!(sidebar.dataset.open === 'true')) }, icon('menu'));
const status = h('div', { class: 'side-status', 'aria-live': 'off' });

function toggleNav(open) {
  sidebar.dataset.open = String(open);
  scrim.hidden = !open;
  navToggle.setAttribute('aria-expanded', String(open));
  navToggle.setAttribute('aria-label', open ? 'Close menu' : 'Open menu');
  if (open) sidebar.querySelector('a')?.focus(); else if (window.matchMedia('(max-width: 860px)').matches) navToggle.focus();
}
document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && sidebar.dataset.open === 'true') toggleNav(false); });

const navList = h('ul', { class: 'nav' }, ROUTES.map((r) => h('li', null, h('a', { href: '#/' + r.path, 'data-route': r.path }, icon(r.icon), r.title))));
sidebar.append(h('a', { class: 'sidebar-brand', href: '#/overview', 'aria-label': 'oxguard, overview' }, h('img', { class: 'logo-dark', src: '/assets/logo.svg', alt: 'oxguard', width: 140, height: 32 }), h('img', { class: 'logo-light', src: '/assets/logo-light.svg', alt: 'oxguard', width: 140, height: 32 })), h('nav', { 'aria-label': 'Main' }, navList), status);
sidebar.addEventListener('click', (e) => { if (e.target.closest('a')) toggleNav(false); });

mount(app,
  h('a', { class: 'skip-link', href: '#main', onClick: (e) => { e.preventDefault(); main.focus(); } }, 'Skip to content'),
  h('div', { class: 'shell' },
    h('header', { class: 'topbar' }, h('img', { class: 'logo-dark', src: '/assets/logo.svg', alt: 'oxguard' }), h('img', { class: 'logo-light', src: '/assets/logo-light.svg', alt: 'oxguard' }), navToggle),
    sidebar, scrim, main));

// ---------- auth ----------
let authOpen = false;
onUnauthorized(() => {
  if (authOpen) return;
  authOpen = true;
  const input = h('input', { class: 'input mono', type: 'password', autocomplete: 'off', spellcheck: 'false', id: 'auth-tok', placeholder: 'Paste the API token' });
  const form = h('form', { onSubmit: (e) => { e.preventDefault(); if (!input.value.trim()) return input.focus(); setToken(input.value.trim()); dlg.close(); route(); } },
    field('API token', input, 'This server asked for a bearer token. It stays in this tab only (sessionStorage).', 'auth-tok'));
  const dlg = openDialog({ title: 'Token required', body: form, onClose: () => { authOpen = false; },
    actions: [h('button', { class: 'btn', type: 'button', onClick: () => dlg.close() }, 'Not now'), h('button', { class: 'btn btn-primary', type: 'button', onClick: () => form.requestSubmit() }, 'Continue')] });
  input.focus();
});

// ---------- router ----------
let cleanup = null;
function route() {
  const parts = (location.hash.replace(/^#\/?/, '') || 'overview').split('/').map(decodeURIComponent);
  const r = ROUTES.find((x) => x.path === parts[0]) || ROUTES[0];
  const rest = parts.slice(1).filter(Boolean);
  if (cleanup) { try { cleanup(); } catch { /* ignore */ } cleanup = null; }
  navList.querySelectorAll('a').forEach((a) => (a.dataset.route === r.path ? a.setAttribute('aria-current', 'page') : a.removeAttribute('aria-current')));
  const fn = rest.length && r.detail ? r.detail : r.view;
  document.title = (rest.length ? rest[0] + ' · ' : '') + r.title + ' · oxguard';
  mount(main);
  cleanup = fn(main, rest) || null;
  window.scrollTo(0, 0);
  if (route.first) main.focus({ preventScroll: true });
  route.first = true;
}
window.addEventListener('hashchange', route);

// ---------- sidebar status ----------
async function refreshStatus() {
  try {
    const st = await api.status();
    mount(status, h('div', null, h('span', { class: 'badge badge-ok' }, 'daemon running')), h('div', { class: 'muted ip', style: 'margin-top:6px' }, 'v' + st.version), isMock() ? h('div', { style: 'margin-top:8px' }, h('span', { class: 'badge badge-info no-dot' }, 'demo data')) : null);
  } catch (e) {
    mount(status, h('span', { class: 'badge badge-danger' }, e.status === 401 ? 'token needed' : 'daemon unreachable'));
  }
}
if (window.matchMedia) window.matchMedia('(prefers-color-scheme: light)').addEventListener('change', () => applyTheme());
route();
refreshStatus();
setInterval(() => { if (!document.hidden) refreshStatus(); }, 30000);
