// app.js: shell, hash router, auth prompt. Entry point (ES module).
import { api, onUnauthorized, setToken, getToken, isMock } from './api.js';
import { h, mount, field, openDialog } from './ui.js';
import { createShell } from './nav.js';
import { openPalette } from './palette.js';
import { overview, jails, jailDetail, bans } from './views.js';
import { firewall } from './firewall.js';
import { filterTester, configView, settingsView, applyTheme } from './views2.js';

applyTheme();

const ROUTES = [
  { path: 'overview', title: 'Overview', icon: 'overview', view: overview },
  { path: 'jails', title: 'Jails', icon: 'jails', view: jails, detail: jailDetail },
  { path: 'bans', title: 'Bans', icon: 'bans', view: bans },
  { path: 'firewall', title: 'Firewall', icon: 'firewall', view: firewall },
  { path: 'filters', title: 'Filter tester', icon: 'filters', view: filterTester },
  { path: 'config', title: 'Configuration', icon: 'config', view: configView, detail: configView },
  { path: 'settings', title: 'Settings', icon: 'settings', view: settingsView },
];

const app = document.getElementById('app');
const main = h('main', { id: 'main', class: 'main', tabindex: '-1' });
const palette = () => openPalette(ROUTES, [{ label: 'Switch theme', icon: 'sun', run: () => shell.toggleTheme() }]);
const shell = createShell(ROUTES, { main, onSearch: palette });

mount(app,
  h('a', { class: 'skip-link', href: '#main', onClick: (e) => { e.preventDefault(); main.focus(); } }, 'Skip to content'),
  shell.el);

document.addEventListener('keydown', (e) => {
  const typing = e.target.closest?.('input, textarea, select, [contenteditable="true"]');
  if ((e.key.toLowerCase() === 'k' && (e.ctrlKey || e.metaKey)) || (e.key === '/' && !typing && !e.ctrlKey && !e.metaKey && !e.altKey)) {
    e.preventDefault();
    palette();
  }
});

// ---------- auth ----------
let authOpen = false;
onUnauthorized(() => {
  if (authOpen) return;
  authOpen = true;
  const input = h('input', { class: 'input mono', type: 'password', autocomplete: 'off', spellcheck: 'false', id: 'auth-tok', placeholder: 'Paste the API token' });
  const form = h('form', { onSubmit: (e) => { e.preventDefault(); if (!input.value.trim()) return input.focus(); setToken(input.value.trim()); dlg.close(); route(); } },
    field('API token', input, 'This server asked for a bearer token. It stays in this tab only (sessionStorage).', 'auth-tok'));
  // onClosing, not onClose: a 401 that arrives during the exit fade (wrong token) must reopen the prompt.
  const dlg = openDialog({ title: 'Token required', body: form, onClosing: () => { authOpen = false; },
    actions: [h('button', { class: 'btn', type: 'button', onClick: () => dlg.close() }, 'Not now'), h('button', { class: 'btn btn-primary', type: 'button', onClick: () => form.requestSubmit() }, 'Continue')] });
  input.focus();
});

// ---------- router ----------
let cleanup = null, routed = false;
function route() {
  const [path, query] = location.hash.replace(/^#\/?/, '').split('?');
  const parts = (path || 'overview').split('/').map(decodeURIComponent);
  const r = ROUTES.find((x) => x.path === parts[0]) || ROUTES[0];
  const rest = parts.slice(1).filter(Boolean);
  if (cleanup) { try { cleanup(); } catch { /* ignore */ } cleanup = null; }
  const detail = rest.length && r.detail;
  shell.setRoute(r, detail && r.path === 'jails' ? rest[0] : '');
  document.title = (rest.length ? rest[0] + ' · ' : '') + r.title + ' · oxguard';
  mount(main);
  cleanup = (detail ? r.detail : r.view)(main, rest, new URLSearchParams(query || '')) || null;
  window.scrollTo(0, 0);
  // after a navigation, move focus to the new page's heading; not on first load
  if (routed) (main.querySelector('h1') || main).focus({ preventScroll: true });
  routed = true;
}
window.addEventListener('hashchange', route);

// ---------- daemon status ----------
async function refreshStatus() {
  try { shell.setStatus(await api.status()); }
  catch (e) { shell.setStatus(null, e.status === 401 ? 'token needed' : 'daemon unreachable'); }
}
if (window.matchMedia) window.matchMedia('(prefers-color-scheme: light)').addEventListener('change', () => applyTheme());
route();
refreshStatus();
setInterval(() => { if (!document.hidden) refreshStatus(); }, 30000);
