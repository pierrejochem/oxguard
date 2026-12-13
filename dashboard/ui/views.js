// views.js: Overview, Jails, Jail detail, Bans.
import { api, subscribeEvents, setMock, isMock } from './api.js';
import { h, mount, clear, badge, ipCell, empty, skeletonCard, field, card, stat, toast, openDialog, confirmDialog, areaChart, fmtNum, fmtDuration, fmtAgo, fmtIn, fmtClock, fmtDateTime, timeEl, debounce, icon, sortRows, sortHead, nextSort, keepSortFocus } from './ui.js';

export const prefs = {
  get refresh() { const v = Number(localStorage.getItem('oxguard.refresh')); return Number.isFinite(v) && localStorage.getItem('oxguard.refresh') !== null ? v : 10; },
  set refresh(v) { localStorage.setItem('oxguard.refresh', String(v)); },
};

/** Run fn now and every refresh interval while the view lives. Returns stop(). Pauses when the tab is hidden. */
export function poll(fn) {
  let timer, stopped = false;
  const tick = async () => { if (stopped) return; if (!document.hidden) { try { await fn(); } catch { /* views report their own errors */ } } schedule(); };
  const schedule = () => { clearTimeout(timer); if (!stopped && prefs.refresh > 0) timer = setTimeout(tick, prefs.refresh * 1000); };
  tick();
  return () => { stopped = true; clearTimeout(timer); };
}

export function errorCard(err, retry) {
  const net = err && err.kind === 'network';
  return h('div', { class: 'alert alert-danger', role: 'alert' },
    h('div', { style: 'flex:1' }, h('strong', null, net ? 'The daemon is not answering.' : 'That did not work.'), h('div', null, err?.message || 'Unknown error.')),
    h('div', { class: 'btn-group' },
      retry ? h('button', { class: 'btn btn-sm', type: 'button', onClick: retry }, 'Retry') : null,
      net && !isMock() ? h('button', { class: 'btn btn-sm', type: 'button', onClick: () => { setMock(true); location.reload(); } }, 'Use demo data') : null));
}

function pageHead(title, ...right) { return h('div', { class: 'page-head' }, h('h1', { id: 'page-title', tabindex: '-1' }, title), right.length ? h('div', { class: 'btn-group' }, right) : null); }
export { pageHead };

/** Offer to reload after a config change. A dialog, not a toast: the change only applies after a reload. */
export async function offerReload(message) {
  if (!(await confirmDialog({ title: 'Reload configuration?', message, confirmLabel: 'Reload now', cancelLabel: 'Later' }))) return false;
  try { await api.reload(); toast('Configuration reloaded.'); return true; } catch (e) { toast(e.message, 'error'); return false; }
}
/** Confirm and delete a jail. Resolves to the API result ({ok, note}) or null when cancelled or failed. */
export async function deleteJailFlow(name) {
  if (!(await confirmDialog({ title: `Delete ${name}?`, danger: true, confirmLabel: 'Delete jail',
    message: `The override file for ${name} is removed. A jail defined in the stock jail.conf cannot be removed, so it is disabled instead. The change applies after a reload.` }))) return null;
  let r;
  try { r = await api.deleteJail(name); } catch (e) { toast(e.message, 'error', 8000); return null; }
  toast(r.note === 'disabled' ? `${name} is defined in the stock jail.conf, so it was disabled instead of removed.` : `Removed the override for ${name}.`);
  await offerReload(r.note === 'disabled' ? `${name} stays disabled until the daemon reloads.` : `${name} stays active until the daemon reloads.`);
  return r;
}

const KIND_BADGE = { failure: ['warn', 'failure'], ban: ['danger', 'ban'], unban: ['ok', 'unban'], start: ['info', 'start'], stop: ['neutral', 'stop'], reload: ['info', 'reload'] };

// ================= Overview =================
let topSort = { key: 'failures', dir: 'desc' };
export function overview(root) {
  const win = { v: Number(sessionStorage.getItem('oxguard.win')) || 3600 };
  const tiles = h('div', { class: 'stat-grid' }, [0, 1, 2, 3, 4].map(() => skeletonCard(2)));
  const chartBox = h('div', null, h('span', { class: 'skeleton skeleton-block' }));
  const topBox = h('div', null);
  const feed = h('ol', { class: 'log', 'aria-label': 'Live events', 'aria-live': 'off' });
  const feedState = h('span', { class: 'badge badge-neutral' }, 'connecting');
  const errBox = h('div');
  const segs = [['3600', '1h'], ['21600', '6h'], ['86400', '24h']].map(([v, l]) =>
    h('label', null, h('input', { type: 'radio', name: 'win', value: v, checked: String(win.v) === v, onChange: () => { win.v = Number(v); sessionStorage.setItem('oxguard.win', v); loadChart(); } }), h('span', null, l)));
  const seg = h('div', { class: 'segmented', role: 'radiogroup', 'aria-label': 'Chart window' }, segs);

  mount(root, pageHead('Overview', h('span', { class: 'muted', id: 'updated', 'aria-live': 'off' })), errBox, tiles,
    h('div', { class: 'grid-main' },
      card('Failures and bans', h('div', null, chartBox), seg),
      card('Top offenders', topBox, h('span', { class: 'muted' }, 'last hour'), { flush: true })),
    card('Live events', h('div', { class: 'feed-scroll' }, feed, h('div', { id: 'feed-empty' }, empty('inbox', 'Waiting for events', 'New failures and bans show up here as they happen.'))), feedState, { flush: true }));

  async function loadChart() {
    try { mount(chartBox, areaChart(await api.timeseries(win.v))); } catch (e) { mount(chartBox, errorCard(e, loadChart)); }
  }
  async function loadAll() {
    try {
      const [st, ts1, ts24, top] = await Promise.all([api.status(), api.timeseries(3600), api.timeseries(86400), api.top(10, 3600)]);
      clear(errBox);
      const f1 = ts1.points.reduce((a, p) => a + p.failures, 0), b24 = ts24.points.reduce((a, p) => a + p.bans, 0);
      mount(tiles,
        stat('Jails active', `${st.jails_active}`, `of ${st.jails_total} configured`),
        stat('Currently banned', fmtNum(st.banned_current), `${fmtNum(st.bans_total)} bans in total`),
        stat('Failures, last hour', fmtNum(f1), `${fmtNum(st.failures_current)} still within findtime`),
        stat('Bans, last 24 h', fmtNum(b24), 'new bans only'),
        stat('Uptime', fmtDuration(st.uptime_s), 'oxguard ' + st.version));
      renderTop(top);
      const u = document.getElementById('updated'); if (u) u.textContent = 'Updated ' + fmtClock(Date.now() / 1000);
      await loadChart();
    } catch (e) { if (e.status !== 401) mount(errBox, errorCard(e, loadAll)); }
  }
  const topCols = [{ key: 'ip', label: 'IP', type: 'ip' }, { key: 'failures', label: 'Failures', type: 'num', num: true }, { key: 'bans', label: 'Bans', type: 'num', num: true }, { key: 'last_seen', label: 'Last seen', type: 'time', first: 'desc' }];
  let topRows = [];
  function renderTop(rows) {
    if (rows) topRows = rows;
    if (!topRows.length) return mount(topBox, empty('inbox', 'No offenders', 'No failed attempts in the last hour. The gate is quiet.'));
    keepSortFocus(topBox, () => {
      const st = topSort, sorted = sortRows(topRows, topCols.find((c) => c.key === st.key), st.dir);
      mount(topBox, h('div', { class: 'table-wrap' }, h('table', { class: 'table table-compact' },
        h('caption', { class: 'sr-only' }, 'Top offending IP addresses in the last hour'),
        h('thead', null, sortHead(topCols, st, (k) => { topSort = nextSort(topSort, topCols, k); renderTop(); })),
        h('tbody', null, sorted.map((r) => h('tr', null, h('td', null, ipCell(r.ip, r.country)), h('td', { class: 'num' }, fmtNum(r.failures)), h('td', { class: 'num' }, fmtNum(r.bans)), h('td', null, timeEl(r.last_seen))))))));
    });
  }
  function addEvent(ev) {
    document.getElementById('feed-empty')?.remove();
    const [kind, label] = KIND_BADGE[ev.kind] || ['neutral', String(ev.kind || 'event')];
    feed.prepend(h('li', null, h('time', { datetime: new Date(ev.ts * 1000).toISOString() }, fmtClock(ev.ts)), badge(kind, label, true),
      h('span', { class: 'msg' }, ev.jail ? h('span', { class: 'tag' }, ev.jail) : null, ' ', ev.ip ? h('span', { class: 'ip' }, ev.ip + ' ') : null, h('span', { class: 'muted' }, ev.message || ''))));
    while (feed.children.length > 60) feed.lastChild.remove();
  }
  const stopPoll = poll(loadAll);
  const unsub = subscribeEvents(addEvent, (s) => { feedState.className = 'badge ' + (s === 'live' ? 'badge-ok' : 'badge-neutral'); feedState.textContent = s === 'live' ? 'live' : s === 'reconnecting' ? 'reconnecting' : 'offline'; });
  return () => { stopPoll(); unsub(); };
}

// ================= Jails =================
export function jailStatus(j) {
  if (!j.enabled) return badge('neutral', 'disabled');
  return j.running ? badge('ok', 'running') : badge('warn', 'stopped');
}
let jailSort = { key: null, dir: 'asc' };
const jailRank = (j) => (!j.enabled ? 2 : j.running ? 0 : 1);
const jailCols = [
  { key: 'name', label: 'Jail', type: 'text' }, { key: 'status', label: 'Status', type: 'num', get: jailRank }, { key: 'filter', label: 'Filter', type: 'text' },
  { key: 'currently_failed', label: 'Failed now', type: 'num', num: true }, { key: 'currently_banned', label: 'Banned now', type: 'num', num: true },
  { key: 'total_failed', label: 'Failed total', type: 'num', num: true }, { key: 'total_banned', label: 'Banned total', type: 'num', num: true },
  { key: 'policy', label: 'Ban / find / retry', sortable: false }, { key: 'open', label: '', sortable: false },
];
export function jails(root) {
  const body = h('div', null, skeletonCard(5));
  mount(root, pageHead('Jails', h('a', { class: 'btn', href: '#/config' }, 'Edit configuration')), body);
  let list = [];
  function draw() {
    if (!list.length) return mount(body, empty('jails', 'No jails configured', 'Add a jail in the configuration and reload.', h('a', { class: 'btn btn-primary', href: '#/config' }, 'Open configuration')));
    keepSortFocus(body, () => {
      const rows = sortRows(list, jailCols.find((c) => c.key === jailSort.key), jailSort.dir);
      mount(body, h('section', { class: 'card card-flush', 'aria-label': 'Jails' }, h('div', { class: 'card-body' }, h('div', { class: 'table-wrap' }, h('table', { class: 'table table-compact' },
        h('caption', { class: 'sr-only' }, 'Jails and their counters'),
        h('thead', null, sortHead(jailCols, jailSort, (k) => { jailSort = nextSort(jailSort, jailCols, k); draw(); })),
        h('tbody', null, rows.map((j) => h('tr', null,
          h('td', null, h('a', { class: 'ip', href: '#/jails/' + encodeURIComponent(j.name) }, j.name)),
          h('td', null, jailStatus(j)), h('td', null, h('span', { class: 'ip' }, j.filter)),
          h('td', { class: 'num' }, fmtNum(j.currently_failed)), h('td', { class: 'num' }, fmtNum(j.currently_banned)),
          h('td', { class: 'num' }, fmtNum(j.total_failed)), h('td', { class: 'num' }, fmtNum(j.total_banned)),
          h('td', { class: 'ip' }, `${fmtDuration(j.bantime)} / ${fmtDuration(j.findtime)} / ${j.maxretry}`),
          h('td', { class: 'actions' }, h('a', { class: 'btn btn-sm', href: '#/jails/' + encodeURIComponent(j.name), 'aria-label': 'Open jail ' + j.name }, 'Open'))))))))));
    });
  }
  async function load() {
    try { list = await api.jails(); draw(); } catch (e) { if (e.status !== 401) mount(body, errorCard(e, load)); }
  }
  return poll(load);
}

// ================= Jail detail =================
export function jailDetail(root, params) {
  const name = params[0];
  const body = h('div', null, skeletonCard(6));
  mount(root, h('div', { class: 'breadcrumb' }, h('a', { href: '#/jails' }, 'Jails'), ' / ', h('span', { class: 'ip' }, name)), body);
  let titleSet = false;
  async function load(full) {
    let j;
    try { j = await api.jail(name); } catch (e) { return e.status !== 401 && mount(body, errorCard(e, () => load(true))); }
    // After the first render only refresh counters and the ban table, so a half-typed form survives polling
    if (titleSet && !full) { renderStats(j); return updateTable(j); }
    titleSet = true;
    const action = async (fn, okMsg) => { try { await fn(); toast(okMsg); load(true); } catch (e) { toast(e.message, 'error'); } };
    const ipInput = h('input', { class: 'input mono', id: 'ban-ip', placeholder: '203.0.113.50', autocomplete: 'off', spellcheck: 'false', inputmode: 'text' });
    const form = h('form', { class: 'form-row', onSubmit: async (e) => {
      e.preventDefault();
      const ip = ipInput.value.trim();
      if (!ip) return ipInput.focus();
      if (await confirmDialog({ title: `Ban ${ip}?`, message: `${ip} will be blocked by ${j.name} until the ban time ends (${fmtDuration(j.bantime)}).`, confirmLabel: 'Ban IP', danger: true })) {
        action(() => api.ban(j.name, ip), `Banned ${ip} in ${j.name}.`); ipInput.value = '';
      }
    } }, h('div', { style: 'flex:1;min-width:200px' }, field('IP address', ipInput, 'IPv4 or IPv6. Bans it in this jail only.', 'ban-ip')), h('button', { class: 'btn btn-danger', type: 'submit' }, 'Ban IP'));

    mount(body,
      h('div', { class: 'page-head' },
        h('div', { style: 'display:flex;gap:12px;align-items:center;flex-wrap:wrap' }, h('h1', { id: 'page-title', tabindex: '-1', class: 'mono' }, j.name), jailStatus(j)),
        h('div', { class: 'btn-group' },
          j.running ? h('button', { class: 'btn', type: 'button', onClick: async () => { if (await confirmDialog({ title: `Stop ${j.name}?`, message: 'The jail stops watching its logs. Current bans stay until they expire.', confirmLabel: 'Stop jail' })) action(() => api.stop(j.name), `${j.name} stopped.`); } }, 'Stop')
            : h('button', { class: 'btn btn-ok', type: 'button', disabled: !j.enabled, onClick: () => action(() => api.start(j.name), `${j.name} started.`) }, 'Start'),
          h('a', { class: 'btn', href: '#/config/' + encodeURIComponent(j.name) }, 'Edit configuration'),
          h('button', { class: 'btn btn-danger', type: 'button', onClick: async () => { if (await deleteJailFlow(j.name)) location.hash = '#/jails'; } }, 'Delete'))),
      h('div', { class: 'stat-grid', id: 'jail-stats', style: 'margin-bottom:16px' }),
      h('div', { class: 'grid-2' },
        card('Banned IPs', h('div', { id: 'banned-box' }), null, { flush: true }),
        h('div', { class: 'stack' },
          card('Ban an IP manually', form),
          card('Policy', h('dl', { class: 'kv' }, kv('Ban time', fmtDuration(j.bantime)), kv('Find time', fmtDuration(j.findtime)), kv('Max retry', String(j.maxretry)), kv('Filter', j.filter, true), kv('Backend', j.backend, true), kv('Ignore IP', (j.ignoreip || []).join(', ') || 'none', true))),
          card('Log paths', listOrEmpty(j.logpaths, 'No log paths set.')),
          card('Actions', listOrEmpty(j.actions, 'No actions. Bans are recorded but not enforced.')))),
      card('Effective configuration', optionsTable(j.options || {}), h('span', { class: 'muted' }, 'as the daemon sees it'), { flush: true }));
    renderStats(j);
    updateTable(j);
  }
  function renderStats(j) {
    const g = document.getElementById('jail-stats');
    if (g) mount(g, stat('Failed now', fmtNum(j.currently_failed)), stat('Banned now', fmtNum(j.currently_banned)), stat('Failed total', fmtNum(j.total_failed)), stat('Banned total', fmtNum(j.total_banned)));
  }
  function updateTable(j) {
    const box = document.getElementById('banned-box');
    if (!box) return;
    if (!j.banned.length) return mount(box, empty('bans', 'No bans right now', 'The gate is quiet.'));
    mount(box, h('div', { class: 'table-wrap', style: '--table-max-h:420px' }, h('table', { class: 'table' },
      h('caption', { class: 'sr-only' }, 'Banned IP addresses in ' + j.name),
      h('thead', null, h('tr', null, ['IP', 'Banned', 'Expires in', 'Failures', ''].map((t, i) => h('th', { scope: 'col', class: i === 3 ? 'num' : null }, t)))),
      h('tbody', null, j.banned.map((b) => h('tr', null, h('td', null, ipCell(b.ip, b.country)), h('td', null, timeEl(b.banned_at)), h('td', null, b.expires_at === null ? badge('warn', 'permanent', true) : fmtIn(b.expires_at)), h('td', { class: 'num' }, fmtNum(b.failures)),
        h('td', { class: 'actions' }, unbanButton(b, () => load(true)))))))));
  }
  return poll(() => load(false));
}
function kv(k, v, mono) { return [h('dt', null, k), h('dd', { class: mono ? 'ip' : null }, v)]; }
function listOrEmpty(arr, msg) {
  return arr && arr.length ? h('ul', { class: 'plain' }, arr.map((x) => h('li', { class: 'ip' }, x))) : h('p', { class: 'muted' }, msg);
}
function optionsTable(opts) {
  const keys = Object.keys(opts).sort();
  if (!keys.length) return h('p', { class: 'muted', style: 'padding:16px' }, 'No options reported.');
  return h('div', { class: 'table-wrap' }, h('table', { class: 'table' }, h('caption', { class: 'sr-only' }, 'Effective options'),
    h('thead', null, h('tr', null, h('th', { scope: 'col' }, 'Option'), h('th', { scope: 'col' }, 'Value'))),
    h('tbody', null, keys.map((k) => h('tr', null, h('th', { scope: 'row', class: 'ip' }, k), h('td', { class: 'ip', style: 'white-space:pre-wrap;overflow-wrap:anywhere' }, String(opts[k])))))));
}
export function unbanButton(b, after) {
  return h('button', { class: 'btn btn-sm btn-ok', type: 'button', 'aria-label': `Unban ${b.ip} from ${b.jail}`, onClick: async () => {
    if (!(await confirmDialog({ title: `Unban ${b.ip}?`, message: `${b.ip} will be allowed through again in ${b.jail}. It can be banned again if it keeps failing.`, confirmLabel: 'Unban' }))) return;
    try { await api.unban(b.jail, b.ip); toast(`Unbanned ${b.ip}.`); after && after(); } catch (e) { toast(e.message, 'error'); }
  } }, 'Unban');
}

// ================= Bans =================
let banSort = { key: 'banned_at', dir: 'desc' };
const banCols = [
  { key: 'ip', label: 'IP', type: 'ip' }, { key: 'jail', label: 'Jail', type: 'text' }, { key: 'banned_at', label: 'Banned at', type: 'time', first: 'desc' },
  { key: 'expires_at', label: 'Expires in', type: 'time', get: (b) => (b.expires_at === null ? Infinity : b.expires_at) }, { key: 'failures', label: 'Failures', type: 'num', num: true }, { key: 'actions', label: '', sortable: false },
];
export function bans(root) {
  const st = { q: sessionStorage.getItem('oxguard.bq') || '', jail: '' };
  const qIn = h('input', { class: 'input', type: 'search', id: 'bq', placeholder: 'Search IP or jail', value: st.q, autocomplete: 'off', onInput: debounce((e) => { st.q = e.target.value.trim(); sessionStorage.setItem('oxguard.bq', st.q); load(); }) });
  const jSel = h('select', { class: 'select', id: 'bj', onChange: (e) => { st.jail = e.target.value; load(); } }, h('option', { value: '' }, 'All jails'));
  const box = h('div', null, skeletonCard(6));
  const count = h('span', { class: 'muted', 'aria-live': 'polite' });
  mount(root, pageHead('Bans'),
    h('div', { class: 'card', style: 'margin-bottom:16px' }, h('div', { class: 'card-body' }, h('div', { class: 'form-row' },
      h('div', { style: 'flex:1;min-width:220px' }, field('Search', qIn, null, 'bq')), h('div', { style: 'min-width:180px' }, field('Jail', jSel, null, 'bj')), count))), box);
  let jailsLoaded = false, lastList = [];
  function drawBans() {
    keepSortFocus(box, () => {
      const rows = sortRows(lastList, banCols.find((c) => c.key === banSort.key), banSort.dir);
      mount(box, h('section', { class: 'card card-flush', 'aria-label': 'Active bans' }, h('div', { class: 'card-body' }, h('div', { class: 'table-wrap', style: '--table-max-h:70vh' }, h('table', { class: 'table' },
        h('caption', { class: 'sr-only' }, 'Active bans across all jails'),
        h('thead', null, sortHead(banCols, banSort, (k) => { banSort = nextSort(banSort, banCols, k); drawBans(); })),
        h('tbody', null, rows.map((b) => h('tr', null, h('td', null, ipCell(b.ip, b.country)), h('td', null, h('a', { class: 'tag', href: '#/jails/' + encodeURIComponent(b.jail) }, b.jail)),
          h('td', null, timeEl(b.banned_at, fmtDateTime(b.banned_at))), h('td', null, b.expires_at === null ? badge('warn', 'permanent', true) : fmtIn(b.expires_at)), h('td', { class: 'num' }, fmtNum(b.failures)),
          h('td', { class: 'actions' }, b.matches && b.matches.length ? h('button', { class: 'btn btn-sm btn-ghost', type: 'button', onClick: () => showMatches(b) }, 'Log lines') : null, ' ', unbanButton(b, load))))))))));
    });
  }
  async function load() {
    try {
      if (!jailsLoaded) { jailsLoaded = true; try { (await api.jails()).forEach((j) => jSel.append(h('option', { value: j.name }, j.name))); } catch { jailsLoaded = false; } }
      const list = await api.bans({ q: st.q, jail: st.jail });
      count.textContent = `${list.length} active ban${list.length === 1 ? '' : 's'}`;
      if (!list.length) return mount(box, h('div', { class: 'card' }, st.q || st.jail ? empty('search', 'No bans match', 'Clear the search or pick another jail.') : empty('bans', 'No bans right now', 'The gate is quiet.')));
      lastList = list; drawBans();
    } catch (e) { if (e.status !== 401) mount(box, errorCard(e, load)); }
  }
  return poll(() => (document.activeElement === qIn ? null : load()));
}
function showMatches(b) {
  const dlg = openDialog({ title: `Log lines for ${b.ip}`, wide: true,
    body: h('div', null, h('p', { class: 'muted', style: 'margin-bottom:8px' }, 'Lines that triggered the ban in ' + b.jail + '. Shown as plain text.'), h('pre', { class: 'code' }, b.matches.join('\n'))),
    actions: [h('button', { class: 'btn', type: 'button', onClick: () => dlg.close() }, 'Close')] });
}
