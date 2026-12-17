// views.js: Overview, Jails, Jail detail, Bans.
import { api, subscribeEvents, setMock, isMock } from './api.js';
import { h, mount, clear, badge, ipCell, empty, skeletonCard, field, card, stat, toast, openDialog, confirmDialog, areaChart, sparkline, fmtNum, fmtDuration, fmtIn, fmtClock, fmtDateTime, timeEl, debounce, icon, keepFocus } from './ui.js';
import { dataTable, filterBans, toggleToken, hasToken, chip, countryName } from './table.js';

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
/** Sum a series into at most n buckets, for sparklines. */
function buckets(points, key, n = 24) {
  const size = Math.max(1, Math.ceil(points.length / n)), out = [];
  for (let i = 0; i < points.length; i += size) out.push(points.slice(i, i + size).reduce((a, p) => a + p[key], 0));
  return out;
}
const tile = (label, value, note, spark) => h('div', { class: 'card stat' }, h('div', { class: 'stat-label' }, label), h('div', { class: 'stat-row' }, h('div', { class: 'stat-value' }, value), spark ? sparkline(spark) : null), h('div', { class: 'stat-note' }, note));

const KINDS = ['all', 'failure', 'ban', 'unban'];
export function overview(root) {
  const win = { v: Number(sessionStorage.getItem('oxguard.win')) || 3600 };
  const tiles = h('div', { class: 'stat-grid' }, [0, 1, 2, 3].map(() => skeletonCard(2)));
  const chartBox = h('div', null, h('span', { class: 'skeleton skeleton-block' }));
  let chart = null, ts = null, sel = null, entries = [], total = 0, lkind = 'all', query = '', asked = 0, shownTimes = '', announce = false;
  const logErr = h('div');
  const selText = h('strong', { 'data-testid': 'range-summary' });
  // the summary changes with every refresh; only what the user selected is read out
  const said = h('span', { class: 'sr-only', role: 'status', 'aria-live': 'polite', 'data-testid': 'range-announce' });
  const fromSel = h('select', { class: 'select select-sm', onChange: () => pick('from') }), toSel = h('select', { class: 'select select-sm', onChange: () => pick('to') });
  const clearBtn = h('button', { class: 'btn btn-sm', type: 'button', onClick: () => setSel(null) }, 'Clear selection');
  const selBar = h('div', { class: 'selbar' }, selText, said, h('span', { class: 'spacer' }), h('label', null, 'From ', fromSel), h('label', null, 'To ', toSel), clearBtn,
    h('button', { class: 'btn btn-sm btn-ghost', type: 'button', onClick: () => logSearch.closest('section').scrollIntoView({ block: 'start' }) }, 'View entries'));
  const logWhen = h('span', { class: 'muted' });
  const logChips = h('div', { class: 'chips', role: 'group', 'aria-label': 'Entry kind' });
  const logSearch = h('input', { class: 'input', type: 'search', 'aria-label': 'Search log entries', placeholder: 'Search: text, jail:sshd, ip:203.0.113.0/24, country:CN', autocomplete: 'off', onInput: debounce((e) => { query = e.target.value; logs.resetPage(); drawLogs(); }, 150) });
  const open = new Set(); // expanded log lines survive redraws and refreshes
  const logCell = (r) => {
    if (r.kind !== 'failure') return h('span', { class: 'muted' }, r.message);
    const box = h('div', { class: 'logrow' + (open.has(r.id) ? ' open' : '') });
    const word = h('span', null, open.has(r.id) ? 'Less' : 'More');
    const btn = h('button', { class: 'btn btn-sm btn-ghost', type: 'button', 'data-fk': 'more-' + r.id, 'aria-expanded': String(open.has(r.id)), onClick: () => {
      const now = !open.has(r.id);
      if (now) open.add(r.id); else open.delete(r.id);
      box.classList.toggle('open', now); btn.setAttribute('aria-expanded', String(now)); word.textContent = now ? 'Less' : 'More';
    } }, word, h('span', { class: 'sr-only' }, ' of this log line'));
    mount(box, h('span', { class: 'logline' }, r.message), btn);
    return box;
  };
  const logs = dataTable({
    id: 'history', caption: 'Log entries in the selected time range', sort: { key: 'ts', dir: 'desc' }, pageSize: matchMedia('(max-width: 640px)').matches ? 10 : 25,
    rowKey: (r) => r.id,
    empty: () => empty('search', 'No entries', 'Nothing matches in this range.'),
    columns: [
      { key: 'ts', label: 'Time', type: 'time', first: 'desc', primary: true, cell: (r) => h('time', { datetime: new Date(r.ts * 1000).toISOString(), title: fmtDateTime(r.ts) }, fmtClock(r.ts)) },
      { key: 'kind', label: 'Kind', type: 'text', cell: (r) => badge(...KIND_BADGE[r.kind], true) },
      { key: 'jail', label: 'Jail', type: 'text', cell: (r) => h('a', { class: 'tag', href: '#/jails/' + encodeURIComponent(r.jail) }, r.jail) },
      { key: 'ip', label: 'IP', type: 'ip', cell: (r) => h('span', null, ipCell(r.ip, r.country)) },
      { key: 'message', label: 'Log line', sortable: false, wrap: true, cell: logCell },
    ],
  });
  const range = () => sel || { from: ts.points[0].t, to: ts.points[ts.points.length - 1].t + ts.step_s };
  const hm = (t) => fmtClock(t, false);
  function fillSelects() {
    const r = range(), times = ts.points.map((p) => p.t), key = times[0] + '/' + times.length + '/' + ts.step_s;
    // rebuilding an open drop-down would close it, so only when the window moved on
    if (key !== shownTimes && document.activeElement !== fromSel && document.activeElement !== toSel) {
      shownTimes = key;
      const opts = (values) => values.map((v) => h('option', { value: v }, hm(v)));
      mount(fromSel, opts(times));
      mount(toSel, opts(times.map((v) => v + ts.step_s)));
    }
    fromSel.value = r.from; toSel.value = r.to;
  }
  function pick(which) {
    let from = Number(fromSel.value), to = Number(toSel.value);
    if (!from && !to) return;
    if (!from) from = to - ts.step_s;
    if (!to) to = from + ts.step_s;
    if (to <= from) { if (which === 'from') to = from + ts.step_s; else from = to - ts.step_s; }
    setSel({ from, to });
  }
  const loadSoon = debounce(() => loadLogs(), 200); // a held arrow key asks once
  function setSel(next) {
    if (!next && !sel) return;
    sel = next; asked++; announce = true;
    chart.setSelection(sel); fillSelects(); logs.resetPage(); clearBtn.disabled = !sel;
    loadSoon();
  }
  /** The refresh moved the window: cut the selection to what the chart still shows. */
  function keepInWindow() {
    const first = ts.points[0].t;
    if (!sel || sel.from >= first) return;
    sel = sel.to > first ? { from: first, to: sel.to } : null;
    chart.setSelection(sel);
  }
  function drawLogs() {
    const n = (k) => (k === 'all' ? entries.length : entries.filter((e) => e.kind === k).length);
    keepFocus(logChips, () => mount(logChips, KINDS.map((k) => chip([k, ' ', h('strong', null, String(n(k)))], lkind === k, () => { lkind = k; logs.resetPage(); drawLogs(); }, 'lk-' + k))));
    logs.setRows(filterBans(lkind === 'all' ? entries : entries.filter((e) => e.kind === lkind), query));
  }
  async function loadLogs() {
    const r = range(), mine = ++asked;
    let res;
    try { res = await api.history(r.from, r.to, win.v); } catch (e) { if (mine === asked && e.status !== 401) mount(logErr, errorCard(e, loadLogs)); return; }
    if (mine !== asked) return; // a newer range was asked for meanwhile
    clear(logErr);
    entries = res.entries; total = res.total;
    const label = `${hm(r.from)} to ${hm(r.to)}`;
    // counted from the chart: the server sends at most 5000 entries
    const sum = (k) => ts.points.reduce((n, p) => (p.t >= r.from && p.t < r.to ? n + p[k] : n), 0);
    const summary = `${sel ? label : 'Whole window'}: ${sum('failures')} failures, ${sum('bans')} bans`;
    selText.textContent = summary;
    if (announce) { announce = false; said.textContent = summary; }
    clearBtn.disabled = !sel;
    logWhen.textContent = label + (total > entries.length ? ` · newest ${entries.length} of ${total}` : '');
    fillSelects(); drawLogs();
  }
  const feed = h('ol', { class: 'log', 'aria-label': 'Live events', 'aria-live': 'off' });
  const feedState = h('span', { class: 'badge badge-neutral' }, 'connecting');
  const errBox = h('div');
  const segs = [['3600', '1h'], ['21600', '6h'], ['86400', '24h']].map(([v, l]) =>
    h('label', null, h('input', { type: 'radio', name: 'win', value: v, checked: String(win.v) === v, onChange: () => { win.v = Number(v); sessionStorage.setItem('oxguard.win', v); sel = null; asked++; chart?.setSelection(null); logs.resetPage(); loadChart(); } }), h('span', null, l)));
  const seg = h('div', { class: 'segmented', role: 'radiogroup', 'aria-label': 'Chart window' }, segs);

  const top = dataTable({
    id: 'top', caption: 'Top offending IP addresses in the last hour', sort: { key: 'failures', dir: 'desc' },
    rowKey: (r) => r.ip,
    empty: () => empty('inbox', 'No offenders', 'No failed attempts in the last hour. The gate is quiet.'),
    columns: [
      { key: 'ip', label: 'IP', type: 'ip', primary: true, cell: (r) => ipCell(r.ip, r.country) },
      { key: 'failures', label: 'Failures', type: 'num', num: true, cell: (r) => fmtNum(r.failures) },
      { key: 'bans', label: 'Bans', type: 'num', num: true, cell: (r) => fmtNum(r.bans) },
      { key: 'last_seen', label: 'Last seen', type: 'time', first: 'desc', cell: (r) => timeEl(r.last_seen) },
    ],
  });
  const topBox = h('div', { class: 'compact' }, h('span', { class: 'skeleton skeleton-block' }));

  // live events: kind filter and pause
  let kind = 'all', paused = false;
  const kindBox = h('div', { class: 'chips', role: 'group', 'aria-label': 'Event kind' });
  const applyKind = () => feed.querySelectorAll('li').forEach((li) => { li.hidden = kind !== 'all' && li.dataset.kind !== kind; });
  const pauseBtn = h('button', { class: 'btn btn-sm', type: 'button', 'aria-pressed': 'false', onClick: () => { paused = !paused; pauseBtn.setAttribute('aria-pressed', String(paused)); mount(pauseBtn, icon(paused ? 'play' : 'pause'), paused ? 'Resume' : 'Pause'); } }, icon('pause'), 'Pause');
  const drawKinds = () => keepFocus(kindBox, () => mount(kindBox, KINDS.map((k) => chip(k, kind === k, () => { kind = k; drawKinds(); applyKind(); }, 'kind-' + k))));
  drawKinds();

  mount(root, pageHead('Overview', h('span', { class: 'muted', id: 'updated', 'aria-live': 'off' })), errBox, tiles,
    h('div', { class: 'grid-main overview-top' },
      card('Failures and bans', h('div', null, chartBox, selBar), seg),
      card('Top offenders', topBox, h('span', { class: 'muted' }, 'last hour'), { flush: true })),
    card('Log entries', h('div', null, logErr, h('div', { class: 'toolbar-row log-tools' }, logSearch, logChips), logs.el), logWhen, { flush: true }),
    card('Live events', h('div', { class: 'feed-scroll', tabindex: '0', role: 'region', 'aria-label': 'Event list' }, feed, h('div', { id: 'feed-empty' }, empty('inbox', 'Waiting for events', 'New failures and bans show up here as they happen.'))), h('div', { class: 'card-tools' }, feedState, kindBox, pauseBtn), { flush: true }));

  async function loadChart() {
    try {
      const w = win.v, next = await api.timeseries(w);
      if (w !== win.v) return; // the window was switched meanwhile
      ts = next;
      if (chart && chartBox.contains(chart)) chart.update(ts);
      else mount(chartBox, chart = areaChart(ts, { selection: sel, onSelect: (s) => setSel(s) }));
      keepInWindow();
      // a range in the past cannot gain entries, so only a live one is asked for again
      if (!sel || sel.to > ts.points[ts.points.length - 1].t - ts.step_s || !entries.length) await loadLogs();
      else fillSelects();
    } catch (e) { mount(chartBox, errorCard(e, loadChart)); }
  }
  async function loadAll() {
    try {
      const [st, ts1, ts24, offenders] = await Promise.all([api.status(), api.timeseries(3600), api.timeseries(86400), api.top(100, 3600)]);
      clear(errBox);
      const f1 = ts1.points.reduce((a, p) => a + p.failures, 0), b24 = ts24.points.reduce((a, p) => a + p.bans, 0);
      mount(tiles,
        tile('Currently banned', fmtNum(st.banned_current), `${fmtNum(st.bans_total)} bans in total`, buckets(ts24.points, 'bans')),
        tile('Failures, last hour', fmtNum(f1), `${fmtNum(st.failures_current)} still within findtime`, buckets(ts1.points, 'failures')),
        tile('Bans, last 24 h', fmtNum(b24), 'new bans only', buckets(ts24.points, 'bans')),
        tile('Jails active', `${st.jails_active}`, `of ${st.jails_total} configured`));
      if (!topBox.contains(top.el)) mount(topBox, top.el);
      top.setRows(offenders);
      const u = document.getElementById('updated'); if (u) u.textContent = 'Updated ' + fmtClock(Date.now() / 1000);
      await loadChart();
    } catch (e) { if (e.status !== 401) mount(errBox, errorCard(e, loadAll)); }
  }
  function addEvent(ev) {
    if (paused) return;
    document.getElementById('feed-empty')?.remove();
    const [tone, label] = KIND_BADGE[ev.kind] || ['neutral', String(ev.kind || 'event')];
    feed.prepend(h('li', { 'data-kind': label }, h('time', { datetime: new Date(ev.ts * 1000).toISOString() }, fmtClock(ev.ts)), badge(tone, label, true),
      h('span', { class: 'msg' }, ev.jail ? h('span', { class: 'tag' }, ev.jail) : null, ' ', ev.ip ? h('span', { class: 'ip' }, ev.ip + ' ') : null, h('span', { class: 'muted' }, ev.message || ''))));
    while (feed.children.length > 60) feed.lastChild.remove();
    applyKind();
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
const jailState = (j) => (!j.enabled ? 'disabled' : j.running ? 'running' : 'stopped');
const jailHref = (j) => '#/jails/' + encodeURIComponent(j.name);
const jailLink = (j, cls) => h('a', { class: 'ip ' + (cls || ''), href: jailHref(j), 'data-fk': 'jail-' + j.name }, j.name);
const openLink = (j) => h('a', { class: 'btn btn-sm', href: jailHref(j), 'data-fk': 'open-' + j.name, 'aria-label': 'Open jail ' + j.name }, 'Open');
const policy = (j) => `${fmtDuration(j.bantime)} / ${fmtDuration(j.findtime)} / ${j.maxretry}`;

function jailCard(j) {
  const num = (v, label) => h('div', null, h('div', { class: 'stat-value' }, fmtNum(v)), h('div', { class: 'stat-note' }, label));
  return h('section', { class: 'card jail-card', 'aria-label': 'Jail ' + j.name },
    h('div', { class: 'row-between' }, jailLink(j, 'name'), jailStatus(j)),
    h('div', { class: 'jail-nums' }, num(j.currently_banned, 'banned now'), num(j.currently_failed, 'failed now')),
    h('div', { class: 'row-between muted', style: 'font-size:var(--text-xs)' }, h('span', null, `${fmtNum(j.total_failed)} failures, ${fmtNum(j.total_banned)} bans total`), h('span', { class: 'ip', title: 'Ban time / find time / max retry' }, policy(j))),
    openLink(j));
}

export function jails(root) {
  const st = { q: '', status: 'all', view: localStorage.getItem('oxguard.jailview') === 'table' ? 'table' : 'cards' };
  const body = h('div', null, skeletonCard(5));
  const statusBox = h('div', { class: 'chips', role: 'group', 'aria-label': 'Status' });
  const viewBox = h('div', { class: 'chips', role: 'group', 'aria-label': 'View' });
  const q = h('input', { class: 'input', type: 'search', 'aria-label': 'Filter jails', placeholder: 'Filter jails', autocomplete: 'off', onInput: (e) => { st.q = e.target.value.trim().toLowerCase(); draw(); } });
  const table = dataTable({
    id: 'jails', caption: 'Jails and their counters', rowKey: (j) => j.name,
    columns: [
      { key: 'name', label: 'Jail', type: 'text', primary: true, cell: (j) => jailLink(j) },
      { key: 'status', label: 'Status', type: 'num', get: (j) => ['running', 'stopped', 'disabled'].indexOf(jailState(j)), cell: jailStatus },
      { key: 'filter', label: 'Filter', type: 'text', cell: (j) => h('span', { class: 'ip' }, j.filter) },
      { key: 'currently_failed', label: 'Failed now', type: 'num', num: true },
      { key: 'currently_banned', label: 'Banned now', type: 'num', num: true },
      { key: 'total_failed', label: 'Failed total', type: 'num', num: true },
      { key: 'total_banned', label: 'Banned total', type: 'num', num: true },
      { key: 'policy', label: 'Ban / find / retry', sortable: false, cell: (j) => h('span', { class: 'ip' }, policy(j)) },
      { key: 'open', label: '', sortable: false, cell: openLink },
    ],
  });
  mount(root, pageHead('Jails', h('a', { class: 'btn btn-primary', href: '#/config?new=1' }, 'New jail'), h('a', { class: 'btn', href: '#/config' }, 'Edit configuration')),
    h('div', { class: 'toolbar glass' }, h('div', { class: 'toolbar-row' }, q, statusBox, viewBox)), body);
  let list = null;
  function draw() {
    if (!list) return;
    keepFocus(statusBox, () => mount(statusBox, ['all', 'running', 'stopped', 'disabled'].map((k) =>
      chip([k, ' ', h('strong', null, String(k === 'all' ? list.length : list.filter((j) => jailState(j) === k).length))], st.status === k, () => { st.status = k; draw(); }, 'status-' + k))));
    keepFocus(viewBox, () => mount(viewBox, ['cards', 'table'].map((v) => chip(v === 'cards' ? 'Cards' : 'Table', st.view === v, () => { st.view = v; localStorage.setItem('oxguard.jailview', v); draw(); }, 'view-' + v))));
    if (!list.length) return mount(body, empty('jails', 'No jails configured', 'Add a jail in the configuration and reload.', h('a', { class: 'btn btn-primary', href: '#/config' }, 'Open configuration')));
    const shown = list.filter((j) => (st.status === 'all' || jailState(j) === st.status) && (j.name + ' ' + j.filter).toLowerCase().includes(st.q));
    if (!shown.length) return mount(body, h('div', { class: 'card' }, empty('search', 'No jails match', 'Clear the filter or pick another status.')));
    if (st.view === 'table') {
      if (!body.contains(table.el)) mount(body, h('section', { class: 'card card-flush', 'aria-label': 'Jails' }, h('div', { class: 'card-body' }, table.el)));
      table.setRows(shown);
    } else keepFocus(body, () => mount(body, h('div', { class: 'jail-grid' }, shown.map(jailCard))));
  }
  async function load() {
    try { list = await api.jails(); draw(); } catch (e) { if (e.status !== 401) mount(body, errorCard(e, load)); }
  }
  return poll(load);
}

// ================= Jail detail =================
const expiresCell = (b) => (b.expires_at === null ? badge('warn', 'permanent', true) : fmtIn(b.expires_at));
const banKey = (b) => b.jail + '|' + b.ip;
const logButton = (b) => (b.matches && b.matches.length ? h('button', { class: 'btn btn-sm btn-ghost', type: 'button', 'data-fk': 'log-' + banKey(b), 'aria-label': `Log lines for ${b.ip} in ${b.jail}`, onClick: () => showMatches(b) }, 'Log lines') : null);
const whoisButton = (b) => h('button', { class: 'btn btn-sm btn-ghost', type: 'button', 'data-fk': 'whois-' + banKey(b), 'aria-label': `WHOIS for ${b.ip}`, onClick: () => showWhois(b.ip) }, 'WHOIS');
const banColumns = (withJail, reload) => [
  { key: 'ip', label: 'IP', type: 'ip', primary: true, cell: (b) => h('span', null, ipCell(b.ip, b.country)) },
  withJail ? { key: 'jail', label: 'Jail', type: 'text', cell: (b) => h('a', { class: 'tag', href: '#/jails/' + encodeURIComponent(b.jail), 'data-fk': 'j-' + banKey(b) }, b.jail) } : null,
  { key: 'banned_at', label: 'Banned at', type: 'time', first: 'desc', cell: (b) => timeEl(b.banned_at, fmtDateTime(b.banned_at)) },
  { key: 'expires_at', label: 'Expires in', type: 'time', get: (b) => (b.expires_at === null ? Infinity : b.expires_at), cell: expiresCell },
  { key: 'failures', label: 'Failures', type: 'num', num: true, cell: (b) => fmtNum(b.failures) },
  { key: 'actions', label: '', sortable: false, cell: (b) => [whoisButton(b), ' ', logButton(b), ' ', unbanButton(b, reload)] },
].filter(Boolean);
export const queryInput = (attrs, onQuery) => h('input', { class: 'input', type: 'search', autocomplete: 'off', spellcheck: 'false', onInput: debounce((e) => onQuery(e.target.value.trim()), 150), ...attrs });

export function jailDetail(root, params) {
  const name = params[0];
  const statusSlot = h('span'), actions = h('div', { class: 'btn-group' });
  const body = h('div', { class: 'stack' }, skeletonCard(6));
  mount(root, h('div', { class: 'page-head' }, h('div', { class: 'head-title' }, h('h1', { id: 'page-title', tabindex: '-1', class: 'mono' }, name), statusSlot), actions), body);
  let q = '', options = {}, optionQuery = '', built = false, banned = [];
  const table = dataTable({
    id: 'jailbans', caption: 'Banned IP addresses in ' + name, rowKey: banKey, sort: { key: 'banned_at', dir: 'desc' },
    empty: () => empty('search', 'No bans match', 'Clear the search.'),
    columns: banColumns(false, () => load(true)),
  });
  const bannedBox = h('div'), optionBox = h('div');

  function drawBanned() {
    if (!banned.length) return mount(bannedBox, empty('bans', 'No bans right now', 'The gate is quiet.'));
    if (!bannedBox.contains(table.el)) mount(bannedBox, table.el);
    table.setRows(filterBans(banned, q));
  }
  const drawOptions = () => mount(optionBox, optionsTable(Object.fromEntries(Object.entries(options).filter(([k, v]) => (k + ' ' + v).toLowerCase().includes(optionQuery)))));

  function build(j) {
    const action = async (fn, okMsg) => { try { await fn(); toast(okMsg); load(true); } catch (e) { toast(e.message, 'error'); } };
    mount(statusSlot, jailStatus(j));
    mount(actions,
      j.running ? h('button', { class: 'btn', type: 'button', onClick: async () => { if (await confirmDialog({ title: `Stop ${j.name}?`, message: 'The jail stops watching its logs. Current bans stay until they expire.', confirmLabel: 'Stop jail' })) action(() => api.stop(j.name), `${j.name} stopped.`); } }, 'Stop')
        : h('button', { class: 'btn btn-ok', type: 'button', disabled: !j.enabled, onClick: () => action(() => api.start(j.name), `${j.name} started.`) }, 'Start'),
      h('a', { class: 'btn', href: '#/config/' + encodeURIComponent(j.name) }, 'Edit configuration'),
      h('button', { class: 'btn btn-danger', type: 'button', onClick: async () => { if (await deleteJailFlow(j.name)) location.hash = '#/jails'; } }, 'Delete'));
    const ipInput = h('input', { class: 'input mono', id: 'ban-ip', placeholder: '203.0.113.50', autocomplete: 'off', spellcheck: 'false', inputmode: 'text' });
    const form = h('form', { class: 'form-row', onSubmit: async (e) => {
      e.preventDefault();
      const ip = ipInput.value.trim();
      if (!ip) return ipInput.focus();
      if (await confirmDialog({ title: `Ban ${ip}?`, message: `${ip} will be blocked by ${j.name} until the ban time ends (${fmtDuration(j.bantime)}).`, confirmLabel: 'Ban IP', danger: true })) {
        action(() => api.ban(j.name, ip), `Banned ${ip} in ${j.name}.`); ipInput.value = '';
      }
    } }, h('div', { style: 'flex:1;min-width:180px' }, field('IP address', ipInput, 'IPv4 or IPv6. Bans it in this jail only.', 'ban-ip')), h('button', { class: 'btn btn-danger', type: 'submit' }, 'Ban IP'));

    mount(body,
      h('div', { class: 'stat-grid', id: 'jail-stats' }),
      h('div', { class: 'grid-main' },
        h('div', { class: 'stack' },
          card('Banned IPs', bannedBox, h('div', { class: 'card-tools' }, queryInput({ value: q, 'aria-label': 'Search bans in this jail', placeholder: 'ip: country: failures:' }, (v) => { q = v; table.resetPage(); drawBanned(); })), { flush: true }),
          card('Effective configuration', optionBox, h('div', { class: 'card-tools' }, queryInput({ value: optionQuery, 'aria-label': 'Find an option', placeholder: 'Find an option' }, (v) => { optionQuery = v.toLowerCase(); drawOptions(); })), { flush: true })),
        h('div', { class: 'stack' },
          card('Ban an IP manually', form),
          card('Policy', h('dl', { class: 'kv' }, kv('Ban time', fmtDuration(j.bantime)), kv('Find time', fmtDuration(j.findtime)), kv('Max retry', String(j.maxretry)), kv('Filter', j.filter, true), kv('Backend', j.backend, true), kv('Ignore IP', (j.ignoreip || []).join(', ') || 'none', true))),
          card('Log paths', listOrEmpty(j.logpaths, 'No log paths set.')),
          card('Actions', listOrEmpty(j.actions, 'No actions. Bans are recorded but not enforced.')))));
    built = true;
    drawOptions();
  }
  async function load(full) {
    let j;
    try { j = await api.jail(name); } catch (e) { return e.status !== 401 && mount(body, errorCard(e, () => load(true))); }
    options = j.options || {};
    banned = j.banned;
    // After the first render only refresh counters and the ban table, so a half-typed form survives polling
    if (!built || full) build(j);
    renderStats(j);
    drawBanned();
  }
  function renderStats(j) {
    const g = document.getElementById('jail-stats');
    if (g) mount(g, stat('Failed now', fmtNum(j.currently_failed)), stat('Banned now', fmtNum(j.currently_banned)), stat('Failed total', fmtNum(j.total_failed)), stat('Banned total', fmtNum(j.total_banned)));
  }
  return poll(() => load(false));
}
function kv(k, v, mono) { return [h('dt', null, k), h('dd', { class: mono ? 'ip' : null }, v)]; }
function listOrEmpty(arr, msg) {
  return arr && arr.length ? h('ul', { class: 'plain' }, arr.map((x) => h('li', { class: 'ip' }, x))) : h('p', { class: 'muted' }, msg);
}
function optionsTable(opts) {
  const keys = Object.keys(opts).sort();
  if (!keys.length) return h('p', { class: 'muted', style: 'padding:16px' }, 'No options found.');
  return h('div', { class: 'table-wrap', tabindex: '0', role: 'region', 'aria-label': 'Options', style: '--table-max-h:320px' }, h('table', { class: 'table' }, h('caption', { class: 'sr-only' }, 'Effective options'),
    h('thead', null, h('tr', null, h('th', { scope: 'col' }, 'Option'), h('th', { scope: 'col' }, 'Value'))),
    h('tbody', null, keys.map((k) => h('tr', null, h('th', { scope: 'row', class: 'ip' }, k), h('td', { class: 'ip wrap' }, String(opts[k])))))));
}
export function unbanButton(b, after) {
  return h('button', { class: 'btn btn-sm btn-ok', type: 'button', 'data-fk': 'unban-' + banKey(b), 'aria-label': `Unban ${b.ip} from ${b.jail}`, onClick: async () => {
    if (!(await confirmDialog({ title: `Unban ${b.ip}?`, message: `${b.ip} will be allowed through again in ${b.jail}. It can be banned again if it keeps failing.`, confirmLabel: 'Unban' }))) return;
    try {
      await api.unban(b.jail, b.ip);
      toast(`Unbanned ${b.ip}.`);
      if (after) await after();
      // the button is gone with its row; do not strand keyboard users at the top of the document
      if (document.activeElement === document.body) document.querySelector('main h1')?.focus({ preventScroll: true });
    } catch (e) { toast(e.message, 'error'); }
  } }, 'Unban');
}

// ================= Bans =================
const BAN_LIMIT = 5000;
const CHIP_MAX = 4;
function topValues(list, key) {
  const n = new Map();
  for (const b of list) if (b[key]) n.set(b[key], (n.get(b[key]) || 0) + 1);
  return [...n].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
}

export function bans(root, _rest, params = new URLSearchParams()) {
  let q = params.get('q') || '', list = null, more = {}, capped = false;
  const qIn = queryInput({ id: 'bq', 'aria-label': 'Search bans', placeholder: 'Search IP, jail or country', 'aria-describedby': 'bq-hint', value: q }, (v) => setQuery(v, false));
  const chips = h('div', { class: 'chips' });
  const count = h('span', { class: 'muted', role: 'status', style: 'margin-left:auto' });
  const note = h('p', { class: 'muted', hidden: true }, `More than ${fmtNum(BAN_LIMIT)} bans: only the newest ${fmtNum(BAN_LIMIT)} are searched.`);
  const box = h('div', null, skeletonCard(6));
  const table = dataTable({
    id: 'bans', caption: 'Active bans across all jails', rowKey: banKey,
    sort: { key: params.get('sort') || 'banned_at', dir: params.get('dir') === 'asc' ? 'asc' : 'desc' },
    page: Number(params.get('page')) || 1,
    empty: () => h('div', null, empty('search', 'No bans match', 'Nothing fits this search.', h('button', { class: 'btn', type: 'button', onClick: () => setQuery('') }, 'Clear all filters'))),
    columns: banColumns(true, () => load()),
    onChange: sync,
  });
  /** Keep the view in the address bar, without a new history entry or a re-route. */
  function sync() {
    const p = new URLSearchParams(), st = table.state;
    if (q) p.set('q', q);
    if (st.page > 1) p.set('page', st.page);
    if (st.sort.key !== 'banned_at' || st.sort.dir !== 'desc') { p.set('sort', st.sort.key); p.set('dir', st.sort.dir); }
    const s = p.toString();
    history.replaceState(null, '', '#/bans' + (s ? '?' + s : ''));
  }
  function setQuery(next, write = true) {
    q = next;
    if (write) qIn.value = next;
    table.resetPage();
    draw();
    sync();
  }
  const phone = window.matchMedia('(max-width: 640px)');
  let sheet = null; // the phone "Filter and sort" dialog, while open
  const sheetBody = h('div', { class: 'stack' }), showBtn = h('button', { class: 'btn btn-primary', type: 'button', onClick: () => sheet?.close() });
  const filtersBtn = h('button', { class: 'btn filters-button', type: 'button', 'aria-haspopup': 'dialog', onClick: openSheet }, icon('filters'), 'Filters');

  const group = (label, key, values, text) => {
    const shown = more[key] ? values : values.slice(0, CHIP_MAX);
    return h('div', { class: 'chip-group', role: 'group', 'aria-label': label }, h('span', { class: 'chip-label', 'aria-hidden': 'true' }, label),
      shown.map(([v, n]) => { const token = `${key}:${v}`; return chip([text ? text(v) : v, ' ', h('strong', null, String(n))], hasToken(q, token), () => setQuery(toggleToken(q, token)), 'chip-' + token); }),
      values.length > CHIP_MAX ? h('button', { class: 'chip', type: 'button', 'data-fk': 'more-' + key, 'aria-expanded': String(!!more[key]), onClick: () => { more[key] = !more[key]; draw(); } }, more[key] ? 'less' : 'more') : null);
  };
  const filterGroups = (now) => [
    group('Jail', 'jail', topValues(list, 'jail')),
    group('Country', 'country', topValues(list, 'country')),
    h('div', { class: 'chip-group', role: 'group', 'aria-label': 'Expiry' }, h('span', { class: 'chip-label', 'aria-hidden': 'true' }, 'Expiry'),
      [['is:permanent', 'permanent'], ['is:expiring', 'under 1h']].map(([token, label]) => chip([label, ' ', h('strong', null, String(filterBans(list, token, now).length))], hasToken(q, token), () => setQuery(toggleToken(q, token)), 'chip-' + token))),
  ];
  const SORTS = [['Newest', 'banned_at', 'desc'], ['Expiry', 'expires_at', 'asc'], ['Failures', 'failures', 'desc'], ['IP', 'ip', 'asc']];
  const sortGroup = () => h('div', { class: 'chip-group', role: 'group', 'aria-label': 'Sort by' }, h('span', { class: 'chip-label', 'aria-hidden': 'true' }, 'Sort by'),
    SORTS.map(([label, key, dir]) => chip(label, table.state.sort.key === key && table.state.sort.dir === dir, () => { table.setSort(key, dir); draw(); }, 'sort-by-' + key)));
  const clearBtn = () => (q ? h('button', { class: 'chip', type: 'button', 'data-fk': 'clear', onClick: () => { setQuery(''); if (!sheet) qIn.focus(); } }, 'Clear all') : null);

  function openSheet() {
    sheet = openDialog({ title: 'Filter and sort', body: sheetBody, actions: [showBtn], onClose: () => { sheet = null; draw(); } });
    draw();
  }
  function draw() {
    if (!list) return;
    const now = Date.now() / 1000, rows = filterBans(list, q, now);
    const summary = q ? `${fmtNum(rows.length)} of ${fmtNum(list.length)} bans match` : `${fmtNum(list.length)} active ban${list.length === 1 ? '' : 's'}`;
    if (count.textContent !== summary) count.textContent = summary; // a live region: rewriting it re-announces
    note.hidden = !capped;
    showBtn.textContent = `Show ${fmtNum(rows.length)} bans`;
    if (sheet) keepFocus(sheetBody, () => mount(sheetBody, filterGroups(now), sortGroup(), h('div', null, clearBtn())));
    // phones: the chips live in a sheet, only the active filters stay above the list
    keepFocus(chips, () => mount(chips, phone.matches
      ? q.split(/\s+/).filter(Boolean).map((t) => h('button', { class: 'chip', type: 'button', 'aria-pressed': 'true', 'data-fk': 'active-' + t, 'aria-label': 'Remove filter ' + t, onClick: () => setQuery(toggleToken(q, t)) }, t + ' ✕'))
      : filterGroups(now),
      clearBtn()));
    if (!list.length) return mount(box, h('div', { class: 'card' }, empty('bans', 'No bans right now', 'The gate is quiet.')));
    if (!box.contains(table.el)) mount(box, h('section', { class: 'card card-flush', 'aria-label': 'Active bans' }, h('div', { class: 'card-body' }, table.el)));
    table.setRows(rows);
  }
  mount(root, pageHead('Bans'),
    h('div', { class: 'toolbar glass' },
      h('div', { class: 'toolbar-row' }, qIn, h('span', { class: 'search-hint', id: 'bq-hint' }, 'Also jail: country: ip: failures:>5 is:permanent'), filtersBtn),
      h('div', { class: 'chips-row' }, chips, count)),
    note, box);
  async function load() {
    try {
      const next = await api.bans({ limit: BAN_LIMIT });
      capped = next.length >= BAN_LIMIT && (await api.status()).banned_current > next.length;
      list = next;
      draw();
    } catch (e) { if (e.status !== 401) mount(box, errorCard(e, load)); }
  }
  phone.addEventListener('change', draw);
  const stop = poll(load);
  return () => { stop(); phone.removeEventListener('change', draw); sheet?.close(); };
}
// WHOIS text comes from third parties: every value goes in as text, never as markup.
const WHOIS_FIELDS = [['network', 'Network'], ['range', 'Range'], ['cidr', 'CIDR'], ['organization', 'Organization'], ['country', 'Country'], ['abuse_contact', 'Abuse contact'], ['created', 'Registered'], ['updated', 'Updated']];
function showWhois(ip) {
  const body = h('div', { class: 'stack', 'aria-live': 'polite' }, h('p', { class: 'muted' }, `Asking the registries about ${ip}...`));
  const dlg = openDialog({ title: `WHOIS for ${ip}`, wide: true, body,
    actions: [h('button', { class: 'btn', type: 'button', onClick: () => dlg.close() }, 'Close')] });
  api.whois(ip).then((r) => {
    const rows = WHOIS_FIELDS.filter(([k]) => r[k]);
    mount(body,
      h('p', { class: 'muted' }, `Answer from ${r.server}. Written by the registry and its customers; shown as plain text.`),
      rows.length ? h('dl', { class: 'kv' }, rows.map(([k, label]) => [h('dt', null, label), h('dd', null, r[k])])) : h('p', null, 'No details could be read from the answer.'),
      h('details', null, h('summary', null, 'Full answer'), h('pre', { class: 'code', tabindex: '0' }, r.raw || '')));
  }, (e) => {
    mount(body, h('p', { role: 'alert' }, e.message || 'The lookup failed.'));
  });
}
function showMatches(b) {
  const dlg = openDialog({ title: `Log lines for ${b.ip}`, wide: true,
    body: h('div', null, h('p', { class: 'muted', style: 'margin-bottom:8px' }, 'Lines that triggered the ban in ' + b.jail + '. Shown as plain text.'), h('pre', { class: 'code', tabindex: '0' }, b.matches.join('\n'))),
    actions: [h('button', { class: 'btn', type: 'button', onClick: () => dlg.close() }, 'Close')] });
}
