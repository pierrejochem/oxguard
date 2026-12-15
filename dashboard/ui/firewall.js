// firewall.js: the firewall commands oxguard renders for each active ban. Read-only.
// Commands are plain text (h() sets textContent); they can carry text from attacker-controlled log lines.
import { api } from './api.js';
import { h, mount, badge, ipCell, empty, skeletonCard, card, fmtNum, fmtIn, fmtDateTime, timeEl, keepFocus, toast } from './ui.js';
import { dataTable, filterBans, toggleToken, hasToken, chip } from './table.js';
import { poll, errorCard, pageHead, queryInput } from './views.js';

const LIMIT = 5000;
const CHIP_MAX = 4;
const ruleKey = (r) => r.jail + '|' + r.action + '|' + r.ip;

async function copy(text) {
  try { await navigator.clipboard.writeText(text); toast('Command copied.'); }
  catch { toast('Could not copy the command.', 'error'); }
}

const commandCell = (r) => {
  if (r.error) return h('div', { class: 'alert alert-danger' }, h('span', null, 'Could not render: ' + r.error));
  return h('div', { class: 'cmd-cell' },
    h('code', { class: 'cmd' }, r.command),
    h('button', { class: 'btn btn-sm btn-ghost', type: 'button', 'data-fk': 'copy-' + ruleKey(r), 'aria-label': `Copy command for ${r.ip} in ${r.jail}`, onClick: () => copy(r.command) }, 'Copy'));
};

const columns = [
  { key: 'ip', label: 'IP', type: 'ip', primary: true, cell: (r) => h('span', null, ipCell(r.ip, r.country)) },
  { key: 'jail', label: 'Jail', type: 'text', cell: (r) => h('a', { class: 'tag', href: '#/jails/' + encodeURIComponent(r.jail), 'data-fk': 'j-' + ruleKey(r) }, r.jail) },
  { key: 'action', label: 'Action', type: 'text', cell: (r) => h('span', { class: 'tag' }, r.action) },
  { key: 'command', label: 'Command', sortable: false, wrap: true, cell: commandCell },
  { key: 'banned_at', label: 'Banned at', type: 'time', first: 'desc', cell: (r) => timeEl(r.banned_at, fmtDateTime(r.banned_at)) },
  { key: 'expires_at', label: 'Expires in', type: 'time', get: (r) => (r.expires_at === null ? Infinity : r.expires_at), cell: (r) => (r.expires_at === null ? badge('warn', 'permanent', true) : fmtIn(r.expires_at)) },
];

function setupCard(setup) {
  const items = setup.map((s) => h('div', { class: 'stack' },
    h('h3', null, `${s.jail} · ${s.action}`),
    s.error ? h('div', { class: 'alert alert-danger' }, h('span', null, 'Could not render: ' + s.error))
      : s.start ? h('pre', { class: 'code', tabindex: '0' }, s.start)
        : h('p', { class: 'muted' }, 'No start command.')));
  return card('Setup commands', items.length ? h('div', { class: 'stack' }, items) : h('p', { class: 'muted' }, 'No jail is loaded.'), null, { label: 'Setup commands' });
}

export function firewall(root, _rest, params = new URLSearchParams()) {
  let q = params.get('q') || '', data = null;
  const qIn = queryInput({ id: 'fq', 'aria-label': 'Search firewall rules', placeholder: 'Search IP, jail, action or command', 'aria-describedby': 'fq-hint', value: q }, (v) => setQuery(v, false));
  const chips = h('div', { class: 'chips' });
  const count = h('span', { class: 'muted', role: 'status', style: 'margin-left:auto' });
  const box = h('div', null, skeletonCard(6));
  const setupBox = h('div');
  const table = dataTable({
    id: 'rules', caption: 'Firewall commands for active bans', rowKey: ruleKey,
    sort: { key: params.get('sort') || 'banned_at', dir: params.get('dir') === 'asc' ? 'asc' : 'desc' },
    page: Number(params.get('page')) || 1,
    empty: () => h('div', null, empty('search', 'No rules match', 'Nothing fits this search.', h('button', { class: 'btn', type: 'button', onClick: () => setQuery('') }, 'Clear search'))),
    columns,
    onChange: sync,
  });
  function sync() {
    const p = new URLSearchParams(), st = table.state;
    if (q) p.set('q', q);
    if (st.page > 1) p.set('page', st.page);
    if (st.sort.key !== 'banned_at' || st.sort.dir !== 'desc') { p.set('sort', st.sort.key); p.set('dir', st.sort.dir); }
    const s = p.toString();
    history.replaceState(null, '', '#/firewall' + (s ? '?' + s : ''));
  }
  function setQuery(next, write = true) {
    q = next;
    if (write) qIn.value = next;
    table.resetPage();
    draw();
    sync();
  }
  const jailCounts = (rows) => {
    const n = new Map();
    for (const r of rows) n.set(r.jail, (n.get(r.jail) || 0) + 1);
    return [...n].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
  };
  let moreJails = false, setupSig = null;
  function draw() {
    if (!data) return;
    // free-text search also covers the action and the command
    const all = data.rules.map((r) => ({ ...r, message: [r.action, r.command || r.error || ''].join(' ') }));
    const rows = filterBans(all, q);
    const summary = q ? `${fmtNum(rows.length)} of ${fmtNum(all.length)} rules match` : `${fmtNum(all.length)} rule${all.length === 1 ? '' : 's'}`;
    if (count.textContent !== summary) count.textContent = summary;
    const jails = jailCounts(all), shown = moreJails ? jails : jails.slice(0, CHIP_MAX);
    keepFocus(chips, () => mount(chips, jails.length > 1 ? h('div', { class: 'chip-group', role: 'group', 'aria-label': 'Jail' }, h('span', { class: 'chip-label', 'aria-hidden': 'true' }, 'Jail'),
      shown.map(([j, c]) => chip([j, ' ', h('strong', null, String(c))], hasToken(q, 'jail:' + j), () => setQuery(toggleToken(q, 'jail:' + j)), 'chip-jail-' + j)),
      jails.length > CHIP_MAX ? h('button', { class: 'chip', type: 'button', 'data-fk': 'more-jails', 'aria-expanded': String(moreJails), onClick: () => { moreJails = !moreJails; draw(); } }, moreJails ? 'less' : 'more') : null) : null,
    q ? h('button', { class: 'chip', type: 'button', 'data-fk': 'clear', onClick: () => setQuery('') }, 'Clear all') : null));
    if (!all.length) mount(box, h('div', { class: 'card' }, empty('bans', 'No firewall rules right now', 'Rules appear here when oxguard bans an address.')));
    else {
      if (!box.contains(table.el)) mount(box, h('section', { class: 'card card-flush', 'aria-label': 'Firewall rules' }, h('div', { class: 'card-body' }, table.el)));
      table.setRows(rows);
    }
    // rebuild only on a change: a refresh must not drop keyboard focus or a text selection
    const sig = JSON.stringify(data.setup);
    if (sig !== setupSig) { setupSig = sig; mount(setupBox, setupCard(data.setup)); }
  }
  mount(root, pageHead('Firewall'),
    h('div', { class: 'toolbar glass' },
      h('div', { class: 'toolbar-row' }, qIn, h('span', { class: 'search-hint', id: 'fq-hint' }, 'Also jail: ip: is:permanent')),
      h('div', { class: 'chips-row' }, chips, count)),
    h('p', { class: 'muted' }, 'The commands oxguard runs for each active ban. This page only shows them.'),
    box, setupBox);
  async function load() {
    try { data = await api.rules({ limit: LIMIT }); draw(); }
    catch (e) { if (e.status !== 401) mount(box, errorCard(e, load)); }
  }
  return poll(load);
}
