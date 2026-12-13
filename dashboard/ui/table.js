// table.js: ban query language and the shared paginated, sortable table.
import { h, mount, icon, sortRows, sortHead, nextSort, keepFocus, ipKey } from './ui.js';

const KEYS = new Set(['jail', 'country', 'ip', 'failures', 'is']);
const regionNames = new Intl.DisplayNames(['en'], { type: 'region' });
export const countryName = (c) => (c ? regionNames.of(c) || c : '');

const tokens = (q) => String(q || '').split(/\s+/).filter(Boolean);
/** Split "key:value". Unknown keys (and IPv6 addresses) are free text. */
function term(token) {
  const i = token.indexOf(':');
  const key = i > 0 ? token.slice(0, i).toLowerCase() : '';
  return KEYS.has(key) && i < token.length - 1 ? { key, value: token.slice(i + 1).toLowerCase() } : { key: 'text', value: token.toLowerCase() };
}

/** True when the address lies in "a.b.c.d/n" (or the IPv6 form); without a slash it is a prefix match. */
function ipMatch(ip, spec) {
  const [base, bits] = spec.split('/');
  if (bits === undefined) return ip.toLowerCase().startsWith(base);
  const a = ipKey(ip), b = ipKey(base);
  if (a[0] !== b[0] || a[0] === 9) return false;
  const width = a[0] === 4 ? 8 : 16, parts = a[0] === 4 ? 4 : 8;
  let left = Number(bits);
  if (!Number.isInteger(left) || left < 0 || left > width * parts) return false;
  for (let i = 1; i <= parts && left > 0; i++, left -= width) {
    const shift = width - Math.min(width, left);
    if ((a[i] >> shift) !== (b[i] >> shift)) return false;
  }
  return true;
}

function matches(b, { key, value }, now) {
  switch (key) {
    case 'jail': return (b.jail || '').toLowerCase() === value;
    case 'country': return (b.country || '').toLowerCase() === value;
    case 'ip': return ipMatch(b.ip, value);
    case 'failures': {
      const m = /^(>=|<=|>|<|=)?(\d+)$/.exec(value);
      if (!m) return false;
      const n = Number(m[2]), v = b.failures;
      return { '>': v > n, '>=': v >= n, '<': v < n, '<=': v <= n, '=': v === n }[m[1] || '='];
    }
    case 'is':
      if (value === 'permanent') return b.expires_at === null;
      if (value === 'expiring') return b.expires_at !== null && b.expires_at - now < 3600;
      return false;
    default: return [b.ip, b.jail, b.country, countryName(b.country), b.message].some((x) => (x || '').toLowerCase().includes(value));
  }
}

/** Filter bans by a query. Terms with the same key are alternatives, different keys (and free words) must all match. */
export function filterBans(bans, query, now = Date.now() / 1000) {
  const groups = new Map();
  tokens(query).map(term).forEach((t, i) => {
    const g = t.key === 'jail' || t.key === 'country' ? t.key : i;
    groups.set(g, [...(groups.get(g) || []), t]);
  });
  const all = [...groups.values()];
  return all.length ? bans.filter((b) => all.every((g) => g.some((t) => matches(b, t, now)))) : bans.slice();
}

export const hasToken = (query, token) => tokens(query).some((t) => t.toLowerCase() === token.toLowerCase());
export function toggleToken(query, token) {
  const list = tokens(query);
  return (hasToken(query, token) ? list.filter((t) => t.toLowerCase() !== token.toLowerCase()) : [...list, token]).join(' ');
}

/** Toggle button styled as a chip. fk keeps keyboard focus across re-renders. */
export function chip(label, pressed, onClick, fk) {
  return h('button', { class: 'chip', type: 'button', 'aria-pressed': String(!!pressed), 'data-fk': fk || null, onClick }, label);
}

// ---------- the table ----------
const SIZES = [10, 25, 50, 100];
const sizeKey = (id) => 'oxguard.size.' + id;

/**
 * Paginated, sortable table that turns into labelled cards on phones.
 * columns: {key, label, type, num, sortable, get, first, cell(row), primary}. rowKey(row) identifies a row across re-renders.
 * Filtering is the caller's job: pass the matching rows to setRows().
 */
export function dataTable({ id, caption, columns, sort = { key: null, dir: 'asc' }, page = 1, pageSize = 10, rowKey, empty, onChange }) {
  const stored = Number(localStorage.getItem(sizeKey(id)));
  const state = { sort: { ...sort }, page, size: SIZES.includes(stored) ? stored : pageSize };
  const el = h('div', { class: 'datatable', id: id + '-table' });
  let rows = [], loaded = false;

  const pages = () => Math.max(1, Math.ceil(rows.length / state.size));
  const go = (p) => { state.page = Math.max(1, Math.min(pages(), p)); draw(); onChange && onChange(state); };

  function pager(total, from, to) {
    const last = pages(), p = state.page;
    const nums = [...new Set([1, p - 1, p, p + 1, last])].filter((n) => n >= 1 && n <= last).sort((a, b) => a - b);
    const list = nums.flatMap((n, i) => {
      const btn = h('button', { class: 'btn btn-sm pager-num' + (n === p ? ' btn-primary' : ' btn-ghost'), type: 'button', 'data-fk': 'page-' + n, 'aria-current': n === p ? 'page' : null, 'aria-label': 'Page ' + n, onClick: () => go(n) }, String(n));
      return i && n - nums[i - 1] > 1 ? [h('span', { class: 'pager-num muted', 'aria-hidden': 'true' }, '…'), btn] : [btn];
    });
    const size = h('select', { class: 'select select-sm', 'data-fk': 'size', onChange: (e) => { state.size = Number(e.target.value); localStorage.setItem(sizeKey(id), e.target.value); go(1); } },
      SIZES.map((n) => h('option', { value: n, selected: n === state.size }, String(n))));
    const step = (label, to_, disabled, ic, fk) => h('button', { class: 'btn btn-sm btn-icon', type: 'button', 'aria-label': label, 'data-fk': fk, 'aria-disabled': disabled ? 'true' : null, onClick: () => { if (!disabled) go(to_); } }, icon(ic));
    return h('nav', { class: 'pager', 'aria-label': 'Pagination' },
      h('span', { class: 'muted' }, total ? `${from}–${to} of ${total}` : '0 of 0'),
      h('span', { class: 'spacer' }),
      h('label', { class: 'pager-size muted' }, 'Rows per page ', size),
      h('div', { class: 'pager-buttons' }, step('Previous page', p - 1, p <= 1, 'left', 'prev'), list, h('span', { class: 'pager-short' }, `Page ${p} of ${last}`), step('Next page', p + 1, p >= last, 'right', 'next')));
  }

  function draw() {
    if (!loaded) return;
    if (!rows.length && empty) return mount(el, empty());
    const col = columns.find((c) => c.key === state.sort.key);
    const sorted = col ? sortRows(rows, col, state.sort.dir) : rows;
    state.page = Math.max(1, Math.min(pages(), state.page));
    const start = (state.page - 1) * state.size, shown = sorted.slice(start, start + state.size);
    const head = sortHead(columns, state.sort, (k) => { state.sort = nextSort(state.sort, columns, k); state.page = 1; draw(); onChange && onChange(state); });
    head.setAttribute('role', 'row');
    head.querySelectorAll('th').forEach((th) => th.setAttribute('role', 'columnheader'));
    head.querySelectorAll('button[data-sort]').forEach((b) => b.setAttribute('data-fk', 'sort-' + b.dataset.sort));
    // explicit roles: the phone layout changes display, which would otherwise drop the table semantics
    const table = h('table', { class: 'table table-cards', role: 'table' },
      h('caption', { class: 'sr-only' }, caption),
      h('thead', { role: 'rowgroup' }, head),
      h('tbody', { role: 'rowgroup' }, shown.map((r) => h('tr', { role: 'row' }, columns.map((c) => {
        const content = c.cell ? c.cell(r, rowKey ? rowKey(r) : '') : String(r[c.key] ?? '-');
        return h('td', { role: 'cell', class: [c.num ? 'num' : '', c.sortable === false && !c.label ? 'actions' : '', c.primary ? 'primary' : '', c.wrap ? 'wrap' : ''].join(' ').trim() || null, 'data-label': c.label || null }, content);
      })))));
    keepFocus(el, () => mount(el, h('div', { class: 'table-wrap' }, table), pager(rows.length, rows.length ? start + 1 : 0, start + shown.length)));
  }

  return {
    el,
    state,
    setRows(next) { rows = next; loaded = true; draw(); },
    setPage: go,
    setSort(key, dir) { state.sort = { key, dir }; state.page = 1; draw(); onChange && onChange(state); },
    resetPage() { state.page = 1; },
  };
}
