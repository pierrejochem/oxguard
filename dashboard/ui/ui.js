// ui.js: DOM helpers, formatting, toasts, dialogs, charts.
// RULE: never use innerHTML/outerHTML/insertAdjacentHTML. All dynamic text goes through h() (textContent).

const SVG_NS = 'http://www.w3.org/2000/svg';

/** Create an element. attrs: class, on* handlers, dataset, boolean attrs, others as attributes. Children: strings (text), nodes, arrays, null. */
export function h(tag, attrs, ...children) {
  const el = document.createElement(tag);
  apply(el, attrs);
  append(el, children);
  return el;
}
export function s(tag, attrs, ...children) {
  const el = document.createElementNS(SVG_NS, tag);
  apply(el, attrs);
  append(el, children);
  return el;
}
function apply(el, attrs) {
  if (!attrs) return;
  for (const [k, v] of Object.entries(attrs)) {
    if (v === null || v === undefined || v === false) continue;
    if (k === 'class') el.setAttribute('class', v);
    else if (k === 'text') el.textContent = String(v);
    else if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2).toLowerCase(), v);
    else if (k === 'value' && 'value' in el) el.value = v;
    else if (k === 'checked' || k === 'disabled' || k === 'selected' || k === 'readOnly') el[k] = !!v;
    else el.setAttribute(k, v === true ? '' : String(v));
  }
}
function append(el, children) {
  for (const c of children.flat(Infinity)) {
    if (c === null || c === undefined || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
}
export function clear(el) { while (el.firstChild) el.removeChild(el.firstChild); return el; }
export function mount(el, ...children) { clear(el); append(el, children); return el; }

// ---------- icons (stroke, 24px grid) ----------
const ICONS = {
  overview: 'M3 12l9-8 9 8M5 10v10h14V10',
  jails: 'M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z',
  bans: 'M12 3a9 9 0 100 18 9 9 0 000-18zM5.6 5.6l12.8 12.8',
  firewall: 'M3 5h18v14H3zM3 12h18M9 5v7M15 12v7',
  filters: 'M3 5h18l-7 8v6l-4-2v-4z',
  config: 'M4 7h10M18 7h2M4 17h2M10 17h10M14 4v6M6 14v6',
  settings: 'M12 15a3 3 0 100-6 3 3 0 000 6zM19 12l2-1-2-4-2 1a7 7 0 00-2-1l-.5-2h-4L10 7a7 7 0 00-2 1L6 7l-2 4 2 1a7 7 0 000 2l-2 1 2 4 2-1a7 7 0 002 1l.5 2h4l.5-2a7 7 0 002-1l2 1 2-4-2-1a7 7 0 000-2z',
  menu: 'M4 6h16M4 12h16M4 18h16',
  inbox: 'M3 13l3-8h12l3 8v6H3zM3 13h5l1 3h6l1-3h5',
  search: 'M11 4a7 7 0 100 14 7 7 0 000-14zM21 21l-5-5',
  close: 'M6 6l12 12M18 6L6 18',
  left: 'M15 6l-6 6 6 6',
  right: 'M9 6l6 6-6 6',
  more: 'M5 12h.01M12 12h.01M19 12h.01',
  sun: 'M12 8a4 4 0 100 8 4 4 0 000-8zM12 2v2M12 20v2M2 12h2M20 12h2M5 5l1.5 1.5M17.5 17.5L19 19M19 5l-1.5 1.5M6.5 17.5L5 19',
  collapse: 'M4 5h16v14H4zM9 5v14',
  pause: 'M9 6v12M15 6v12',
  play: 'M8 5l11 7-11 7z',
};
export function icon(name) {
  return s('svg', { viewBox: '0 0 24 24', 'aria-hidden': 'true', focusable: 'false' }, s('path', { d: ICONS[name] || ICONS.inbox }));
}

// ---------- formatting ----------
const nf = new Intl.NumberFormat('en');
export const fmtNum = (n) => (n === null || n === undefined ? '-' : nf.format(n));
export function fmtDuration(sec) {
  if (sec === null || sec === undefined) return '-';
  sec = Math.round(sec);
  if (sec < 0) return 'permanent';
  if (sec < 60) return sec + 's';
  const d = Math.floor(sec / 86400), hh = Math.floor((sec % 86400) / 3600), m = Math.floor((sec % 3600) / 60);
  const parts = [];
  if (d) parts.push(d + 'd');
  if (hh) parts.push(hh + 'h');
  if (m && parts.length < 2) parts.push(m + 'm');
  if (!parts.length) parts.push(Math.floor(sec / 60) + 'm');
  return parts.slice(0, 2).join(' ');
}
export function fmtAgo(ts, now = Date.now() / 1000) {
  if (!ts) return '-';
  const d = now - ts;
  if (d < 5) return 'just now';
  return fmtDuration(d) + ' ago';
}
export function fmtIn(ts, now = Date.now() / 1000) {
  if (ts === null || ts === undefined) return 'never';
  const d = ts - now;
  return d <= 0 ? 'expired' : fmtDuration(d);
}
const pad = (n) => String(n).padStart(2, '0');
export function fmtClock(ts, withSeconds = true) {
  const d = new Date(ts * 1000);
  return pad(d.getHours()) + ':' + pad(d.getMinutes()) + (withSeconds ? ':' + pad(d.getSeconds()) : '');
}
export function fmtDateTime(ts) {
  if (!ts) return '-';
  const d = new Date(ts * 1000);
  return d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate()) + ' ' + fmtClock(ts, false);
}
export function timeEl(ts, text) {
  const t = h('time', { datetime: new Date(ts * 1000).toISOString(), title: fmtDateTime(ts) }, text ?? fmtAgo(ts));
  return t;
}

// ---------- small components ----------
export function badge(kind, text, noDot) { return h('span', { class: `badge badge-${kind}${noDot ? ' no-dot' : ''}` }, text); }
const regionNames = new Intl.DisplayNames(['en'], { type: 'region' });
/** IP address, followed by its country code (full name on hover) when known. */
export function ipCell(ip, country) {
  const addr = h('span', { class: 'ip' }, ip);
  if (!country) return addr;
  const name = regionNames.of(country) || country;
  return [addr, ' ', h('abbr', { class: 'tag', title: name, 'aria-label': name }, country)];
}
export function empty(iconName, title, text, ...actions) {
  return h('div', { class: 'empty' }, icon(iconName), h('div', { class: 'empty-title' }, title), text ? h('p', null, text) : null, actions.length ? h('div', { class: 'btn-group' }, actions) : null);
}
export function skeletonCard(lines = 4) {
  const box = h('div', { class: 'card-body', 'aria-hidden': 'true' });
  for (let i = 0; i < lines; i++) box.append(h('span', { class: 'skeleton skeleton-line', style: `width:${90 - i * 12}%` }));
  return h('div', { class: 'card' }, box);
}
export function field(label, control, hint, id) {
  id = id || control.id || ('f' + Math.random().toString(36).slice(2, 8));
  control.id = id;
  const wrap = h('div', { class: 'field' }, h('label', { class: 'label', for: id }, label), control);
  if (hint) { const hn = h('div', { class: 'hint', id: id + '-hint' }, hint); control.setAttribute('aria-describedby', id + '-hint'); wrap.append(hn); }
  return wrap;
}
export function card(title, body, headExtra, opts = {}) {
  return h('section', { class: 'card' + (opts.flush ? ' card-flush' : ''), 'aria-label': opts.label || title },
    title || headExtra ? h('div', { class: 'card-head' }, title ? h('h2', null, title) : h('span'), headExtra) : null,
    h('div', { class: 'card-body' }, body));
}
export function stat(label, value, note, emphasis) {
  return h('div', { class: 'card stat' + (emphasis ? ' stat-emphasis' : '') }, h('div', { class: 'stat-label' }, label), h('div', { class: 'stat-value' }, value), h('div', { class: 'stat-note' }, note || ' '));
}

// ---------- toasts (aria-live) ----------
let region;
export function toast(message, kind = 'ok', ms = 5000) {
  if (!region) {
    region = h('div', { class: 'toast-region', role: 'status', 'aria-live': 'polite', 'aria-atomic': 'false' });
    document.body.append(region);
  }
  const t = h('div', { class: `toast toast-${kind}`, role: kind === 'error' ? 'alert' : null },
    h('div', { class: 'toast-msg' }, message),
    h('button', { class: 'btn btn-ghost btn-sm btn-icon', type: 'button', 'aria-label': 'Dismiss', onClick: () => removeToast(t) }, icon('close')));
  t.querySelector('svg').style.cssText = 'width:14px;height:14px;stroke:currentColor;fill:none;stroke-width:2';
  region.append(t);
  if (ms) setTimeout(() => removeToast(t), ms);
  const live = () => region.querySelectorAll('.toast:not(.leaving)');
  while (live().length > 4) removeToast(live()[0]);
}
/** Fade a toast out (faster than it came in), then remove it. */
function removeToast(t) {
  if (!t.isConnected || t.classList.contains('leaving')) return;
  t.classList.add('leaving');
  const done = () => t.remove();
  const ms = transitionMs(t);
  if (!ms) return done();
  t.addEventListener('transitionend', (e) => { if (e.target === t) done(); });
  setTimeout(done, ms + 100); // fallback: transitionend can lag on a slow frame or never come in a hidden tab
}
/** Longest transition running on el, in ms (0 = none, so there is nothing to wait for). */
function transitionMs(el) {
  const cs = getComputedStyle(el), num = (s) => s.split(',').map((x) => parseFloat(x) * (x.includes('ms') ? 1 : 1000));
  const d = num(cs.transitionDuration), l = num(cs.transitionDelay);
  return Math.max(0, ...d.map((x, i) => (x || 0) + (l[i % l.length] || 0)));
}

// ---------- dialogs (native <dialog>: focus trap + Esc come from the browser) ----------
export function openDialog({ title, body, actions = [], wide = false, drawer = false, onClose, onClosing, labelledBy }) {
  const dlg = h('dialog', { class: 'dialog' + (wide ? ' dialog-wide' : '') + (drawer ? ' drawer' : '') });
  const tid = 'dlg' + Math.random().toString(36).slice(2, 7);
  dlg.setAttribute('aria-labelledby', labelledBy || tid);
  dlg.append(h('div', { class: 'dialog-head' }, h('h2', { id: tid }, title)), h('div', { class: 'dialog-body' }, body));
  if (actions.length) dlg.append(h('div', { class: 'dialog-foot' }, actions));
  dlg.addEventListener('close', () => { dlg.remove(); onClose && onClose(); });
  // Exit animation: .closing fades it out, then the real close() runs. Esc, backdrop clicks and buttons all come through here.
  const nativeClose = dlg.close.bind(dlg);
  dlg.close = (value) => {
    if (!dlg.open || dlg.classList.contains('closing')) return;
    dlg.classList.add('closing');
    dlg.inert = true; dlg.setAttribute('aria-hidden', 'true'); // a closing dialog must not be announced, focused or matched as a second dialog
    onClosing && onClosing(); // for state that must reset when closing starts, not 150ms later
    const done = () => { if (dlg.open) nativeClose(value); };
    const ms = transitionMs(dlg);
    if (!ms) return done();
    dlg.addEventListener('transitionend', (e) => { if (e.target === dlg && !e.pseudoElement) done(); });
    setTimeout(done, ms + 100);
  };
  dlg.addEventListener('cancel', (e) => { e.preventDefault(); dlg.close(); });
  dlg.addEventListener('click', (e) => { if (e.target === dlg) dlg.close(); }); // backdrop click
  document.body.append(dlg);
  dlg.showModal();
  return dlg;
}
export function confirmDialog({ title, message, confirmLabel = 'Confirm', danger = false, cancelLabel = 'Cancel' }) {
  return new Promise((resolve) => {
    let result = false;
    const cancel = h('button', { class: 'btn', type: 'button', onClick: () => dlg.close() }, cancelLabel);
    const ok = h('button', { class: 'btn ' + (danger ? 'btn-danger' : 'btn-primary'), type: 'button', onClick: () => { result = true; dlg.close(); } }, confirmLabel);
    const dlg = openDialog({ title, body: h('p', null, message), actions: [cancel, ok], onClose: () => resolve(result) });
    cancel.focus();
  });
}

// ---------- sortable tables ----------
/** Sortable key for an IPv4/IPv6 address (CIDR suffix ignored): [family, ...numeric parts]. Non-IPs sort after IPs. */
export function ipKey(v) {
  const t = String(v ?? '').split('/')[0].trim();
  let m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(t);
  if (m) return [4, +m[1], +m[2], +m[3], +m[4], 0, 0, 0, 0];
  if (t.includes(':') && /^[0-9a-fA-F:]+$/.test(t)) {
    const [a, b] = t.split('::');
    if (t.split('::').length <= 2) {
      const head = a ? a.split(':') : [], tail = b !== undefined && b ? b.split(':') : [];
      const gap = b === undefined ? 0 : 8 - head.length - tail.length;
      const g = b === undefined ? head : [...head, ...Array(Math.max(0, gap)).fill('0'), ...tail];
      if (g.length === 8) return [6, ...g.map((x) => parseInt(x || '0', 16) || 0)];
    }
  }
  return [9];
}
const cmpArr = (a, b) => { for (let i = 0; i < Math.max(a.length, b.length); i++) { const d = (a[i] ?? 0) - (b[i] ?? 0); if (d) return d; } return 0; };
const collator = new Intl.Collator('en', { numeric: true, sensitivity: 'base' });
/** Compare two column values. type: text | num | time | ip. null/undefined always sort last (direction aware via sortRows). */
function cmpVal(a, b, type) {
  if (type === 'ip') { const d = cmpArr(ipKey(a), ipKey(b)); return d || collator.compare(String(a), String(b)); }
  if (type === 'num' || type === 'time') return a === b ? 0 : a < b ? -1 : 1;
  return collator.compare(String(a), String(b));
}
/** Stable sort of rows by column (cols entry: {key, type, get}). dir: 'asc'|'desc'. Returns a new array. */
export function sortRows(rows, col, dir) {
  if (!col) return rows.slice();
  const sign = dir === 'desc' ? -1 : 1;
  const get = col.get || ((r) => r[col.key]);
  return rows.map((r, i) => ({ r, i, v: get(r) })).sort((x, y) => {
    const xn = x.v === null || x.v === undefined, yn = y.v === null || y.v === undefined;
    if (xn || yn) return xn && yn ? x.i - y.i : xn ? 1 : -1;
    return sign * cmpVal(x.v, y.v, col.type || 'text') || x.i - y.i;
  }).map((x) => x.r);
}
/** Header row. cols: [{key, label, type, num, sortable=true}]. st: {key, dir}. onSort(key) is called on click, Enter and Space (native button). */
export function sortHead(cols, st, onSort) {
  return h('tr', null, cols.map((c) => {
    const cls = c.num ? 'num' : null;
    if (c.sortable === false) return h('th', { scope: 'col', class: cls }, c.label || h('span', { class: 'sr-only' }, 'Actions'));
    const active = st.key === c.key;
    return h('th', { scope: 'col', class: cls, 'aria-sort': active ? (st.dir === 'desc' ? 'descending' : 'ascending') : 'none' },
      h('button', { class: 'sort', type: 'button', 'data-sort': c.key, onClick: () => onSort(c.key) }, c.label));
  }));
}
/** Next sort state after clicking column key: same column flips, new column starts asc (numeric columns, or cols with first:'desc', start desc). */
export function nextSort(st, cols, key) {
  if (st.key === key) return { key, dir: st.dir === 'asc' ? 'desc' : 'asc' };
  const c = cols.find((x) => x.key === key);
  return { key, dir: c && (c.first || (c.num ? 'desc' : 'asc')) };
}
/** Run render() and put keyboard focus back on the element with the same data-fk (re-render replaces the DOM). */
export function keepFocus(container, render) {
  const a = document.activeElement;
  const key = a && container.contains(a) && a.dataset ? a.dataset.fk : null;
  render();
  if (key) container.querySelector(`[data-fk="${CSS.escape(key)}"]`)?.focus({ preventScroll: true });
}

// ---------- charts ----------
function niceMax(v) {
  if (v <= 4) return 4;
  const p = Math.pow(10, Math.floor(Math.log10(v)));
  for (const m of [1, 2, 2.5, 5, 10]) if (v <= m * p) return m * p;
  return 10 * p;
}

/** Overlaid area chart for failures and bans. Redraws on resize. Hover and arrow keys show values. */
export function areaChart(data, { height = 240, label = 'Failures and bans over time', selection = null, onSelect } = {}) {
  let pts = data.points || [], step = data.step_s || 60, sel = selection, anchor = null, drag = null;
  const wrap = h('div', { class: 'chart-wrap' });
  const tip = h('div', { class: 'chart-tip', hidden: true });
  let svg, idx = -1, geo;

  function draw() {
    // side by side with another card the chart takes the height that is left
    const fill = wrap.closest('.overview-top') && window.matchMedia('(min-width: 1101px)').matches;
    const W = Math.max(wrap.clientWidth, 260), H = fill ? Math.max(height, wrap.clientHeight) : height;
    const m = { l: 40, r: 10, t: 12, b: 24 };
    const iw = W - m.l - m.r, ih = H - m.t - m.b;
    const maxV = niceMax(Math.max(1, ...pts.map((p) => Math.max(p.failures, p.bans))));
    const t0 = pts.length ? pts[0].t : 0, t1 = pts.length > 1 ? pts[pts.length - 1].t : t0 + 1;
    const x = (t) => m.l + ((t - t0) / (t1 - t0 || 1)) * iw;
    const y = (v) => m.t + ih - (v / maxV) * ih;
    geo = { x, y, m, iw, ih, W, H };
    const old = svg, hadFocus = old && document.activeElement === old;
    svg = s('svg', { class: 'chart', viewBox: `0 0 ${W} ${H}`, width: W, height: H, role: 'img', tabindex: '0', 'aria-label': `${label}. ${summary()} Left and right arrow keys read values, Shift with arrows selects a range, Enter selects one point, Escape clears.` });
    for (let i = 0; i <= 4; i++) {
      const v = (maxV / 4) * i, yy = y(v);
      svg.append(s('line', { class: 'grid', x1: m.l, x2: W - m.r, y1: yy, y2: yy }), s('text', { x: m.l - 6, y: yy + 4, 'text-anchor': 'end' }, String(Math.round(v * 10) / 10)));
    }
    const ticks = Math.max(2, Math.min(6, Math.floor(iw / 90)));
    for (let i = 0; i <= ticks && pts.length; i++) {
      const t = t0 + ((t1 - t0) / ticks) * i;
      svg.append(s('text', { x: x(t), y: H - 6, 'text-anchor': i === 0 ? 'start' : i === ticks ? 'end' : 'middle' }, fmtClock(t, false)));
    }
    const range = drag || sel;
    if (range && pts.length) {
      const a = Math.max(m.l, x(range.from) - (x(t0 + step) - x(t0)) / 2), b = Math.min(W - m.r, x(range.to - step) + (x(t0 + step) - x(t0)) / 2);
      if (b > a) svg.append(s('rect', { class: 'sel', x: a, y: m.t, width: Math.max(3, b - a), height: ih }));
    }
    const line = (key) => pts.map((p, i) => (i ? 'L' : 'M') + x(p.t).toFixed(1) + ' ' + y(p[key]).toFixed(1)).join('');
    const area = (key) => pts.length ? line(key) + `L${x(pts[pts.length - 1].t).toFixed(1)} ${y(0)}L${x(pts[0].t).toFixed(1)} ${y(0)}Z` : '';
    svg.append(s('path', { class: 'area-1', d: area('failures') }), s('path', { class: 'line-1', d: line('failures') }),
      s('path', { class: 'area-2', d: area('bans') }), s('path', { class: 'line-2', d: line('bans') }));
    // the single ember mark: the failures peak
    if (pts.length) {
      const peak = pts.reduce((a, p) => (p.failures > a.failures ? p : a), pts[0]);
      if (peak.failures > 0) svg.append(s('circle', { class: 'peak', cx: x(peak.t), cy: y(peak.failures), r: 4 }), s('title', null, `Peak: ${peak.failures} failures at ${fmtClock(peak.t, false)}`));
    }
    const hl = s('line', { class: 'hover-line', y1: m.t, y2: m.t + ih, visibility: 'hidden' });
    const d1 = s('circle', { class: 'hover-dot-1', r: 4, visibility: 'hidden' }), d2 = s('circle', { class: 'hover-dot-2', r: 4, visibility: 'hidden' });
    svg.append(hl, d1, d2);
    svg._hover = { hl, d1, d2 };
    svg.addEventListener('blur', hide);
    svg.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') { anchor = null; return select(null); }
      if (e.key === 'Enter') { e.preventDefault(); const i = idx < 0 ? pts.length - 1 : idx; anchor = null; return select(span(i, i)); }
      if (e.key !== 'ArrowLeft' && e.key !== 'ArrowRight') return;
      e.preventDefault();
      const from = idx < 0 ? pts.length - 1 : idx;
      const to = Math.max(0, Math.min(pts.length - 1, from + (e.key === 'ArrowLeft' ? -1 : 1)));
      if (e.shiftKey) { anchor ??= from; idx = to; select(span(anchor, to)); } else anchor = null;
      show(to);
    });
    if (old) old.replaceWith(svg); else wrap.prepend(svg);
    if (hadFocus) svg.focus({ preventScroll: true });
    if (idx >= 0) show(Math.min(idx, pts.length - 1));
  }
  const span = (i, j) => ({ from: pts[Math.min(i, j)].t, to: pts[Math.max(i, j)].t + step });
  function select(next) { sel = next; draw(); onSelect && onSelect(sel); }
  const at = (e) => nearest(e.clientX - svg.getBoundingClientRect().left);
  // pointer handlers sit on the wrapper: the svg is replaced on every redraw
  wrap.addEventListener('pointerdown', (e) => { if (e.button || !e.target.closest('svg') || !pts.length) return; anchor = at(e); drag = span(anchor, anchor); wrap.setPointerCapture(e.pointerId); draw(); show(anchor); });
  wrap.addEventListener('pointermove', (e) => { if (!pts.length) return; const i = at(e); if (drag) { drag = span(anchor, i); idx = i; draw(); } show(i); });
  wrap.addEventListener('pointerup', () => { if (!drag) return; const next = drag; drag = null; anchor = null; select(next); });
  wrap.addEventListener('pointercancel', () => { drag = null; anchor = null; draw(); });
  wrap.addEventListener('pointerleave', () => { if (!drag) hide(); });
  function summary() {
    const f = pts.reduce((a, p) => a + p.failures, 0), b = pts.reduce((a, p) => a + p.bans, 0);
    return `${f} failures and ${b} bans in this window.`;
  }
  function nearest(px) {
    let best = 0, bd = Infinity;
    pts.forEach((p, i) => { const d = Math.abs(geo.x(p.t) - px); if (d < bd) { bd = d; best = i; } });
    return best;
  }
  function show(i) {
    if (!pts.length) return;
    idx = i;
    const p = pts[i], xx = geo.x(p.t);
    const { hl, d1, d2 } = svg._hover;
    hl.setAttribute('x1', xx); hl.setAttribute('x2', xx); hl.setAttribute('visibility', 'visible');
    d1.setAttribute('cx', xx); d1.setAttribute('cy', geo.y(p.failures)); d1.setAttribute('visibility', 'visible');
    d2.setAttribute('cx', xx); d2.setAttribute('cy', geo.y(p.bans)); d2.setAttribute('visibility', 'visible');
    mount(tip, h('div', null, fmtClock(p.t, false)), h('div', null, h('span', { class: 'swatch' }), ' Failures ', h('strong', null, String(p.failures))), h('div', null, h('span', { class: 'swatch swatch-2' }), ' Bans ', h('strong', null, String(p.bans))));
    tip.hidden = false;
    tip.style.left = Math.max(60, Math.min(geo.W - 60, xx)) + 'px';
    tip.style.top = Math.min(geo.y(p.failures), geo.y(p.bans)) + 'px';
  }
  function hide() {
    idx = -1; tip.hidden = true;
    if (svg && svg._hover) for (const n of Object.values(svg._hover)) n.setAttribute('visibility', 'hidden');
  }
  wrap.append(tip);
  const ro = new ResizeObserver(() => { if (wrap.isConnected) draw(); });
  ro.observe(wrap);
  if (!pts.length) return empty('inbox', 'No data in this window', 'Nothing has been logged yet.');
  requestAnimationFrame(draw);
  const out = h('div', null, wrap, h('ul', { class: 'legend', style: 'margin-top:8px' }, h('li', null, h('span', { class: 'swatch' }), 'Failures'), h('li', null, h('span', { class: 'swatch swatch-2' }), 'Bans'), h('li', null, h('span', { class: 'swatch swatch-hl' }), 'Peak')));
  out.update = (next) => { pts = next.points || []; step = next.step_s || step; if (!drag) draw(); };
  out.setSelection = (next) => { sel = next; draw(); };
  return out;
}

export function sparkline(values) {
  const W = 96, H = 24, max = Math.max(1, ...values);
  const d = values.map((v, i) => (i ? 'L' : 'M') + ((i / Math.max(1, values.length - 1)) * W).toFixed(1) + ' ' + (H - 2 - (v / max) * (H - 4)).toFixed(1)).join('');
  return s('svg', { class: 'sparkline', viewBox: `0 0 ${W} ${H}`, 'aria-hidden': 'true' }, s('path', { d }));
}

/** Debounce helper */
export function debounce(fn, ms = 250) { let t; return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); }; }

// ---------- tooltips: once one is open, the next opens with no delay ----------
if (typeof document !== 'undefined') {
  let warm, cool;
  const tip = (e) => e.target instanceof Element ? e.target.closest('[data-tip]') : null;
  document.addEventListener('pointerover', (e) => {
    if (!tip(e)) return;
    clearTimeout(cool);
    if (!document.documentElement.hasAttribute('data-tip-warm')) { clearTimeout(warm); warm = setTimeout(() => document.documentElement.setAttribute('data-tip-warm', ''), 300); }
  });
  document.addEventListener('pointerout', (e) => {
    if (!tip(e) || (e.relatedTarget instanceof Element && e.relatedTarget.closest('[data-tip]'))) return;
    clearTimeout(warm);
    cool = setTimeout(() => document.documentElement.removeAttribute('data-tip-warm'), 400);
  });
}
