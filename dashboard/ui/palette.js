// palette.js: command palette (Ctrl/Cmd+K or "/"). Combobox with a listbox of pages, jails, banned IPs and actions.
import { api } from './api.js';
import { h, mount, icon, openDialog, debounce } from './ui.js';

export function openPalette(routes, actions) {
  if (document.querySelector('dialog[open]')) return;
  const input = h('input', { class: 'input', type: 'text', role: 'combobox', 'aria-label': 'Search pages, jails and IPs', 'aria-expanded': 'true', 'aria-controls': 'palette-list', 'aria-autocomplete': 'list', autocomplete: 'off', spellcheck: 'false', placeholder: 'Jump to a page, jail or IP' });
  const list = h('ul', { class: 'palette-list', id: 'palette-list', role: 'listbox', 'aria-label': 'Results' });
  let items = [], active = 0, jails = [], bans = [], pending = false;

  const go = (hash) => () => { location.hash = hash; };
  function collect() {
    const q = input.value.trim().toLowerCase();
    const has = (s) => s.toLowerCase().includes(q);
    return [
      ...jails.filter((j) => has(j.name)).slice(0, q ? 8 : 5).map((j) => ({ group: 'Jails', icon: 'jails', label: 'Open jail ' + j.name, hint: 'jail', run: go('#/jails/' + encodeURIComponent(j.name)) })),
      ...routes.filter((r) => has(r.title)).map((r) => ({ group: 'Pages', icon: r.icon, label: r.title, hint: 'page', run: go('#/' + r.path) })),
      ...(q ? bans.filter((b) => b.ip.toLowerCase().includes(q)).slice(0, 6) : []).map((b) => ({ group: 'Banned IPs', icon: 'bans', label: b.ip, mono: true, hint: 'banned in ' + b.jail, run: go('#/bans?q=' + encodeURIComponent('ip:' + b.ip)) })),
      ...actions.filter((a) => has(a.label)).map((a) => ({ group: 'Actions', icon: a.icon, label: a.label, hint: 'action', run: a.run })),
    ];
  }
  function select(i) {
    active = items.length ? (i + items.length) % items.length : 0;
    list.querySelectorAll('[role="option"]').forEach((el, n) => el.setAttribute('aria-selected', String(n === active)));
    const el = list.querySelector(`#palette-${active}`);
    if (el) { input.setAttribute('aria-activedescendant', el.id); el.scrollIntoView({ block: 'nearest' }); } else input.removeAttribute('aria-activedescendant');
  }
  function choose(i) { const it = items[i]; if (!it) return; dlg.close(); it.run(); }
  function render() {
    pending = false;
    items = collect();
    let group = '';
    mount(list, items.length ? items.map((it, i) => {
      const head = it.group !== group ? h('li', { class: 'group', role: 'presentation' }, (group = it.group)) : null;
      return [head, h('li', { role: 'option', id: 'palette-' + i, onClick: () => choose(i), onPointermove: () => { if (active !== i) select(i); } },
        icon(it.icon), h('span', { class: it.mono ? 'ip' : null }, it.label), h('span', { class: 'palette-hint' }, it.hint))];
    }) : h('li', { class: 'group', role: 'presentation' }, 'Nothing matches.'));
    select(0);
  }

  const later = debounce(render, 60);
  input.addEventListener('input', () => { pending = true; later(); });
  input.addEventListener('keydown', (e) => {
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') { e.preventDefault(); select(active + (e.key === 'ArrowDown' ? 1 : -1)); }
    else if (e.key === 'Enter') { e.preventDefault(); if (pending) render(); choose(active); }
  });
  const dlg = openDialog({ title: 'Command palette', body: [input, list] });
  dlg.classList.add('palette');
  render();
  input.focus();
  api.jails().then((j) => { jails = j; if (dlg.open) render(); }).catch(() => {});
  api.bans({ limit: 5000 }).then((b) => { bans = b; if (dlg.open) render(); }).catch(() => {});
}
