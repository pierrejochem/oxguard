// views2.js: Filter tester, Configuration, Settings.
import { api, getToken, setToken, isMock, setMock } from './api.js';
import { h, mount, clear, badge, empty, field, card, toast, openDialog, fmtDateTime, skeletonCard, keepFocus } from './ui.js';
import { dataTable, chip } from './table.js';
import { pageHead, errorCard, prefs, offerReload, deleteJailFlow } from './views.js';

// ---------- theme ----------
export const getThemePref = () => localStorage.getItem('oxguard.theme') || 'system';
export function applyTheme(pref = getThemePref()) {
  const r = document.documentElement;
  if (pref === 'light' || pref === 'dark') r.setAttribute('data-theme', pref); else r.removeAttribute('data-theme');
  if (localStorage.getItem('oxguard.glass') === 'reduced') r.setAttribute('data-glass', 'reduced'); else r.removeAttribute('data-glass');
}

// ================= Filter tester =================
const SAMPLE = [
  'Dec  6 09:14:02 web-01 sshd[4102]: Failed password for invalid user admin from 203.0.113.9 port 40122 ssh2',
  'Dec  6 09:14:05 web-01 sshd[4102]: Failed password for root from 198.51.100.23 port 40990 ssh2',
  'Dec  6 09:14:09 web-01 sshd[4110]: Accepted publickey for deploy from 192.0.2.10 port 51234 ssh2',
  'Dec  6 09:14:12 web-01 sshd[4113]: Invalid user oracle from 203.0.113.9 port 40377',
  'Dec  6 09:14:15 web-01 CRON[4120]: pam_unix(cron:session): session opened for user root',
].join('\n');

export function filterTester(root) {
  const nameSel = h('select', { class: 'select', id: 'ft-filter' }, h('option', { value: '' }, 'Custom (no filter)'));
  const pref = h('input', { class: 'input mono', id: 'ft-pref', spellcheck: 'false', autocomplete: 'off', placeholder: 'optional' });
  const fail = h('textarea', { class: 'textarea mono', id: 'ft-fail', rows: 4, spellcheck: 'false', placeholder: 'One regex per line. Use <HOST> for the address and <F-USER>...</F-USER> for named groups.' });
  const ign = h('textarea', { class: 'textarea mono', id: 'ft-ign', rows: 2, spellcheck: 'false', placeholder: 'optional, one per line' });
  const dp = h('input', { class: 'input mono', id: 'ft-dp', spellcheck: 'false', autocomplete: 'off', placeholder: 'optional, e.g. {^LN-BEG}Epoch' });
  const lines = h('textarea', { class: 'textarea mono', id: 'ft-lines', rows: 8, spellcheck: 'false', wrap: 'off', placeholder: 'Paste log lines here, one per line.' });
  const out = h('div', { 'aria-live': 'polite', class: 'results' });
  let dirty = false;
  const mark = () => { dirty = true; };
  [pref, fail, ign, dp].forEach((el) => el.addEventListener('input', mark));
  const split = (v) => v.split('\n').map((x) => x.trim()).filter(Boolean);

  async function loadFilter(name) {
    if (!name) { dirty = true; return; }
    try {
      const f = await api.filter(name);
      pref.value = f.prefregex || ''; fail.value = (f.failregex || []).join('\n'); ign.value = (f.ignoreregex || []).join('\n'); dp.value = f.datepattern || '';
      dirty = false;
    } catch (e) { toast(e.message, 'error'); }
  }
  nameSel.addEventListener('change', () => loadFilter(nameSel.value));
  api.config().then((c) => { c.filters.forEach((f) => nameSel.append(h('option', { value: f }, f))); }).catch(() => {});

  async function run(ev) {
    ev.preventDefault();
    const L = lines.value.split('\n').filter((l) => l.trim() !== '');
    if (!L.length) { mount(out, h('div', { class: 'alert alert-warn', role: 'alert' }, 'Paste at least one log line to test.')); return lines.focus(); }
    const useName = nameSel.value && !dirty;
    const payload = { filter: useName ? nameSel.value : null, failregex: useName ? [] : split(fail.value), prefregex: useName ? null : (pref.value.trim() || null), ignoreregex: useName ? [] : split(ign.value), datepattern: useName ? null : (dp.value.trim() || null), lines: L };
    mount(out, skeletonCard(4));
    try { render(await api.testFilter(payload)); } catch (e) { mount(out, errorCard(e)); }
  }
  function render(res) {
    const rs = (res.results || []).map((r, i) => ({ ...r, n: i + 1, kind: r.error ? 'error' : r.ignored ? 'ignored' : r.matched ? 'matched' : 'none' }));
    const count = (k) => rs.filter((r) => r.kind === k).length;
    const none = rs.filter((r) => !r.matched);
    const parts = [];
    if (res.errors && res.errors.length) parts.push(h('div', { class: 'alert alert-danger', role: 'alert' }, h('div', null, h('strong', null, 'The patterns have problems.'), h('ul', null, res.errors.map((e) => h('li', { class: 'ip' }, e))))));
    const table = dataTable({
      id: 'results', caption: 'Filter results for each pasted line', pageSize: 25, rowKey: (r) => r.n,
      empty: () => empty('search', 'No lines of this kind', 'Pick another result.'),
      columns: [
        { key: 'n', label: '#', type: 'num', num: true },
        { key: 'kind', label: 'Result', type: 'text', cell: (r) => ({ error: badge('danger', 'error'), ignored: badge('warn', 'ignored'), matched: badge('ok', 'match'), none: badge('neutral', 'no match') })[r.kind] },
        { key: 'host', label: 'Host', type: 'ip', cell: (r) => (r.host ? h('span', { class: 'ip' }, r.host) : h('span', { class: 'muted' }, '-')) },
        { key: 'groups', label: 'Groups', sortable: false, cell: (r) => (Object.keys(r.groups || {}).length ? h('span', null, Object.entries(r.groups).map(([k, x]) => h('span', { class: 'tag', style: 'margin:0 4px 4px 0' }, `${k}=${x}`))) : h('span', { class: 'muted' }, '-')) },
        { key: 'time', label: 'Time', type: 'time', cell: (r) => h('span', { class: 'ip' }, r.time ? fmtDateTime(r.time) : '-') },
        { key: 'line', label: 'Line', sortable: false, wrap: true, cell: (r) => h('span', { class: 'ip' }, r.error || r.line) },
      ],
    });
    let kind = 'all';
    const chips = h('div', { class: 'chips', role: 'group', 'aria-label': 'Result' });
    const options = [['all', `all ${rs.length}`], ['matched', `${count('matched')} matched`], ['ignored', `${count('ignored')} ignored`], ['none', `${count('none')} not matched`]];
    const draw = () => {
      keepFocus(chips, () => mount(chips, options.map(([k, label]) => chip(label, kind === k, () => { kind = k; table.resetPage(); draw(); }, 'result-' + k))));
      table.setRows(kind === 'all' ? rs : rs.filter((r) => r.kind === kind));
    };
    draw();
    parts.push(chips, h('section', { class: 'card card-flush', 'aria-label': 'Results per line' }, h('div', { class: 'card-body' }, table.el)));
    if (none.length) parts.push(card(`Unmatched lines (${none.length})`, h('pre', { class: 'code', tabindex: '0' }, none.map((r) => r.line).join('\n'))));
    mount(out, parts);
  }

  mount(root, pageHead('Filter tester'),
    h('p', { class: 'muted page-sub' }, 'Try a filter against real log lines before it goes into a jail. Nothing here changes the running configuration.'),
    h('form', { onSubmit: run, class: 'grid-2 tester' },
      card('Filter', h('div', { class: 'stack' }, field('Start from an existing filter', nameSel, 'Editing any pattern switches to a custom test.', 'ft-filter'), field('prefregex', pref, null, 'ft-pref'), field('failregex', fail, null, 'ft-fail'), field('ignoreregex', ign, null, 'ft-ign'), field('datepattern', dp, null, 'ft-dp'))),
      card('Log lines', h('div', { class: 'stack' }, field('Lines to test', lines, 'Log lines are treated as plain text and never rendered as markup.', 'ft-lines'),
        h('div', { class: 'btn-group' }, h('button', { class: 'btn btn-primary', type: 'submit' }, 'Run test'), h('button', { class: 'btn', type: 'button', onClick: () => { lines.value = SAMPLE; if (!nameSel.value) { nameSel.value = 'sshd'; loadFilter('sshd'); } } }, 'Insert sample lines'), h('button', { class: 'btn btn-ghost', type: 'button', onClick: () => { lines.value = ''; clear(out); } }, 'Clear'))))),
    out);
  return () => {};
}

// ================= Configuration =================
const BACKENDS = ['auto', 'polling', 'systemd', 'pyinotify', 'gamin'];
const LOGLEVELS = ['CRITICAL', 'ERROR', 'WARNING', 'NOTICE', 'INFO', 'DEBUG'];
const TIME_RE = /^(?:-?\d+(?:\.\d+)?|(?:\d+(?:\.\d+)?\s*(?:s|sec|seconds?|m|min|minutes?|h|hours?|d|days?|w|weeks?|mo|months?|y|years?)\s*)+)$/i;
const IP_RE = /^(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]*:[0-9a-fA-F:]+)(?:\/\d{1,3})?$|^[\w.-]+$/;
const hintFor = {
  int: (v) => (/^\d+$/.test(v) && +v >= 1 ? '' : 'Use a whole number of at least 1.'),
  time: (v) => (TIME_RE.test(v.trim()) ? '' : 'Use seconds (600) or units (10m, 1h, 2d). -1 means permanent for bantime.'),
  ips: (v) => (v.split(/\s+/).filter(Boolean).every((t) => IP_RE.test(t)) ? '' : 'Separate addresses, CIDR ranges or hostnames with spaces.'),
};
const SPEC = [
  { key: 'enabled', label: 'Enabled', type: 'bool', hint: 'A disabled jail is loaded but never started.' },
  { key: 'filter', label: 'Filter', type: 'filter', hint: 'The pattern set that decides what counts as a failure.' },
  { key: 'logpath', label: 'Log paths', type: 'lines', hint: 'One path or glob per line.', wide: true },
  { key: 'maxretry', label: 'Max retry', type: 'int', hint: 'Failures within findtime before a ban.' },
  { key: 'findtime', label: 'Find time', type: 'time', hint: 'Window in which failures are counted. Example: 10m.' },
  { key: 'bantime', label: 'Ban time', type: 'time', hint: 'How long a ban lasts. Example: 1h. -1 is permanent.' },
  { key: 'backend', label: 'Backend', type: 'select', options: BACKENDS, hint: 'How logs are read. auto picks the best available.' },
  { key: 'ignoreip', label: 'Ignore IP', type: 'ips', hint: 'Never banned. Space-separated addresses or CIDR ranges.', wide: true },
  { key: 'action', label: 'Actions', type: 'actions', hint: 'One per line. Parameters go in brackets, e.g. name[port=ssh].', wide: true },
  { key: 'port', label: 'Port', type: 'text', hint: 'Port names or numbers, comma-separated.' },
  { key: 'bantime.increment', label: 'Increase ban time for repeat offenders', type: 'bool', hint: 'Doubles (by factor) the ban time on every repeat.' },
  { key: 'bantime.factor', label: 'Increment factor', type: 'text', hint: 'Multiplier for each repeat ban.' },
  { key: 'bantime.maxtime', label: 'Maximum ban time', type: 'time', hint: 'Upper limit when incrementing. Example: 4w.' },
];
const KNOWN = new Set(SPEC.map((s) => s.key));

export function configView(root, params, query) {
  let cfg = null, find = '';
  const body = h('div', null, skeletonCard(8));
  const reloadBtn = h('button', { class: 'btn', type: 'button', onClick: doReload }, 'Reload configuration');
  const newBtn = h('button', { class: 'btn btn-primary', type: 'button', onClick: () => newJail() }, 'New jail');
  mount(root, pageHead('Configuration', newBtn, reloadBtn), body);

  async function doReload() {
    try { await api.reload(); toast('Configuration reloaded.'); } catch (e) { toast(e.message, 'error'); }
  }
  const NAME_RE = /^[A-Za-z0-9_.-]{1,64}$/;
  function newJail() {
    const name = h('input', { class: 'input mono', id: 'nj-name', maxlength: 64, spellcheck: 'false', autocomplete: 'off', 'aria-required': 'true' });
    const filters = Array.from(new Set(cfg.filters || []));
    const filter = h('select', { class: 'select', id: 'nj-filter', 'aria-required': 'true' }, h('option', { value: '' }, 'Choose a filter'), filters.map((x) => h('option', { value: x }, x)));
    const logpath = h('input', { class: 'input mono', id: 'nj-log', placeholder: '/var/log/example.log', spellcheck: 'false', autocomplete: 'off' });
    const maxretry = h('input', { class: 'input mono', id: 'nj-max', value: '5', inputmode: 'numeric', autocomplete: 'off' });
    const findtime = h('input', { class: 'input mono', id: 'nj-find', value: '10m', spellcheck: 'false', autocomplete: 'off' });
    const bantime = h('input', { class: 'input mono', id: 'nj-ban', value: '1h', spellcheck: 'false', autocomplete: 'off' });
    const enabled = h('input', { type: 'checkbox', role: 'switch', id: 'nj-en', checked: true });
    const errs = {};
    const mk = (label, c, hint, id, check) => {
      const err = h('div', { class: 'field-error', id: id + '-err', role: 'status' });
      errs[id] = { c, err, check };
      const w = field(label, c, hint, id); w.append(err);
      c.setAttribute('aria-describedby', id + '-hint ' + id + '-err');
      const run = () => { const m = check(c.value.trim()); err.textContent = m; c.setAttribute('aria-invalid', m ? 'true' : 'false'); return m; };
      c.addEventListener('input', run); c.addEventListener('blur', run); errs[id].run = run;
      return w;
    };
    const exists = (v) => (cfg.jails[v] ? `A jail named ${v} already exists.` : '');
    const fields = [
      mk('Name', name, 'Letters, digits, underscore, dot and hyphen. Up to 64 characters.', 'nj-name', (v) => (NAME_RE.test(v) ? exists(v) : 'Use 1 to 64 letters, digits, underscore, dot or hyphen.')),
      mk('Filter', filter, 'The pattern set that decides what counts as a failure.', 'nj-filter', (v) => (v ? '' : 'Choose a filter.')),
      mk('Log path', logpath, 'One path or glob. Add more in the editor afterwards.', 'nj-log', () => ''),
      mk('Max retry', maxretry, 'Failures within findtime before a ban.', 'nj-max', hintFor.int),
      mk('Find time', findtime, 'Example: 10m.', 'nj-find', (v) => (v && !hintFor.time(v) ? '' : hintFor.time('')) ),
      mk('Ban time', bantime, 'Example: 1h. -1 is permanent.', 'nj-ban', (v) => (v && !hintFor.time(v) ? '' : hintFor.time(''))),
    ];
    const formErr = h('div');
    const create = h('button', { class: 'btn btn-primary', type: 'button', onClick: () => form.requestSubmit() }, 'Create jail');
    const form = h('form', { novalidate: true, onSubmit: async (e) => {
      e.preventDefault();
      mount(formErr);
      let bad = null;
      for (const x of Object.values(errs)) if (x.run() && !bad) bad = x.c;
      if (bad) return bad.focus();
      const options = { filter: filter.value, maxretry: maxretry.value.trim(), findtime: findtime.value.trim(), bantime: bantime.value.trim(), enabled: enabled.checked ? 'true' : 'false' };
      if (logpath.value.trim()) options.logpath = logpath.value.trim();
      create.disabled = true;
      try {
        const r = await api.createJail(name.value.trim(), options);
        cfg.jails[name.value.trim()] = options;
        const n = name.value.trim();
        toast(`Created ${n}${r.path ? ' in ' + r.path : ''}.`);
        dlg.close();
        params[0] = n; history.replaceState(null, '', '#/config/' + encodeURIComponent(n)); draw();
        offerReload(`${n} is saved but not running yet. Reload to start it.`);
      } catch (x) {
        create.disabled = false;
        mount(formErr, h('div', { class: 'alert alert-danger', role: 'alert' }, h('div', null, h('strong', null, 'The daemon refused this jail.'), h('div', null, x.message))));
      }
    } }, h('div', { class: 'stack' }, h('div', { class: 'form-grid' }, fields), h('div', { class: 'field' }, h('label', { class: 'switch' }, enabled, h('span', { class: 'switch-track' }), h('span', null, 'Enabled')), h('div', { class: 'hint' }, 'A disabled jail is saved but never started.')), formErr));
    const dlg = openDialog({ title: 'New jail', wide: true, body: form, actions: [h('button', { class: 'btn', type: 'button', onClick: () => dlg.close() }, 'Cancel'), create] });
    name.focus();
  }

  async function load() {
    try { cfg = await api.config(); } catch (e) { return e.status !== 401 && mount(body, errorCard(e, load)); }
    draw();
    // "New jail" elsewhere links here with ?new=1
    if (query?.get('new')) { history.replaceState(null, '', '#/config'); query = null; newJail(); }
  }
  function draw() {
    const names = Object.keys(cfg.jails).sort();
    const sel = params[0] && cfg.jails[params[0]] ? params[0] : names[0];
    const list = h('ul', { class: 'plain nav', 'aria-label': 'Jails' }, names.map((n) => h('li', { 'data-name': n.toLowerCase(), hidden: !n.toLowerCase().includes(find) }, h('a', { href: '#/config/' + encodeURIComponent(n), 'aria-current': n === sel ? 'page' : null }, h('span', { class: 'ip' }, n), cfg.jails[n].enabled === 'false' ? badge('neutral', 'off', true) : null))));
    const search = h('input', { class: 'input', type: 'search', 'aria-label': 'Find a jail', placeholder: 'Find a jail', value: find, autocomplete: 'off', onInput: (e) => { find = e.target.value.trim().toLowerCase(); list.querySelectorAll('li').forEach((li) => { li.hidden = !li.dataset.name.includes(find); }); } });
    mount(body, h('div', { class: 'cfg-layout' }, card('Jails', h('div', null, search, h('div', { class: 'cfg-list' }, list)), null, { label: 'Jail list' }), h('div', { class: 'stack' }, sel ? jailEditor(sel) : card('Jails', empty('config', 'No jails yet', 'Create a jail file in jail.d and reload.')), globalEditor())));
  }

  function jailEditor(name) {
    const orig = { ...cfg.jails[name] };
    const controls = {};
    const msgs = {};
    const fields = SPEC.map((sp) => {
      const val = orig[sp.key] ?? '';
      const id = 'cf-' + sp.key.replace(/\W/g, '-');
      let c;
      if (sp.type === 'bool') {
        c = h('input', { type: 'checkbox', role: 'switch', checked: String(val) === 'true', id });
        controls[sp.key] = c;
        return h('div', { class: 'field' + (sp.wide ? ' wide' : '') }, h('label', { class: 'switch' }, c, h('span', { class: 'switch-track' }), h('span', null, sp.label)), h('div', { class: 'hint' }, sp.hint));
      }
      if (sp.type === 'select' || sp.type === 'filter') {
        const opts = sp.type === 'filter' ? Array.from(new Set([...(cfg.filters || []), val].filter(Boolean))) : sp.options;
        c = h('select', { class: 'select', id }, opts.map((o) => h('option', { value: o, selected: o === val }, o)));
      } else if (sp.type === 'lines' || sp.type === 'actions') {
        c = h('textarea', { class: 'textarea mono', id, rows: 3, spellcheck: 'false', wrap: 'off' }, val);
        c.value = val;
      } else c = h('input', { class: 'input mono', id, value: val, spellcheck: 'false', autocomplete: 'off' });
      controls[sp.key] = c;
      const err = h('div', { class: 'field-error', id: id + '-err', role: 'status' });
      msgs[sp.key] = err;
      const check = () => { const v = c.value.trim(); const m = v && hintFor[sp.type] ? hintFor[sp.type](v) : ''; err.textContent = m; c.setAttribute('aria-invalid', m ? 'true' : 'false'); };
      c.addEventListener('input', check); c.addEventListener('blur', check);
      const wrap = field(sp.label, c, sp.hint, id);
      wrap.append(err); c.setAttribute('aria-describedby', id + '-hint ' + id + '-err');
      if (sp.wide) wrap.classList.add('wide');
      return wrap;
    });
    const extraKeys = Object.keys(orig).filter((k) => !KNOWN.has(k));
    const extra = h('textarea', { class: 'textarea mono', id: 'cf-extra', rows: 3, spellcheck: 'false', wrap: 'off' });
    extra.value = extraKeys.map((k) => `${k} = ${orig[k]}`).join('\n');

    function collect() {
      const o = {};
      for (const sp of SPEC) {
        const c = controls[sp.key];
        const v = sp.type === 'bool' ? (c.checked ? 'true' : 'false') : c.value.trim();
        if (v === '' && orig[sp.key] === undefined) continue;
        o[sp.key] = v;
      }
      for (const line of extra.value.split('\n')) {
        const m = /^\s*([\w.-]+)\s*=\s*(.*)$/.exec(line);
        if (m) o[m[1]] = m[2].trim();
      }
      return o;
    }
    function changed(o) {
      const c = {};
      for (const [k, v] of Object.entries(o)) if (v !== '' && String(orig[k] ?? '') !== v) c[k] = v;
      return c;
    }
    function preview(e) {
      e.preventDefault();
      const o = collect(), ch = changed(o);
      for (const sp of SPEC) { const c = controls[sp.key]; if (c.getAttribute && c.getAttribute('aria-invalid') === 'true') { c.focus(); toast(`Fix ${sp.label} first.`, 'error'); return; } }
      const removed = Object.keys(orig).filter((k) => o[k] === undefined || o[k] === '');
      if (!Object.keys(ch).length && !removed.length) return toast('Nothing changed.', 'warn');
      openPreview(name, o, ch, removed, orig);
    }
    return h('form', { onSubmit: preview, novalidate: true }, card(`Edit ${name}`, h('div', { class: 'stack' },
      h('div', { class: 'form-grid cfg-grid' }, fields),
      field('Other options', extra, 'One per line as key = value. Anything not listed above ends up here.', 'cf-extra'),
      h('div', { class: 'btn-group' }, h('button', { class: 'btn btn-primary', type: 'submit' }, 'Review changes'), h('button', { class: 'btn btn-ghost', type: 'button', onClick: draw }, 'Discard changes'), h('button', { class: 'btn btn-danger', type: 'button', style: 'margin-left:auto', onClick: async () => { if (await deleteJailFlow(name)) { params[0] = ''; history.replaceState(null, '', '#/config'); load(); } } }, 'Delete jail')),
      h('p', { class: 'hint' }, 'Saving writes an override file next to the original. The original is never edited.'))));
  }

  function openPreview(name, full, ch, removed, orig) {
    const vbox = h('div', null, h('span', { class: 'skeleton skeleton-line' }));
    const diff = h('pre', { class: 'code', tabindex: '0' });
    for (const [k, v] of Object.entries(ch)) {
      if (orig[k] !== undefined) diff.append(h('span', { class: 'diff-del' }, `- ${k} = ${orig[k]}`.replace(/\n/g, '\n    ')));
      diff.append(h('span', { class: 'diff-add' }, `+ ${k} = ${v}`.replace(/\n/g, '\n    ')));
    }
    for (const k of removed) diff.append(h('span', { class: 'diff-ctx' }, `  ${k}: emptied. Overrides cannot unset a value, so the current value stays.`));
    const save = h('button', { class: 'btn btn-primary', type: 'button', disabled: true }, 'Save');
    const saveReload = h('button', { class: 'btn', type: 'button', disabled: true }, 'Save and reload');
    const cancel = h('button', { class: 'btn', type: 'button', onClick: () => dlg.close() }, 'Cancel');
    const doSave = (reload) => async () => {
      save.disabled = saveReload.disabled = true;
      try {
        const r = await api.putJailConfig(name, ch);
        if (reload) await api.reload();
        Object.assign(cfg.jails[name], ch);
        toast(`Saved to ${r.path || 'override file'}.${reload ? ' Reloaded.' : ' Reload to apply.'}`);
        dlg.close(); draw();
      } catch (e) { save.disabled = saveReload.disabled = false; toast(e.message, 'error', 8000); }
    };
    save.addEventListener('click', doSave(false)); saveReload.addEventListener('click', doSave(true));
    const dlg = openDialog({ title: `Review changes to ${name}`, wide: true, body: h('div', { class: 'stack' }, h('p', { class: 'muted' }, 'These lines go into the override file. Check them against the validation result.'), diff, vbox), actions: [cancel, saveReload, save] });
    api.validate(name, full).then((v) => {
      const items = [];
      if (v.ok === false) items.push(h('div', { class: 'alert alert-danger', role: 'alert' }, h('div', null, h('strong', null, 'Not valid. Fix these before saving.'), h('ul', null, (v.errors || []).map((x) => h('li', null, x))))));
      else {
        items.push(h('div', { class: 'alert alert-ok', role: 'status' }, 'Valid. The daemon accepts this configuration.'));
        if (v.warnings && v.warnings.length) items.push(h('div', { class: 'alert alert-warn' }, h('div', null, h('strong', null, 'Warnings'), h('ul', null, v.warnings.map((x) => h('li', null, x))))));
        save.disabled = saveReload.disabled = false;
      }
      mount(vbox, items);
    }).catch((e) => mount(vbox, errorCard(e)));
  }

  function globalEditor() {
    const g = cfg.global || {};
    const ll = h('select', { class: 'select', id: 'g-ll' }, LOGLEVELS.map((l) => h('option', { value: l, selected: l === String(g.loglevel || '').toUpperCase() }, l)));
    const pg = h('input', { class: 'input mono', id: 'g-pg', value: g.dbpurgeage || '', autocomplete: 'off' });
    const geo = h('select', { class: 'select', id: 'g-geo' }, [['off', 'Off'], ['maxmind', 'Local database'], ['ip-api', 'ip-api.com']].map(([v, l]) => h('option', { value: v, selected: v === (g.geoip || 'maxmind') }, l)));
    const err = h('div', { class: 'field-error', role: 'status' });
    return h('form', { novalidate: true, onSubmit: async (e) => {
      e.preventDefault();
      if (!TIME_RE.test(pg.value.trim())) { err.textContent = hintFor.time(''); pg.setAttribute('aria-invalid', 'true'); return pg.focus(); }
      err.textContent = ''; pg.setAttribute('aria-invalid', 'false');
      try { await api.putGlobalConfig({ loglevel: ll.value, dbpurgeage: pg.value.trim(), geoip: geo.value }); toast('Global settings saved.'); } catch (x) { toast(x.status === 404 || x.status === 405 ? 'This build cannot save global settings yet.' : x.message, 'error'); }
    } }, card('Global settings', h('div', { class: 'stack' }, h('div', { class: 'form-grid' }, field('Log level', ll, 'Verbosity of the daemon log.', 'g-ll'), h('div', null, field('Database purge age', pg, 'How long history is kept. Example: 1d, 7d.', 'g-pg'), err), field('Country lookup', geo, 'ip-api.com receives looked-up IP addresses over unencrypted HTTP. Free for non-commercial use only. The database path is set in the config file (geoip_db).', 'g-geo')), h('div', { class: 'btn-group' }, h('button', { class: 'btn btn-primary', type: 'submit' }, 'Save global settings')))));
  }
  load();
  return () => {};
}

// ================= Settings =================
export function settingsView(root) {
  const tok = h('input', { class: 'input mono', type: 'password', id: 's-tok', value: getToken(), autocomplete: 'off', spellcheck: 'false', placeholder: 'Paste the API token' });
  const themeSeg = h('div', { class: 'segmented', role: 'radiogroup', 'aria-label': 'Theme' }, [['system', 'System'], ['dark', 'Dark'], ['light', 'Light']].map(([v, l]) =>
    h('label', null, h('input', { type: 'radio', name: 'theme', value: v, checked: getThemePref() === v, onChange: () => { localStorage.setItem('oxguard.theme', v); applyTheme(v); } }), h('span', null, l))));
  const ref = h('select', { class: 'select', id: 's-ref', onChange: (e) => { prefs.refresh = Number(e.target.value); toast(prefs.refresh ? `Refreshing every ${prefs.refresh} s.` : 'Auto refresh is off.'); } },
    [[0, 'Off'], [5, 'Every 5 seconds'], [10, 'Every 10 seconds'], [30, 'Every 30 seconds'], [60, 'Every minute']].map(([v, l]) => h('option', { value: v, selected: prefs.refresh === v }, l)));
  const glass = () => localStorage.getItem('oxguard.glass') || 'full';
  const glassSeg = h('div', { class: 'segmented', role: 'radiogroup', 'aria-label': 'Glass effect' }, [['full', 'Full'], ['reduced', 'Reduced']].map(([v, l]) =>
    h('label', null, h('input', { type: 'radio', name: 'glass', value: v, checked: glass() === v, onChange: () => { localStorage.setItem('oxguard.glass', v); applyTheme(); } }), h('span', null, l))));
  const mockSw = h('input', { type: 'checkbox', role: 'switch', checked: isMock(), onChange: (e) => { setMock(e.target.checked); location.hash = '#/overview'; location.reload(); } });
  mount(root, pageHead('Settings'), h('div', { class: 'grid-2', style: 'max-width:960px' },
    card('API token', h('form', { class: 'stack', onSubmit: (e) => { e.preventDefault(); setToken(tok.value.trim()); toast(tok.value.trim() ? 'Token saved for this browser tab.' : 'Token cleared.'); } },
      field('Bearer token', tok, 'Kept in sessionStorage. It is gone when the tab closes and is only sent to this server.', 's-tok'),
      h('div', { class: 'btn-group' }, h('button', { class: 'btn btn-primary', type: 'submit' }, 'Save token'), h('button', { class: 'btn', type: 'button', onClick: () => { tok.value = ''; setToken(''); toast('Token cleared.'); } }, 'Clear')))),
    card('Appearance', h('div', { class: 'stack' }, h('div', { class: 'field' }, h('span', { class: 'label', id: 'theme-l' }, 'Theme'), themeSeg, h('div', { class: 'hint' }, 'System follows your operating system setting.')), h('div', { class: 'field' }, h('span', { class: 'label' }, 'Glass effect'), glassSeg, h('div', { class: 'hint' }, 'Reduced removes blur and transparency. Your reduce transparency setting does the same.')))),
    card('Refresh', field('Update views', ref, 'Overview, jails and bans refresh on this interval. Live events always stream.', 's-ref')),
    card('Demo data', h('div', { class: 'stack' }, h('label', { class: 'switch' }, mockSw, h('span', { class: 'switch-track' }), h('span', null, 'Use fictional demo data instead of the daemon')), h('p', { class: 'hint' }, 'Useful for a look around. Nothing is sent to the server while this is on.')))));
  return () => {};
}
