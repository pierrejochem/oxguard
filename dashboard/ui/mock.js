// mock.js: in-page fake backend for demos (?mock=1). Fictional data only.
// IPs come from the documentation ranges 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24.

const now = () => Math.floor(Date.now() / 1000);
const START = now() - 3 * 86400 - 5 * 3600 - 17 * 60;

function rng(seed) { let a = seed >>> 0; return () => { a = (a + 0x6d2b79f5) >>> 0; let t = a; t = Math.imul(t ^ (t >>> 15), t | 1); t ^= t + Math.imul(t ^ (t >>> 7), t | 61); return ((t ^ (t >>> 14)) >>> 0) / 4294967296; }; }
const R = rng(42);
const pick = (a) => a[Math.floor(R() * a.length)];
const ipPool = [];
for (const base of ['203.0.113.', '198.51.100.', '192.0.2.']) for (let i = 2; i < 250; i += 2) ipPool.push(base + i);
const users = ['root', 'admin', 'ubuntu', 'test', 'oracle', 'postgres', 'git', 'deploy', 'pi'];

const FILTERS = {
  sshd: {
    name: 'sshd',
    prefregex: '^(?:\\w{3}\\s+\\d+\\s+[\\d:]+\\s+)?\\S+ sshd\\[\\d+\\]: <F-CONTENT>.+</F-CONTENT>$',
    failregex: ['^Failed (?:password|publickey) for (?:invalid user )?<F-USER>\\S+</F-USER> from <HOST>(?: port \\d+)?(?: ssh2)?$', '^Invalid user <F-USER>\\S*</F-USER> from <HOST>(?: port \\d+)?$', '^Connection closed by authenticating user <F-USER>\\S+</F-USER> <HOST> port \\d+ \\[preauth\\]$'],
    ignoreregex: [], datepattern: null,
  },
  'nginx-http-auth': {
    name: 'nginx-http-auth', prefregex: null,
    failregex: ['^\\d{4}/\\d\\d/\\d\\d \\d\\d:\\d\\d:\\d\\d \\[error\\] \\d+#\\d+: \\*\\d+ user "<F-USER>[^"]*</F-USER>":? (?:password mismatch|was not found in "[^"]*"), client: <HOST>'],
    ignoreregex: [], datepattern: null,
  },
  'nginx-botsearch': {
    name: 'nginx-botsearch', prefregex: null,
    failregex: ['^<HOST> \\S+ \\S+ \\[[^\\]]+\\] "(?:GET|POST|HEAD) \\S*(?:wp-login\\.php|xmlrpc\\.php|\\.env|phpmyadmin)\\S* HTTP/[\\d.]+" 404 '],
    ignoreregex: [], datepattern: null,
  },
  'postfix-sasl': {
    name: 'postfix-sasl', prefregex: null,
    failregex: ['warning: [-._\\w]+\\[<HOST>\\]: SASL (?:LOGIN|PLAIN|CRAM-MD5) authentication failed'],
    ignoreregex: [], datepattern: null,
  },
  recidive: {
    name: 'recidive', prefregex: null,
    failregex: ['\\[(?:sshd|nginx-[\\w-]+|postfix-sasl)\\]\\s+Ban\\s+<HOST>'],
    ignoreregex: [], datepattern: null,
  },
  dovecot: {
    name: 'dovecot', prefregex: null,
    failregex: ['auth failed, \\d+ attempts.*rip=<HOST>,'],
    ignoreregex: [], datepattern: null,
  },
};
const ACTIONS = ['iptables-multiport', 'nftables-multiport', 'nftables', 'iptables-allports', 'route', 'sendmail-whois'];

function mkJail(name, o) {
  return Object.assign({
    name, enabled: true, running: true, filter: name, backend: 'auto', logpaths: [], maxretry: 5, findtime: 600, bantime: 3600,
    currently_failed: 0, total_failed: 0, currently_banned: 0, total_banned: 0, actions: ['nftables-multiport'], ignoreip: ['127.0.0.1/8', '::1'],
    extra: {},
  }, o);
}
const jails = {
  sshd: mkJail('sshd', { logpaths: ['/var/log/auth.log'], backend: 'systemd', total_failed: 1840, total_banned: 31, extra: { port: 'ssh', 'bantime.increment': 'true', 'bantime.factor': '2' } }),
  'nginx-http-auth': mkJail('nginx-http-auth', { logpaths: ['/var/log/nginx/error.log'], maxretry: 3, total_failed: 212, total_banned: 9, extra: { port: 'http,https' } }),
  'nginx-botsearch': mkJail('nginx-botsearch', { logpaths: ['/var/log/nginx/access.log', '/var/log/nginx/access.log.1'], maxretry: 2, findtime: 300, bantime: 7200, total_failed: 903, total_banned: 17, actions: ['nftables-multiport', 'sendmail-whois'], extra: { port: 'http,https' } }),
  'postfix-sasl': mkJail('postfix-sasl', { logpaths: ['/var/log/mail.log'], maxretry: 4, bantime: 86400, total_failed: 388, total_banned: 12, extra: { port: 'smtp,submission' } }),
  recidive: mkJail('recidive', { logpaths: ['/var/log/oxguard/oxguard.log'], maxretry: 3, findtime: 86400, bantime: 604800, backend: 'polling', actions: ['nftables-allports'], total_failed: 41, total_banned: 4, extra: { 'bantime.maxtime': '4w' } }),
  dovecot: mkJail('dovecot', { enabled: false, running: false, logpaths: ['/var/log/mail.log'], maxretry: 5, extra: { port: 'pop3,imap' } }),
};
let bans = [];
// Made-up countries for the pool addresses; null (and any other address) means unknown.
const countries = ['CN', 'US', 'RU', 'NL', 'BR', 'DE', null];
const countryOf = (ip) => countries[ipPool.indexOf(ip) % countries.length] ?? null;
function addBan(jail, ip, ageSec, failures, dur) {
  const j = jails[jail];
  const banned_at = now() - ageSec;
  const d = dur ?? j.bantime;
  bans.push({ ip, country: countryOf(ip), jail, banned_at, expires_at: d < 0 ? null : banned_at + d, failures, matches: matchLines(jail, ip, failures) });
}
function matchLines(jail, ip, n) {
  const out = [];
  for (let i = 0; i < Math.min(n, 4); i++) {
    const u = pick(users);
    if (jail === 'sshd') out.push(`Dec  6 09:1${i}:0${i} web-01 sshd[${4100 + i * 7}]: Failed password for ${i % 2 ? 'invalid user ' : ''}${u} from ${ip} port ${40000 + i * 311} ssh2`);
    else if (jail === 'nginx-http-auth') out.push(`2026/12/06 09:1${i}:2${i} [error] 812#812: *${900 + i} user "${u}": password mismatch, client: ${ip}, server: example.net, request: "GET /admin HTTP/1.1"`);
    else if (jail === 'nginx-botsearch') out.push(`${ip} - - [06/Dec/2026:09:1${i}:3${i} +0000] "GET /${pick(['wp-login.php', '.env', 'xmlrpc.php', 'phpmyadmin/'])} HTTP/1.1" 404 146 "-" "Mozilla/5.0"`);
    else if (jail === 'postfix-sasl') out.push(`Dec  6 09:1${i}:4${i} mx-01 postfix/smtpd[2210]: warning: unknown[${ip}]: SASL LOGIN authentication failed: UGFzc3dvcmQ6`);
    else out.push(`2026-12-06 09:1${i}:00,000 oxguard.actions [1]: NOTICE [sshd] Ban ${ip}`);
  }
  return out;
}
const seeds = [['sshd', 8], ['sshd', 8], ['sshd', 8], ['sshd', 6], ['sshd', 5], ['sshd', 5], ['sshd', 5], ['nginx-http-auth', 4], ['nginx-http-auth', 3], ['nginx-botsearch', 3], ['nginx-botsearch', 3], ['nginx-botsearch', 2], ['postfix-sasl', 5], ['postfix-sasl', 4], ['recidive', 3]];
seeds.forEach(([j, f], i) => addBan(j, ipPool[(i * 5 + 3) % ipPool.length], Math.floor(R() * 3000) + i * 70, f, j === 'recidive' ? -1 : undefined));
// enough older bans to try paging and filtering; long ban times so none expire while the demo runs
const BULK = ['sshd', 'sshd', 'sshd', 'nginx-botsearch', 'nginx-botsearch', 'postfix-sasl', 'nginx-http-auth', 'recidive'];
for (let i = 0; bans.length < 214; i++) {
  const j = BULK[i % BULK.length], age = 3600 + i * 97;
  addBan(j, ipPool[(i * 7 + 11) % ipPool.length], age, 2 + (i % 7), j === 'recidive' ? -1 : age + 1800 + (i % 24) * 3600);
}
function recount() {
  for (const j of Object.values(jails)) j.currently_banned = bans.filter((b) => b.jail === j.name).length;
  jails.sshd.currently_failed = 2; jails['nginx-http-auth'].currently_failed = 1; jails['nginx-botsearch'].currently_failed = 3; jails['postfix-sasl'].currently_failed = 0;
}
recount();
for (const j of Object.values(jails)) j.total_banned += j.currently_banned; // totals include the active bans
let failuresTotal = Object.values(jails).reduce((a, j) => a + j.total_failed, 0);
let bansTotal = Object.values(jails).reduce((a, j) => a + j.total_banned, 0);

const globalCfg = { loglevel: 'INFO', dbpurgeage: '1d', geoip: 'maxmind' };

function jailOptions(j) {
  return Object.assign({
    enabled: String(j.enabled), filter: j.filter, backend: j.backend, logpath: j.logpaths.join('\n'), maxretry: String(j.maxretry),
    findtime: String(j.findtime), bantime: String(j.bantime), ignoreip: j.ignoreip.join(' '), action: j.actions.join('\n'),
  }, j.extra);
}
function jailView(j) { const { extra, ...pub } = j; return pub; }

// ---------- time series ----------
const LOADED = now(); // the burst stays put, so a selected range keeps its counts
function hashNoise(n) { let x = Math.imul(n ^ 0x9e3779b9, 0x85ebca6b); x ^= x >>> 13; x = Math.imul(x, 0xc2b2ae35); x ^= x >>> 16; return (x >>> 0) / 4294967296; }
function series(window) {
  const step = window <= 3600 ? 60 : window <= 21600 ? 300 : 900;
  const end = Math.floor(now() / step) * step, n = Math.floor(window / step);
  const pts = [];
  for (let i = n - 1; i >= 0; i--) {
    const t = end - i * step, k = t / step;
    const hour = new Date(t * 1000).getHours() + new Date(t * 1000).getMinutes() / 60;
    const base = 2.2 + 1.6 * Math.sin((hour / 24) * Math.PI * 2 - 1.2);
    const burst = Math.exp(-Math.pow((t - (LOADED - window * 0.35)) / (window * 0.04), 2)) * 14;
    const failures = Math.max(0, Math.round((base + burst) * (step / 60) * (0.5 + hashNoise(k)) ));
    const bans = failures > 7 * (step / 60) ? Math.round(failures / 8) : hashNoise(k + 7) > 0.8 ? 1 : 0;
    pts.push({ t, failures, bans });
  }
  return { step_s: step, points: pts };
}

// ---------- history ----------
function logLine(jail, ip, ts, n) {
  const d = new Date(ts * 1000), p = (v) => String(v).padStart(2, '0');
  const hms = `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
  const mon = d.toLocaleString('en', { month: 'short' }), day = `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}`;
  const u = users[n % users.length], port = 40000 + (n * 311) % 20000;
  if (jail === 'sshd') return `${mon} ${String(d.getDate()).padStart(2)} ${hms} web-01 sshd[${4100 + (n % 900)}]: Failed password for ${n % 2 ? 'invalid user ' : ''}${u} from ${ip} port ${port} ssh2`;
  if (jail === 'nginx-http-auth') return `${day.replaceAll('-', '/')} ${hms} [error] 812#812: *${900 + (n % 500)} user "${u}": password mismatch, client: ${ip}, server: example.net, request: "GET /admin HTTP/1.1"`;
  if (jail === 'nginx-botsearch') return `${ip} - - [${p(d.getDate())}/${mon}/${d.getFullYear()}:${hms} +0000] "GET /${['wp-login.php', '.env', 'xmlrpc.php', 'phpmyadmin/'][n % 4]} HTTP/1.1" 404 146 "-" "Mozilla/5.0"`;
  if (jail === 'postfix-sasl') return `${mon} ${String(d.getDate()).padStart(2)} ${hms} mx-01 postfix/smtpd[2210]: warning: unknown[${ip}]: SASL LOGIN authentication failed: UGFzc3dvcmQ6`;
  return `${day} ${hms},000 oxguard.actions [1]: NOTICE [sshd] Ban ${ip}`;
}
function history(from, to, window) {
  const { step_s, points } = series(window), out = [];
  const JAILS = ['sshd', 'sshd', 'sshd', 'sshd', 'nginx-http-auth', 'nginx-botsearch', 'nginx-botsearch', 'postfix-sasl'];
  for (const pt of points) {
    if (pt.t < from || pt.t >= to) continue;
    const add = (kind, i, k) => {
      const h1 = hashNoise(pt.t + i * 7919 + k), h2 = hashNoise(pt.t + i * 104729 + k);
      const ip = ipPool[h1 < 0.5 ? Math.floor(h2 * 8) : Math.floor(h2 * 60)], jail = JAILS[Math.floor(hashNoise(pt.t + i + k * 31) * JAILS.length)];
      const ts = pt.t + Math.floor(h1 * Math.max(0, Math.min(step_s, LOADED - pt.t))); // never moves on refresh, never ahead of now
      const message = kind === 'failure' ? logLine(jail, ip, ts, Math.floor(h2 * 100000)) : kind === 'ban' ? `banned after ${4 + (i % 4)} failures` : 'ban expired';
      out.push({ id: `${kind}-${pt.t}-${i}`, ts, kind, jail, ip, country: countryOf(ip), message });
    };
    for (let i = 0; i < pt.failures; i++) add('failure', i, 1);
    for (let i = 0; i < pt.bans; i++) add('ban', i, 2);
    if (hashNoise(pt.t + 3) > 0.93) add('unban', 0, 3);
  }
  out.sort((a, b) => b.ts - a.ts);
  return { total: out.length, entries: out.slice(0, 5000) };
}

// ---------- events ----------
const subs = new Set();
function emit(ev) { for (const f of subs) f(ev); }
setInterval(() => {
  if (!subs.size) return;
  const active = Object.values(jails).filter((j) => j.running);
  const j = pick(active), ip = pick(ipPool), r = R();
  if (r < 0.7) {
    failuresTotal++; j.total_failed++;
    emit({ ts: now(), kind: 'failure', jail: j.name, ip, message: logLine(j.name, ip, now(), Math.floor(R() * 100000)) });
  } else if (r < 0.9) {
    if (bans.some((b) => b.ip === ip && b.jail === j.name)) return;
    addBan(j.name, ip, 0, j.maxretry); bansTotal++; j.total_banned++; recount();
    emit({ ts: now(), kind: 'ban', jail: j.name, ip, message: `Ban ${ip} after ${j.maxretry} failures` });
  } else if (bans.length > 6) {
    const b = bans.find((x) => x.expires_at !== null);
    if (b) { bans = bans.filter((x) => x !== b); recount(); emit({ ts: now(), kind: 'unban', jail: b.jail, ip: b.ip, message: `Unban ${b.ip}, ban time ended` }); }
  }
}, 2600);
export function subscribe(cb) {
  subs.add(cb);
  const t = now();
  [['start', 'sshd', '', 'Jail started'], ['ban', 'sshd', bans[0]?.ip, 'Ban ' + bans[0]?.ip], ['failure', 'nginx-botsearch', '198.51.100.9', 'Found 198.51.100.9']].forEach(([kind, jail, ip, message], i) => cb({ ts: t - (3 - i) * 40, kind, jail, ip, message }));
  return () => subs.delete(cb);
}

// ---------- filter engine (best-effort JS translation of fail2ban regex) ----------
function toJs(src) {
  let flags = '';
  let first = true;
  let out = src.replace(/^\(\?([a-z]+)\)/, (_, f) => { flags += f.replace(/[^imsu]/g, ''); return ''; });
  out = out.replace(/\(\?P<(\w+)>/g, '(?<$1>').replace(/\(\?P=(\w+)\)/g, '\\k<$1>');
  out = out.replace(/<F-([A-Z0-9_]+)>/g, (_, n) => `(?<F_${n.replace(/[^A-Z0-9]/g, '')}_${Math.floor(R() * 1e6)}>`).replace(/<\/F-[A-Z0-9_]+>/g, ')');
  out = out.replace(/<HOST>/g, () => { if (first) { first = false; return '(?<host>(?:\\d{1,3}(?:\\.\\d{1,3}){3}|[0-9a-fA-F:]*:[0-9a-fA-F:]+))'; } return '(?:\\d{1,3}(?:\\.\\d{1,3}){3}|[0-9a-fA-F:]*:[0-9a-fA-F:]+)'; });
  return new RegExp(out, flags);
}
function testFilter(p) {
  const errors = [];
  let f = p.filter ? FILTERS[p.filter] : null;
  if (p.filter && !f) return { status: 404, json: { error: `Unknown filter "${p.filter}".` } };
  const failSrc = (p.failregex && p.failregex.length) ? p.failregex : (f ? f.failregex : []);
  const prefSrc = p.prefregex || (f ? f.prefregex : null);
  const ignSrc = (p.ignoreregex && p.ignoreregex.length) ? p.ignoreregex : (f ? f.ignoreregex : []);
  const comp = (arr, label) => arr.flatMap((src) => { try { return [toJs(src)]; } catch (e) { errors.push(`${label} "${src}": ${e.message}`); return []; } });
  let pref = null;
  if (prefSrc) { try { pref = toJs(prefSrc); } catch (e) { errors.push(`prefregex: ${e.message}`); } }
  const fails = comp(failSrc, 'failregex'), igns = comp(ignSrc, 'ignoreregex');
  if (!failSrc.length) errors.push('No failregex given.');
  const results = (p.lines || []).map((line) => {
    const res = { line, matched: false, ignored: false, host: null, groups: {}, time: null, error: null };
    let text = line;
    if (pref) {
      const pm = pref.exec(line);
      if (!pm) return res;
      const cg = pm.groups && Object.entries(pm.groups).find(([k, v]) => k.startsWith('F_CONTENT') && v !== undefined);
      if (cg) text = cg[1];
    }
    for (const rx of fails) {
      const m = rx.exec(text);
      if (!m) continue;
      res.matched = true;
      for (const [k, v] of Object.entries(m.groups || {})) {
        if (v === undefined) continue;
        if (k === 'host') res.host = v;
        else if (k.startsWith('F_')) res.groups[k.slice(2).replace(/_\d+$/, '').toLowerCase()] = v;
        else res.groups[k] = v;
      }
      break;
    }
    if (res.matched) res.ignored = igns.some((rx) => rx.test(text));
    const tm = /(\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d)/.exec(line);
    if (tm) res.time = Math.floor(Date.parse(tm[1].replace(' ', 'T') + 'Z') / 1000);
    return res;
  });
  return { status: 200, json: { results, errors } };
}

// ---------- validation ----------
const TIME_RE = /^(?:-?\d+(?:\.\d+)?|(?:\d+(?:\.\d+)?\s*(?:s|sec|second|seconds|m|min|minute|minutes|h|hour|hours|d|day|days|w|week|weeks|mo|month|months|y|year|years)\s*)+)$/i;
function validate(jail, o) {
  const errors = [], warnings = [];
  if (o.maxretry !== undefined && !/^\d+$/.test(String(o.maxretry))) errors.push('maxretry must be a whole number.');
  else if (o.maxretry !== undefined && Number(o.maxretry) < 1) errors.push('maxretry must be at least 1.');
  else if (o.maxretry !== undefined && Number(o.maxretry) < 3) warnings.push('maxretry below 3 can lock out users who mistype a password.');
  for (const k of ['findtime', 'bantime', 'bantime.maxtime']) if (o[k] !== undefined && o[k] !== '' && !TIME_RE.test(String(o[k]).trim())) errors.push(`${k} is not a valid duration (try 600, 10m or 1h).`);
  if (o.filter && !FILTERS[o.filter]) errors.push(`Filter "${o.filter}" was not found.`);
  if (o.backend && !['auto', 'polling', 'systemd', 'pyinotify', 'gamin'].includes(o.backend)) errors.push(`Unknown backend "${o.backend}".`);
  if (o.enabled && !['true', 'false'].includes(o.enabled)) errors.push('enabled must be true or false.');
  for (const a of String(o.action || '').split(/\n/).map((x) => x.trim().replace(/\[.*$/, '')).filter(Boolean)) if (!ACTIONS.includes(a)) warnings.push(`Action "${a}" was not found in action.d.`);
  if (o.bantime !== undefined && /^\d+$/.test(String(o.bantime)) && Number(o.bantime) > 0 && Number(o.bantime) < 60) warnings.push('A bantime under 60 seconds hardly slows an attacker down.');
  return errors.length ? { ok: false, errors } : { ok: true, warnings };
}

const dur = (s) => { const m = /^(\d+(?:\.\d+)?)\s*([a-z]*)$/i.exec(String(s).trim()); if (!m) return null; const u = { '': 1, s: 1, m: 60, min: 60, h: 3600, d: 86400, w: 604800 }[m[2].toLowerCase()]; return u ? Math.round(+m[1] * u) : null; };

const STOCK = new Set(Object.keys(jails));
const KNOWN_OPTS = ['enabled', 'filter', 'backend', 'logpath', 'maxretry', 'findtime', 'bantime', 'ignoreip', 'action'];
function applyOptions(j, o) {
  j.enabled = o.enabled !== 'false'; if (!j.enabled) j.running = false;
  j.filter = o.filter || j.filter; j.backend = o.backend || j.backend;
  if (o.logpath !== undefined) j.logpaths = o.logpath.split(/\n/).map((x) => x.trim()).filter(Boolean);
  if (o.maxretry) j.maxretry = +o.maxretry;
  if (o.findtime) j.findtime = dur(o.findtime) ?? j.findtime;
  if (o.bantime) j.bantime = dur(o.bantime) ?? j.bantime;
  if (o.ignoreip !== undefined) j.ignoreip = o.ignoreip.split(/\s+/).filter(Boolean);
  if (o.action !== undefined) j.actions = o.action.split(/\n/).map((x) => x.trim()).filter(Boolean);
  j.extra = {}; for (const [k, val] of Object.entries(o)) if (!KNOWN_OPTS.includes(k)) j.extra[k] = val;
}

// ---------- router ----------
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
const ok = (json) => ({ status: 200, json });
const err = (status, error) => ({ status, json: { error } });

export async function handle(method, path, body) {
  await wait(60 + Math.random() * 120);
  const u = new URL(path, 'http://x');
  const p = u.pathname, q = u.searchParams;
  let m;
  if (method === 'GET' && p === '/status') {
    const act = Object.values(jails).filter((j) => j.running).length;
    return ok({ version: '0.6.0', uptime_s: now() - START, jails_total: Object.keys(jails).length, jails_active: act, banned_current: bans.length, failures_current: Object.values(jails).reduce((a, j) => a + j.currently_failed, 0), failures_total: failuresTotal, bans_total: bansTotal });
  }
  if (method === 'GET' && p === '/jails') return ok(Object.values(jails).map(jailView));
  if ((m = /^\/jails\/([^/]+)$/.exec(p)) && method === 'GET') {
    const j = jails[decodeURIComponent(m[1])];
    if (!j) return err(404, 'No such jail.');
    return ok(Object.assign(jailView(j), { banned: bans.filter((b) => b.jail === j.name), options: jailOptions(j) }));
  }
  if ((m = /^\/jails\/([^/]+)\/(ban|unban|start|stop)$/.exec(p)) && method === 'POST') {
    const j = jails[decodeURIComponent(m[1])];
    if (!j) return err(404, 'No such jail.');
    const act = m[2];
    if (act === 'start') { if (!j.enabled) return err(409, 'Jail is disabled in the configuration.'); j.running = true; emit({ ts: now(), kind: 'start', jail: j.name, ip: '', message: 'Jail started' }); return ok({ ok: true }); }
    if (act === 'stop') { j.running = false; emit({ ts: now(), kind: 'stop', jail: j.name, ip: '', message: 'Jail stopped' }); return ok({ ok: true }); }
    const ip = (body?.ip || '').trim();
    if (!/^(\d{1,3}(\.\d{1,3}){3}|[0-9a-fA-F:]*:[0-9a-fA-F:]+)(\/\d{1,3})?$/.test(ip)) return err(400, `"${ip}" is not a valid IP address.`);
    if (act === 'ban') {
      if (bans.some((b) => b.ip === ip && b.jail === j.name)) return err(409, `${ip} is already banned in ${j.name}.`);
      addBan(j.name, ip, 0, 0); bansTotal++; j.total_banned++; recount(); emit({ ts: now(), kind: 'ban', jail: j.name, ip, message: 'Manual ban ' + ip });
    } else {
      const before = bans.length;
      bans = bans.filter((b) => !(b.ip === ip && b.jail === j.name));
      if (bans.length === before) return err(404, `${ip} is not banned in ${j.name}.`);
      recount(); emit({ ts: now(), kind: 'unban', jail: j.name, ip, message: 'Unban ' + ip });
    }
    return ok({ ok: true });
  }
  if (method === 'GET' && p === '/bans') {
    const needle = (q.get('q') || '').toLowerCase(), jail = q.get('jail') || '', lim = +q.get('limit') || 500;
    return ok(bans.filter((b) => (!jail || b.jail === jail) && (!needle || b.ip.includes(needle) || b.jail.includes(needle))).sort((a, b) => b.banned_at - a.banned_at).slice(0, lim));
  }
  if (method === 'GET' && p.startsWith('/whois/')) {
    const ip = decodeURIComponent(p.slice(7));
    if (!/^[0-9a-f.:]+$/i.test(ip)) return err(400, `\`${ip}\` is not an IP address`);
    const net = ip.includes(':') ? ip.replace(/[0-9a-f]*:[0-9a-f]*$/i, ':') + '/32' : ip.split('.').slice(0, 3).join('.') + '.0/24';
    const info = { ip, server: 'whois.ripe.net', network: 'EXAMPLE-HOSTING-NET', range: ip.includes(':') ? null : ip.split('.').slice(0, 3).join('.') + '.0 - ' + ip.split('.').slice(0, 3).join('.') + '.255', cidr: net, organization: 'Example Hosting B.V. (demo data)', country: countryOf(ip) || 'NL', abuse_contact: 'abuse@hosting.example', created: '2016-04-12', updated: '2023-09-30', raw: `% Demo data, not a real registry answer\ninetnum: ${net}\nnetname: EXAMPLE-HOSTING-NET\nabuse-mailbox: abuse@hosting.example\n` };
    return ok(info);
  }
  if (method === 'GET' && p === '/rules') {
    const needle = (q.get('q') || '').toLowerCase(), jail = q.get('jail') || '', lim = +q.get('limit') || 500;
    const cmd = (action, j, ip) => {
      const v6 = ip.includes(':');
      if (action.startsWith('nftables')) return `nft add element inet oxguard addr-set-${j} { ${ip} }`;
      if (action.startsWith('sendmail')) return `printf %b "Subject: [oxguard] ${j}: banned ${ip}\\n" | /usr/sbin/sendmail -f oxguard root`;
      return `${v6 ? 'ip6tables' : 'iptables'} -I f2b-${j} 1 -s ${ip} -j REJECT`;
    };
    const rules = [];
    for (const b of bans.filter((x) => (!jail || x.jail === jail) && (!needle || x.ip.includes(needle))).sort((a, c) => c.banned_at - a.banned_at)) {
      for (const a of jails[b.jail].actions) rules.push({ jail: b.jail, action: a, ip: b.ip, country: b.country, family: b.ip.includes(':') ? 'inet6' : 'inet4', command: cmd(a, b.jail, b.ip), error: null, banned_at: b.banned_at, expires_at: b.expires_at });
    }
    const setup = Object.values(jails).filter((j) => j.enabled && (!jail || j.name === jail)).flatMap((j) => j.actions.map((a) => ({ jail: j.name, action: a, start: a.startsWith('nftables') ? `nft add table inet oxguard; nft add set inet oxguard addr-set-${j.name} { type ipv4_addr; }` : a.startsWith('sendmail') ? null : `iptables -N f2b-${j.name}`, error: null })));
    return ok({ setup, rules: rules.slice(0, lim) });
  }
  if (method === 'GET' && p === '/top') {
    const lim = +q.get('limit') || 10;
    return ok(ipPool.slice(0, 14).map((ip, i) => ({ ip, country: countryOf(ip), failures: Math.round(60 / (i + 1.4)) + (i % 3), bans: Math.max(0, 3 - Math.floor(i / 3)), last_seen: now() - 40 * (i + 1) - (i * 137) % 600 })).sort((a, b) => b.failures - a.failures).slice(0, lim));
  }
  if (method === 'GET' && p === '/timeseries') return ok(series(+q.get('window') || 3600));
  if (method === 'GET' && p === '/history') return ok(history(+q.get('from'), +q.get('to'), +q.get('window') || 3600));
  if (method === 'GET' && p === '/config') {
    const cj = {};
    for (const j of Object.values(jails)) cj[j.name] = jailOptions(j);
    return ok({ global: { ...globalCfg }, jails: cj, filters: Object.keys(FILTERS).concat(['apache-auth', 'dovecot', 'nginx-limit-req']).filter((v, i, a) => a.indexOf(v) === i).sort(), actions: ACTIONS });
  }
  if ((m = /^\/config\/jails\/([^/]+)$/.exec(p)) && method === 'PUT') {
    const name = decodeURIComponent(m[1]), j = jails[name], o = body?.options || {};
    if (!j) return err(404, 'No such jail.');
    const v = validate(name, o);
    if (!v.ok) return err(422, v.errors.join(' '));
    applyOptions(j, o);
    return ok({ ok: true, path: `/etc/oxguard/jail.d/${name}.local` });
  }
  if (method === 'POST' && p === '/config/jails') {
    const name = String(body?.name ?? ''), o = body?.options || {};
    if (!/^[A-Za-z0-9_.-]{1,64}$/.test(name)) return err(422, 'Jail name must be 1 to 64 letters, digits, underscore, dot or hyphen.');
    if (jails[name]) return err(409, `Jail "${name}" already exists.`);
    const v = validate(name, o);
    if (!v.ok) return err(422, v.errors.join(' '));
    jails[name] = mkJail(name, { enabled: false, running: false });
    applyOptions(jails[name], o);
    if (jails[name].enabled) jails[name].running = true;
    recount();
    return ok({ ok: true, path: `/etc/oxguard/jail.d/${name}.local` });
  }
  if ((m = /^\/config\/jails\/([^/]+)$/.exec(p)) && method === 'DELETE') {
    const name = decodeURIComponent(m[1]), j = jails[name];
    if (!j) return err(404, 'No such jail.');
    if (STOCK.has(name)) { j.enabled = false; j.running = false; return ok({ ok: true, note: 'disabled' }); }
    delete jails[name]; bans = bans.filter((b) => b.jail !== name); recount();
    return ok({ ok: true, note: 'removed override' });
  }
  if (method === 'PUT' && p === '/config/global') { Object.assign(globalCfg, body?.options || {}); return ok({ ok: true, path: '/etc/oxguard/oxguard.local' }); }
  if (method === 'POST' && p === '/config/validate') return ok(validate(body?.jail, body?.options || {}));
  if (method === 'POST' && p === '/reload') { emit({ ts: now(), kind: 'reload', jail: '', ip: '', message: 'Configuration reloaded' }); return ok({ ok: true }); }
  if ((m = /^\/filters\/([^/]+)$/.exec(p)) && method === 'GET') {
    const f = FILTERS[decodeURIComponent(m[1])];
    return f ? ok(f) : err(404, 'No such filter.');
  }
  if (method === 'POST' && p === '/filters/test') return testFilter(body || {});
  return err(404, 'Not found.');
}
