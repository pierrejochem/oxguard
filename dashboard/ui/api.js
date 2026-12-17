// api.js: same-origin API client, SSE reader, mock switch. No third-party hosts are ever contacted.

const BASE = '/api/v1';
const TOKEN_KEY = 'oxguard.token';
const MOCK_KEY = 'oxguard.mock';

const url = new URL(location.href);
if (url.searchParams.get('mock') === '1') sessionStorage.setItem(MOCK_KEY, '1');
if (url.searchParams.get('mock') === '0') sessionStorage.removeItem(MOCK_KEY);

export const getToken = () => sessionStorage.getItem(TOKEN_KEY) || '';
export const setToken = (t) => (t ? sessionStorage.setItem(TOKEN_KEY, t) : sessionStorage.removeItem(TOKEN_KEY));
export const isMock = () => sessionStorage.getItem(MOCK_KEY) === '1';
export function setMock(on) { on ? sessionStorage.setItem(MOCK_KEY, '1') : sessionStorage.removeItem(MOCK_KEY); }

export class ApiError extends Error {
  constructor(message, status, kind) { super(message); this.status = status; this.kind = kind || 'http'; }
}

let onAuth = () => {};
export function onUnauthorized(fn) { onAuth = fn; }

let mockMod = null;
async function mock() { return (mockMod ||= await import('./mock.js')); }

async function request(method, path, body) {
  if (isMock()) {
    const m = await mock();
    const r = await m.handle(method, path, body);
    if (r.status >= 400) throw new ApiError(r.json?.error || 'Request failed', r.status);
    return r.json;
  }
  const headers = { Accept: 'application/json' };
  const tok = getToken();
  if (tok) headers.Authorization = 'Bearer ' + tok;
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  let res;
  try {
    res = await fetch(BASE + path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), cache: 'no-store' });
  } catch (e) {
    throw new ApiError('Cannot reach the oxguard API.', 0, 'network');
  }
  let json = null;
  const text = await res.text();
  if (text) { try { json = JSON.parse(text); } catch { /* non-JSON body */ } }
  if (res.status === 401) { onAuth(); throw new ApiError('Authentication required.', 401, 'auth'); }
  if (!res.ok) throw new ApiError(json?.error || `Request failed (${res.status}).`, res.status);
  return json;
}

const qs = (o) => {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(o)) if (v !== '' && v !== null && v !== undefined) p.set(k, v);
  const s = p.toString();
  return s ? '?' + s : '';
};
const enc = encodeURIComponent;

export const api = {
  status: () => request('GET', '/status'),
  jails: () => request('GET', '/jails'),
  jail: (n) => request('GET', '/jails/' + enc(n)),
  ban: (n, ip) => request('POST', `/jails/${enc(n)}/ban`, { ip }),
  unban: (n, ip) => request('POST', `/jails/${enc(n)}/unban`, { ip }),
  start: (n) => request('POST', `/jails/${enc(n)}/start`),
  stop: (n) => request('POST', `/jails/${enc(n)}/stop`),
  bans: ({ q = '', jail = '', limit = 500 } = {}) => request('GET', '/bans' + qs({ q, jail, limit })),
  whois: (ip) => request('GET', '/whois/' + enc(ip)),
  rules: ({ q = '', jail = '', limit = 500 } = {}) => request('GET', '/rules' + qs({ q, jail, limit })),
  top: (limit = 10, window = 3600) => request('GET', '/top' + qs({ limit, window })),
  timeseries: (window = 3600) => request('GET', '/timeseries' + qs({ window })),
  history: (from, to, window) => request('GET', '/history' + qs({ from, to, window })), // window only steers the demo data
  config: () => request('GET', '/config'),
  putJailConfig: (n, options) => request('PUT', '/config/jails/' + enc(n), { options }),
  createJail: (name, options) => request('POST', '/config/jails', { name, options }),
  deleteJail: (n) => request('DELETE', '/config/jails/' + enc(n)),
  putGlobalConfig: (options) => request('PUT', '/config/global', { options }), // proposed extension
  validate: (jail, options) => request('POST', '/config/validate', { jail, options }),
  reload: () => request('POST', '/reload'),
  filter: (n) => request('GET', '/filters/' + enc(n)),
  testFilter: (payload) => request('POST', '/filters/test', payload),
};

/**
 * Subscribe to server-sent events. Uses fetch streaming (EventSource cannot send Authorization).
 * Returns an unsubscribe function. onState('live'|'reconnecting'|'closed').
 */
export function subscribeEvents(onEvent, onState = () => {}) {
  if (isMock()) {
    let off = () => {}, dead = false;
    mock().then((m) => { if (!dead) { off = m.subscribe(onEvent); onState('live'); } });
    return () => { dead = true; off(); onState('closed'); };
  }
  const ctrl = new AbortController();
  let delay = 1000, stopped = false;
  (async function loop() {
    while (!stopped) {
      try {
        const headers = { Accept: 'text/event-stream' };
        if (getToken()) headers.Authorization = 'Bearer ' + getToken();
        const res = await fetch(BASE + '/events', { headers, signal: ctrl.signal, cache: 'no-store' });
        if (res.status === 401) { onAuth(); onState('closed'); return; }
        if (!res.ok || !res.body) throw new Error('bad status');
        onState('live'); delay = 1000;
        const reader = res.body.getReader();
        const dec = new TextDecoder();
        let buf = '';
        for (;;) {
          const { value, done } = await reader.read();
          if (done) break;
          buf += dec.decode(value, { stream: true });
          let i;
          while ((i = buf.search(/\r?\n\r?\n/)) >= 0) {
            const block = buf.slice(0, i);
            buf = buf.slice(i).replace(/^\r?\n\r?\n/, '');
            const data = block.split(/\r?\n/).filter((l) => l.startsWith('data:')).map((l) => l.slice(5).replace(/^ /, '')).join('\n');
            if (!data) continue;
            try { onEvent(JSON.parse(data)); } catch { /* ignore malformed event */ }
          }
        }
      } catch (e) {
        if (stopped) return;
      }
      if (stopped) return;
      onState('reconnecting');
      await new Promise((r) => setTimeout(r, delay));
      delay = Math.min(delay * 2, 15000);
    }
  })();
  return () => { stopped = true; ctrl.abort(); onState('closed'); };
}
