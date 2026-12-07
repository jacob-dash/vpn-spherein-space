// vpn.spherein.space: runs sing-box + Tor, serves the control page, and hands the
// secret websocket path to sing-box so phones and PCs can tunnel in through
// Cloudflare.
//
//   browser/app ─► Cloudflare ─► cloudflared ─► sphere-auth (8700) ─► here (8850)
//                                                  │                   ├ <wsPath> websocket ─► sing-box VLESS (8851)
//                                                  │                   └ page + /api (needs X-Sphere-Auth)
//                                                  └ enforce: only <wsPath> passes without a portal session
import crypto from 'node:crypto';
import { execFile, spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { BIN, DATA, EXITS, HOST, PORTS, PROFILES, loadState, newWsPath, saveState, singBoxConfig, torrc, vlessLink } from './config.js';
import { testExit, testRemote } from './probe.js';
import { register } from './warp.js';

const ROOT = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const PUBLIC = path.join(ROOT, 'public');
const log = (...a) => console.log(new Date().toISOString(), ...a);
fs.mkdirSync(path.join(DATA, 'tor-data'), { recursive: true });

// ------------------------------------------------------------------ state ----
const state = loadState();
if (!state.warp) {
  log('registering an anonymous WARP device');
  state.warp = await register();
}
saveState(state);
fs.writeFileSync(path.join(DATA, 'sing-box.json'), JSON.stringify(singBoxConfig(state), null, 2));
fs.writeFileSync(path.join(DATA, 'torrc'), torrc(state));
const RESULTS = path.join(DATA, 'results.json');
let results = {};
try { results = JSON.parse(fs.readFileSync(RESULTS, 'utf8')); } catch {}
const saveResults = () => fs.writeFileSync(RESULTS, JSON.stringify(results, null, 2));

// ------------------------------------------------------------- processes ----
// Leftovers from a run that died without cleaning up would hold the ports.
await new Promise((r) => execFile('powershell.exe', ['-NoProfile', '-Command',
  `Get-Process sing-box,tor -ErrorAction SilentlyContinue | Where-Object { $_.Path -like '${BIN}\\*' } | Stop-Process -Force`],
{ windowsHide: true }, () => r()));

const procs = {};
function supervise(name, exe, args, onLine) {
  const p = procs[name] = { name, child: null, startedAt: null, restarts: 0, lastExit: null, stopping: false };
  const start = () => {
    p.child = spawn(exe, args, { cwd: DATA, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] });
    p.startedAt = Date.now();
    let buf = '';
    const feed = (d) => { buf += d; let i; while ((i = buf.indexOf('\n')) >= 0) { onLine?.(buf.slice(0, i).trim()); buf = buf.slice(i + 1); } };
    p.child.stdout.on('data', feed);
    p.child.stderr.on('data', (d) => log(`[${name}]`, String(d).trim().slice(0, 400)));
    p.child.on('exit', (code) => {
      p.child = null;
      p.lastExit = { code, at: new Date().toISOString() };
      if (p.stopping) return;
      p.restarts++;
      const wait = Math.min(60_000, 2000 * 2 ** Math.min(p.restarts, 5));
      log(`${name} exited (${code}); starting it again in ${wait / 1000}s`);
      setTimeout(start, wait);
    });
  };
  start();
  return p;
}

let torProgress = 0;
supervise('sing-box', path.join(BIN, 'sing-box.exe'), ['run', '-c', path.join(DATA, 'sing-box.json')]);
supervise('tor', path.join(BIN, 'tor', 'tor.exe'), ['-f', path.join(DATA, 'torrc')], (line) => {
  const m = line.match(/Bootstrapped (\d+)%/);
  if (m) torProgress = Number(m[1]);
});
const stopAll = () => { for (const p of Object.values(procs)) { p.stopping = true; p.child?.kill(); } };
process.on('exit', stopAll);
for (const sig of ['SIGINT', 'SIGTERM', 'SIGBREAK']) process.on(sig, () => { stopAll(); process.exit(0); });

// ------------------------------------------------------------- sing-box API ----
async function api(method, p, body) {
  const r = await fetch(`http://127.0.0.1:${PORTS.api}${p}`, { method, signal: AbortSignal.timeout(4000),
    headers: { authorization: `Bearer ${state.apiSecret}`, 'content-type': 'application/json' }, body: body && JSON.stringify(body) });
  if (!r.ok) throw new Error(`sing-box API ${method} ${p}: HTTP ${r.status}`);
  return r.status === 204 ? null : r.json();
}

async function traffic() {
  try {
    const c = await api('GET', '/connections');
    const byExit = Object.fromEntries([...EXITS, 'other'].map((e) => [e, 0]));
    const remote = new Set();
    for (const x of c.connections || []) {
      const leaf = (x.chains || [])[0];
      byExit[EXITS.includes(leaf) ? leaf : 'other']++;
      if (x.metadata?.type?.startsWith('vless')) remote.add(x.metadata.user || '?');
    }
    return { up: c.uploadTotal, down: c.downloadTotal, open: (c.connections || []).length, byExit, remoteProfiles: [...remote] };
  } catch (e) { return { error: e.message }; }
}

// ------------------------------------------------------------------ tests ----
let testing = null;
async function runTests(which = 'all') {
  if (testing) return testing;
  const list = which === 'all' ? [...EXITS, 'remote'] : [which];
  testing = (async () => {
    for (const e of list) {
      if (e === 'tor' && torProgress < 100) { results.tor = { exit: 'tor', ok: false, started: new Date().toISOString(), error: `Tor is still starting (${torProgress}%)` }; continue; }
      results[e] = e === 'remote' ? await testRemote(state) : await testExit(e);
      log(`test ${e}: ${results[e].ok ? `${results[e].grade} ${results[e].mbps ?? '-'} Mbps ${results[e].latencyMs ?? '-'} ms ${results[e].country ?? ''}` : results[e].error}`);
    }
    saveResults();
  })().finally(() => { testing = null; });
  return testing;
}
// First run once Tor is up (or after two minutes regardless), then every 30 minutes.
const firstRun = setInterval(() => {
  if (torProgress >= 100 || process.uptime() > 120) { clearInterval(firstRun); runTests().catch((e) => log('tests failed', e.message)); }
}, 3000);
setInterval(() => runTests().catch((e) => log('tests failed', e.message)), 30 * 60_000);

function newTorIdentity() {
  return new Promise((resolve, reject) => {
    let cookie;
    try { cookie = fs.readFileSync(path.join(DATA, 'tor-data', 'control_auth_cookie')).toString('hex'); } catch (e) { return reject(e); }
    const s = net.connect(PORTS.torControl, '127.0.0.1');
    let out = '';
    s.setTimeout(5000, () => { s.destroy(); reject(new Error('Tor control port timed out')); });
    s.on('data', (d) => { out += d; if ((out.match(/^250 /gm) || []).length >= 2 || /^5\d\d /m.test(out)) { s.end(); /^5\d\d /m.test(out) ? reject(new Error(out.trim())) : resolve(); } });
    s.on('error', reject);
    s.write(`AUTHENTICATE ${cookie}\r\nSIGNAL NEWNYM\r\n`);
  });
}

// ------------------------------------------------------------------- auth ----
// The gateway signs every request from a signed-in visitor (X-Sphere-Auth, HMAC with
// %LOCALAPPDATA%\sphere-auth\shared.key). Nothing else is trusted: not the Host header
// (anyone who reaches the port can set it) and not guest links (a guest must never see
// the connection links or change anything here).
function authKey() {
  try { return Buffer.from(fs.readFileSync(path.join(process.env.LOCALAPPDATA || '', 'sphere-auth', 'shared.key'), 'utf8').trim(), 'hex'); } catch { return null; }
}
function signedIn(req) {
  const host = String(req.headers.host || '').split(':')[0].toLowerCase();
  const token = req.headers['x-sphere-auth'];
  const k = authKey();
  if (!k?.length || typeof token !== 'string' || host !== HOST) return null;
  const [v, body, mac] = token.split('.');
  if (v !== 'v1' || !body || !mac) return null;
  const want = crypto.createHmac('sha256', k).update('v1.' + body).digest();
  const got = Buffer.from(mac, 'base64url');
  if (got.length !== want.length || !crypto.timingSafeEqual(got, want)) return null;
  let p; try { p = JSON.parse(Buffer.from(body, 'base64url').toString('utf8')); } catch { return null; }
  const now = Date.now() / 1000;
  if (!p || p.host !== host || !(p.exp >= now) || !(p.iat <= now + 30)) return null;
  const amr = Array.isArray(p.amr) ? p.amr : [];
  if (amr.includes('guest') || p.login === 'guest' || p.guest) return null;
  return { ...p, amr };
}
// Replacing every link locks all devices out until they import again: only a session
// made with the security key (or the PC's enrolment link) may do it.
const strong = (who) => who.amr.includes('hwk') || who.amr.includes('enroll');

// ------------------------------------------------------------------- http ----
const SECURITY = {
  'cache-control': 'no-store',
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'no-referrer',
  'x-robots-tag': 'noindex, nofollow',
  'content-security-policy': "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; "
    + "manifest-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
};
const FILES = { '/': ['index.html', 'text/html; charset=utf-8'], '/app.js': ['app.js', 'text/javascript; charset=utf-8'],
  '/style.css': ['style.css', 'text/css; charset=utf-8'], '/icon.svg': ['icon.svg', 'image/svg+xml'],
  '/favicon.svg': ['icon.svg', 'image/svg+xml'], '/qrcode.js': ['vendor/qrcode.js', 'text/javascript; charset=utf-8'] };

function send(res, code, body, type = 'application/json; charset=utf-8') {
  res.writeHead(code, { ...SECURITY, 'content-type': type });
  res.end(typeof body === 'string' || Buffer.isBuffer(body) ? body : JSON.stringify(body));
}
async function readJson(req) {
  let raw = '';
  for await (const c of req) { raw += c; if (raw.length > 10_000) throw new Error('too large'); }
  return raw ? JSON.parse(raw) : {};
}

function health() {
  const sb = !!procs['sing-box'].child, tor = !!procs.tor.child;
  const warp = results.warp?.ok && results.warp.warp === 'on';
  return { ok: sb && tor && torProgress >= 100 && (results.warp ? warp : true), singbox: sb, tor, torBootstrap: torProgress,
    warp: results.warp ? warp : null, remote: results.remote ? !!results.remote.ok : null };
}

async function snapshot() {
  let exit = state.exit;
  try { exit = (await api('GET', '/proxies/exit')).now || exit; } catch {}
  return {
    time: new Date().toISOString(),
    exit,
    health: health(),
    processes: Object.fromEntries(Object.values(procs).map((p) => [p.name,
      { running: !!p.child, since: p.child ? new Date(p.startedAt).toISOString() : null, restarts: p.restarts, lastExit: p.lastExit }])),
    testing: !!testing,
    results,
    traffic: await traffic(),
    profiles: PROFILES.map((p) => ({ ...p, link: vlessLink(state, p) })),
    local: { http: `127.0.0.1:${PORTS.local}`, socks: `127.0.0.1:${PORTS.local}`, warp: `127.0.0.1:${PORTS.warp}`, tor: `127.0.0.1:${PORTS.tor}` },
    torOverWarp: state.torOverWarp,
    warpDevice: { registered: state.warp.registered, endpoint: state.warp.endpoint },
  };
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://x');
  const p = url.pathname;
  try {
    if (p === '/healthz') return send(res, 200, health());
    const who = signedIn(req);
    if (!who) return send(res, 401, { error: 'Sign in at https://auth.spherein.space first.' });
    if (req.method === 'GET' && FILES[p]) {
      const [file, type] = FILES[p];
      return send(res, 200, fs.readFileSync(path.join(PUBLIC, file)), type);
    }
    if (p === '/api/state' && req.method === 'GET') return send(res, 200, await snapshot());
    if (req.method !== 'POST') return send(res, 404, { error: 'Not found' });
    // Cross-site form posts can't set this; the page always does.
    if (req.headers['content-type'] !== 'application/json') return send(res, 415, { error: 'JSON only' });
    const origin = req.headers.origin;
    if (origin && origin !== `https://${HOST}`) return send(res, 403, { error: 'Bad origin' });
    const body = await readJson(req);
    if (p === '/api/exit') {
      if (!EXITS.includes(body.exit)) return send(res, 400, { error: 'Unknown exit' });
      await api('PUT', '/proxies/exit', { name: body.exit });
      state.exit = body.exit; saveState(state);
      log(`${who.login} set the default exit to ${body.exit}`);
      return send(res, 200, { ok: true });
    }
    if (p === '/api/test') {
      const which = body.exit || 'all';
      if (which !== 'all' && which !== 'remote' && !EXITS.includes(which)) return send(res, 400, { error: 'Unknown exit' });
      runTests(which).catch((e) => log('tests failed', e.message));
      return send(res, 202, { ok: true });
    }
    if (p === '/api/tor/newnym') { await newTorIdentity(); log(`${who.login} asked Tor for new circuits`); return send(res, 200, { ok: true }); }
    if (p === '/api/rotate') {
      if (!strong(who)) return send(res, 403, { error: 'Sign in with your security key to replace the links.' });
      // New UUIDs for every profile and a new websocket path: every device must import
      // its link again. The gateway picks the new path up from gateway-open.json.
      for (const pr of PROFILES) state.users[pr.name] = crypto.randomUUID();
      state.wsPath = newWsPath();
      saveState(state);
      fs.writeFileSync(path.join(DATA, 'sing-box.json'), JSON.stringify(singBoxConfig(state), null, 2));
      procs['sing-box'].child?.kill();   // the supervisor starts it again with the new users
      log(`${who.login} rotated the connection links`);
      return send(res, 200, { ok: true });
    }
    return send(res, 404, { error: 'Not found' });
  } catch (e) {
    log('request failed', p, e.message);
    if (!res.headersSent) send(res, 500, { error: e.message });
  }
});

// The tunnel: the secret path only, piped untouched to sing-box's VLESS inbound.
server.on('upgrade', (req, socket, head) => {
  const p = new URL(req.url, 'http://x').pathname;
  if (p !== state.wsPath) { socket.end('HTTP/1.1 404 Not Found\r\nconnection: close\r\n\r\n'); return; }
  const up = net.connect(PORTS.vless, '127.0.0.1', () => {
    const lines = [`${req.method} ${req.url} HTTP/1.1`];
    for (let i = 0; i < req.rawHeaders.length; i += 2) lines.push(`${req.rawHeaders[i]}: ${req.rawHeaders[i + 1]}`);
    up.write(lines.join('\r\n') + '\r\n\r\n');
    if (head?.length) up.write(head);
    up.pipe(socket).pipe(up);
  });
  up.setNoDelay(true); socket.setNoDelay(true);
  up.on('error', () => socket.destroy());
  socket.on('error', () => up.destroy());
  socket.on('close', () => up.destroy());
  up.on('close', () => socket.destroy());
});

server.listen(PORTS.ui, '127.0.0.1', () => log(`sphere-vpn on http://127.0.0.1:${PORTS.ui} (WARP device ${state.warp.id.slice(0, 8)}…)`));
