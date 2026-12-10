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
import { BIN, DATA, EXITS, HOST, PORTS, PROFILES, exitPlan, linksId, loadState, newWsPath, privacyRank, saveState, singBoxConfig, torrc, udpExit, vlessLink } from './config.js';
import { testExit, testRemote } from './probe.js';
import { isOwner } from './owners.js';
import { identity } from './sphere-auth.mjs';
import { writeAtomic } from './sphere-kit.mjs';
import { register } from './warp.js';

const ROOT = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const PUBLIC = path.join(ROOT, 'public');
const log = (...a) => console.log(new Date().toISOString(), ...a);
fs.mkdirSync(path.join(DATA, 'tor-data'), { recursive: true });

// A bad request must never take the server down (and sing-box and Tor with it).
process.on('uncaughtException', (e) => log('uncaught exception (kept running):', e?.stack || e));
process.on('unhandledRejection', (e) => log('unhandled rejection (kept running):', e?.stack || e));

// ------------------------------------------------------------------ state ----
let state;
try { state = loadState(); } catch (e) {
  log(`STATE: ${e.message}. Not starting, so the keys, links and path in it are kept. Fix or restore the file, then start again.`);
  process.exit(1);
}
try { fs.rmSync(path.join(DATA, 'remote-test.json'), { force: true }); } catch {}
if (!state.warp) {
  log('registering an anonymous WARP device');
  state.warp = await register();
}
saveState(state);
writeAtomic(path.join(DATA, 'sing-box.json'), JSON.stringify(singBoxConfig(state), null, 2));
writeAtomic(path.join(DATA, 'torrc'), torrc(state));
const RESULTS = path.join(DATA, 'results.json');
let results = {};
try { results = JSON.parse(fs.readFileSync(RESULTS, 'utf8')); } catch {}
const saveResults = () => writeAtomic(RESULTS, JSON.stringify(results, null, 2));

// ------------------------------------------------------------- processes ----
// Leftovers from a run that died without cleaning up would hold the ports.
await new Promise((r) => execFile(path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe'), ['-NoProfile', '-Command',
  `Get-Process sing-box,tor -ErrorAction SilentlyContinue | Where-Object { $_.Path -like '${BIN}\\*' } | Stop-Process -Force`],
{ windowsHide: true }, () => r()));

// ------------------------------------------------------------- integrity ----
// bin.sha256 in the repo pins the exact sing-box, Tor and pluggable-transport builds.
// A binary that doesn't match (swapped, patched, half-copied) is never started.
const MANIFEST = path.join(ROOT, 'bin.sha256');
const pinned = new Map();
try {
  for (const line of fs.readFileSync(MANIFEST, 'utf8').split(/\r?\n/)) {
    const m = line.match(/^([0-9a-f]{64})\s+\*?(\S.*)$/i);
    if (m) pinned.set(path.normalize(path.join(BIN, m[2].trim())), m[1].toLowerCase());
  }
} catch (e) { log('INTEGRITY: cannot read bin.sha256:', e.message); }
// Hashed on every start: a size/mtime shortcut can be fooled by setting both back.
function binaryOk(file) {
  const key = path.normalize(file);
  const want = pinned.get(key);
  const rel = path.relative(BIN, key);
  if (!want) { log(`INTEGRITY: ${rel} is not listed in bin.sha256; refusing to start it`); return false; }
  let st;
  try { st = fs.statSync(key); } catch (e) { log(`INTEGRITY: ${rel} is missing; refusing to start it`); return false; }
  const got = crypto.createHash('sha256').update(fs.readFileSync(key)).digest('hex');
  if (got !== want) {
    log(`INTEGRITY: ${rel} sha256 ${got} does not match bin.sha256 (${want}); REFUSING TO START IT. `
      + 'If this was a deliberate upgrade, update bin.sha256 (see README).');
    return false;
  }
  return !!st;
}
// Tor launches the pluggable transports itself, so check them before Tor starts.
const torHelpers = [...pinned.keys()].filter((f) => f.startsWith(path.join(BIN, 'tor', 'pluggable_transports')));

const procs = {};
function supervise(name, exe, args, onLine) {
  const p = procs[name] = { name, child: null, startedAt: null, restarts: 0, failures: 0, lastExit: null, stopping: false,
    expectExit: false, blocked: null };
  const start = () => {
    if (![exe, ...(name === 'tor' ? torHelpers : [])].every(binaryOk)) {
      p.blocked = 'binary failed its integrity check';
      setTimeout(start, 5 * 60_000);   // re-checked, so restoring the right file recovers without a restart
      return;
    }
    p.blocked = null;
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
      // A deliberate kill (new links) restarts at once and doesn't count as a crash.
      if (p.expectExit) { p.expectExit = false; setTimeout(start, 500); return; }
      p.restarts++;
      // The backoff only grows while it keeps crashing: a run of a minute or more resets it.
      if (Date.now() - p.startedAt >= 60_000) p.failures = 0;
      p.failures++;
      const wait = Math.min(60_000, 2000 * 2 ** Math.min(p.failures - 1, 5));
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
      results[e] = e !== 'remote' ? await testExit(e)
        // The throwaway client is the pinned sing-box too: checked like every other start.
        : binaryOk(path.join(BIN, 'sing-box.exe')) ? await testRemote(state)
          : { exit: 'remote', ok: false, started: new Date().toISOString(), error: 'sing-box failed its integrity check' };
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
// The gateway signs every request from a signed-in visitor (X-Sphere-Auth: v2 Ed25519 with
// %LOCALAPPDATA%\sphere-auth\signing.pub; see sphere-auth.mjs, vendored from auth-spherein-space/clients).
// Nothing else is trusted: not the Host header (anyone who reaches the port can set it) and
// not guest links (a guest must never see the connection links or change anything here).
function signedIn(req) {
  const host = String(req.headers.host || '').split(':')[0].toLowerCase();
  if (host !== HOST) return null;
  const p = identity(req.headers['x-sphere-auth'], null, { expectHost: HOST });
  if (!p || p.login === 'guest' || p.guest) return null;
  // The gateway vouches for the account; only the owner's may in (owners.js).
  if (!isOwner(p)) return null;
  return p;
}
// The secret tunnel path, compared in constant time. Lengths are not secret (/t/ + 24 characters).
const sameSecret = (a, b) => {
  const x = Buffer.from(String(a)), y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
};
// The page, the links and every change need a security-key session (the gateway asks for one
// too, but that is a line in a shared config). Weaker sessions (API keys) may read the status only.
const strong = (who) => Array.isArray(who.amr) && who.amr.includes('hwk');
const NEED_KEY = { error: 'Sign in with your security key.' };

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
// null: answer 400 (or 413 when `tooLarge` is set on the result).
async function readJson(req) {
  let raw = '';
  for await (const c of req) { raw += c; if (raw.length > 10_000) return { tooLarge: true }; }
  if (!raw) return {};
  try { const v = JSON.parse(raw); return v && typeof v === 'object' && !Array.isArray(v) ? v : null; } catch { return null; }
}

const profileList = (withLinks) => PROFILES.map((p) => (withLinks ? { ...p, link: vlessLink(state, p) } : { ...p }));
let mutating = Promise.resolve();
const oneAtATime = (fn) => { const run = mutating.then(fn, fn); mutating = run.catch(() => {}); return run; };

async function closeLessPrivate(exit) {
  try {
    const c = await api('GET', '/connections');
    for (const x of c.connections || []) {
      const chains = x.chains || [];
      const viaDefault = chains.includes('exit') || chains.includes('udp-exit');
      if (viaDefault && EXITS.includes(chains[0]) && privacyRank(chains[0]) < privacyRank(exit) && /^[\w-]+$/.test(x.id || '')) {
        await api('DELETE', `/connections/${x.id}`).catch(() => {});
      }
    }
  } catch {}
}

async function setExit(exit) {
  const now = async (sel, fallback) => { try { return (await api('GET', `/proxies/${sel}`)).now || fallback; } catch { return fallback; } };
  const oldExit = await now('exit', state.exit), oldUdp = await now('udp-exit', udpExit(state.exit));
  const plan = exitPlan(exit, oldExit, oldUdp);
  const undo = async (done) => { for (const [sel, , old] of [...done].reverse()) await api('PUT', `/proxies/${sel}`, { name: old }).catch((e) => log(`could not put ${sel} back: ${e.message}`)); };
  for (let i = 0; i < plan.length; i++) {
    try { await api('PUT', `/proxies/${plan[i][0]}`, { name: plan[i][1] }); } catch (e) { await undo(plan.slice(0, i)); throw e; }
  }
  const next = { ...state, exit };
  try { saveState(next); } catch (e) { await undo(plan); throw e; }
  state = next;
  if (privacyRank(exit) > privacyRank(oldExit)) await closeLessPrivate(exit);
}

function rotateLinks() {
  const old = state;
  const next = { ...state, users: { ...state.users }, wsPath: newWsPath() };
  for (const pr of PROFILES) next.users[pr.name] = crypto.randomUUID();
  saveState(next);
  try { writeAtomic(path.join(DATA, 'sing-box.json'), JSON.stringify(singBoxConfig(next), null, 2)); } catch (e) {
    try { saveState(old); } catch (e2) { log('ROTATE: could not put state.json back either:', e2.message); }
    throw e;
  }
  state = next;
  const sb = procs['sing-box'];
  if (sb.child) { sb.expectExit = true; sb.child.kill(); }   // the supervisor starts it again with the new users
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
      { running: !!p.child, since: p.child ? new Date(p.startedAt).toISOString() : null, restarts: p.restarts, lastExit: p.lastExit, blocked: p.blocked }])),
    testing: !!testing,
    results,
    traffic: await traffic(),
    profiles: profileList(false),   // links only from /api/links
    linksId: linksId(state),
    local: { http: `127.0.0.1:${PORTS.local}`, socks: `127.0.0.1:${PORTS.local}`, warp: `127.0.0.1:${PORTS.warp}`, tor: `127.0.0.1:${PORTS.tor}` },
    torOverWarp: state.torOverWarp,
    warpDevice: { registered: state.warp.registered, endpoint: state.warp.endpoint },
  };
}

function pathOf(rawUrl) {
  try { return new URL(rawUrl, 'http://x').pathname; } catch { return null; }
}

const server = http.createServer(async (req, res) => {
  const p = pathOf(req.url);
  if (p == null) return send(res, 400, { error: 'Bad request' });
  try {
    if (p === '/healthz') return send(res, 200, health());
    const who = signedIn(req);
    if (!who) return send(res, 401, { error: 'Sign in at https://auth.spherein.space first.' });
    if (p === '/api/state' && req.method === 'GET') return send(res, 200, await snapshot());
    if (!strong(who)) return send(res, 403, NEED_KEY);
    if (p === '/api/links' && req.method === 'GET') return send(res, 200, { profiles: profileList(true), linksId: linksId(state) });
    if (req.method === 'GET' && FILES[p]) {
      const [file, type] = FILES[p];
      return send(res, 200, fs.readFileSync(path.join(PUBLIC, file)), type);
    }
    if (req.method !== 'POST') return send(res, 404, { error: 'Not found' });
    // Cross-site form posts can't set this; the page always does.
    if (req.headers['content-type'] !== 'application/json') return send(res, 415, { error: 'JSON only' });
    const origin = req.headers.origin;
    if (origin && origin !== `https://${HOST}`) return send(res, 403, { error: 'Bad origin' });
    const body = await readJson(req);
    if (!body || body.tooLarge) return send(res, body ? 413 : 400, { error: body ? 'Too large' : 'Bad request' });
    if (p === '/api/exit') {
      if (!EXITS.includes(body.exit)) return send(res, 400, { error: 'Unknown exit' });
      await oneAtATime(() => setExit(body.exit));
      log(`${who.login} set the default exit to ${body.exit}`);
      return send(res, 200, { ok: true });
    }
    if (p === '/api/test') {
      const which = body.exit || 'all';
      if (which !== 'all' && which !== 'remote' && !EXITS.includes(which)) return send(res, 400, { error: 'Unknown exit' });
      runTests(which).catch((e) => log('tests failed', e.message));
      return send(res, 202, { ok: true });
    }
    if (p === '/api/tor/newnym') {
      if (!procs.tor.child || torProgress < 100) return send(res, 503, { error: 'Tor is not running yet' });
      await newTorIdentity(); log(`${who.login} asked Tor for new circuits`); return send(res, 200, { ok: true }); }
    if (p === '/api/rotate') {
      // New UUIDs for every profile and a new websocket path: every device must import
      // its link again. The gateway picks the new path up from gateway-open.json.
      await oneAtATime(() => rotateLinks());
      log(`${who.login} rotated the connection links`);
      return send(res, 200, { ok: true });
    }
    return send(res, 404, { error: 'Not found' });
  } catch (e) {
    log('request failed', req.method, p, e.message);   // the details stay in the log
    if (!res.headersSent) send(res, 500, { error: 'The request failed; the details are in server.log.' });
  }
});

// The tunnel: the secret path only, piped untouched to sing-box's VLESS inbound.
// A tunnel is "proven" once sing-box sends something after its 101 Switching Protocols
// answer: that only happens after a VLESS request with a valid UUID (sing-box writes the
// VLESS response header with the first bytes from the destination). Only proven tunnels
// count against MAX_TUNNELS. Until then a tunnel is pending: at most MAX_PENDING_PER_IP per
// visitor address (X-Forwarded-For, set by the gateway from CF-Connecting-IP) and
// MAX_PENDING overall, and it is dropped if it hasn't proven itself within PROVE_MS. So
// holding the path without a UUID can no longer fill the slots.
const MAX_TUNNELS = 64;
const MAX_PENDING = 128;
const MAX_PENDING_PER_IP = 16;
const PROVE_MS = 10_000;
let tunnels = 0, pendingTotal = 0;
const pendingByIp = new Map();
const refuse = (socket, why) => {
  log(`tunnel refused: ${why}`);
  socket.end('HTTP/1.1 503 Service Unavailable\r\nconnection: close\r\n\r\n');
};
server.on('upgrade', (req, socket, head) => {
  socket.on('error', () => socket.destroy());
  const p = pathOf(req.url);
  if (p == null) { socket.end('HTTP/1.1 400 Bad Request\r\nconnection: close\r\n\r\n'); return; }
  if (!state.wsPath || !sameSecret(p, state.wsPath)) { socket.end('HTTP/1.1 404 Not Found\r\nconnection: close\r\n\r\n'); return; }
  const ip = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim() || socket.remoteAddress || '?';
  if (tunnels >= MAX_TUNNELS) return refuse(socket, `${tunnels} already open`);
  if (pendingTotal >= MAX_PENDING) return refuse(socket, `${pendingTotal} handshakes pending`);
  if ((pendingByIp.get(ip) || 0) >= MAX_PENDING_PER_IP) return refuse(socket, 'too many handshakes pending from one address');
  // pending -> proven -> released; each step happens at most once.
  let stage = 'pending';
  pendingTotal++; pendingByIp.set(ip, (pendingByIp.get(ip) || 0) + 1);
  const unpend = () => {
    pendingTotal--;
    const n = (pendingByIp.get(ip) || 1) - 1;
    if (n > 0) pendingByIp.set(ip, n); else pendingByIp.delete(ip);
  };
  const prove = () => {
    if (stage !== 'pending') return;
    unpend(); clearTimeout(idle);
    stage = 'proven'; tunnels++;
  };
  const release = () => {
    if (stage === 'pending') { unpend(); clearTimeout(idle); }
    else if (stage === 'proven') tunnels--;
    stage = 'done';
  };
  const idle = setTimeout(() => { if (stage === 'pending') { up.destroy(); socket.destroy(); } }, PROVE_MS);
  // Watch what sing-box sends: a 101 answer's headers, then (proof) anything after them. Any
  // other answer is passed on but proves nothing; the PROVE_MS timer still ends it.
  // A second 'data' listener next to the pipe sees the same chunks and takes nothing away.
  let seen = Buffer.alloc(0);
  const watch = (chunk) => {
    seen = Buffer.concat([seen, chunk]);
    const end = seen.indexOf('\r\n\r\n');
    if (end >= 0 ? seen.length > end + 4 : seen.length > 16_384) {
      const switching = end >= 0 && /^HTTP\/1\.\d 101(?: |\r)/.test(seen.subarray(0, end + 2).toString('latin1'));
      up.off('data', watch); seen = null;
      if (switching) prove(); else if (end < 0) { up.destroy(); socket.destroy(); }
    }
  };
  const up = net.connect(PORTS.vless, '127.0.0.1', () => {
    const lines = [`${req.method} ${req.url} HTTP/1.1`];
    for (let i = 0; i < req.rawHeaders.length; i += 2) lines.push(`${req.rawHeaders[i]}: ${req.rawHeaders[i + 1]}`);
    up.write(lines.join('\r\n') + '\r\n\r\n');
    if (head?.length) up.write(head);
    up.pipe(socket).pipe(up);
    up.on('data', watch);
  });
  up.setNoDelay(true); socket.setNoDelay(true);
  // A proven tunnel with no bytes either way for 30 minutes is closed.
  socket.setTimeout(30 * 60_000, () => { if (stage === 'proven') { up.destroy(); socket.destroy(); } });
  up.on('error', () => socket.destroy());
  socket.on('error', () => up.destroy());
  socket.on('close', () => { release(); up.destroy(); });
  up.on('close', () => { release(); socket.destroy(); });
});

server.listen(PORTS.ui, '127.0.0.1', () => log(`sphere-vpn on http://127.0.0.1:${PORTS.ui} (WARP device ${state.warp.id.slice(0, 8)}…)`));
