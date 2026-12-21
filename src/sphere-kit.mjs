// Generated from auth-spherein-space/clients/sphere-kit.mjs. Do not edit in place: change the canonical file and run npm run clients:sync there.
// sphere-kit: the shared storage and wire helpers every spherein.space Node app uses (see docs/conventions.md).
// One canonical copy per language (sphere-kit.mjs, sphere_kit.py, rust/sphere_kit.rs), vendored by clients:sync.
//
//   writeAtomic(file, data, mode)  unique temp file (created with mode, e.g. 0o600 for secrets) + fsync + rename,
//                                  retried while Windows holds the target: a few short tries only (at most ~250 ms
//                                  of blocking), then it throws
//   writeAtomicAsync(file, data, mode), writeJsonAsync(file, value, opts)
//                                  the same, but retries with timers for up to ~5 s without blocking the event loop
//   writeJson(file, value, opts)   compact UTF-8 JSON through writeAtomic ({ pretty: true } for files people edit)
//   readJson(file, fallback)       parsed value, or fallback when the file is missing, unreadable or corrupt
//   readJsonState(file)            { state: 'ok'|'missing'|'corrupt'|'unreadable', value, copy }. A corrupt file is
//                                  left in place and copied once to <file>.bad-<mtime ms>, so the app can write a
//                                  fresh one without losing it
//   gzipOld(dir, opts)             gzip finished log files (not written since midnight, local or { utc: true }); a plain
//                                  file written after its .gz is added to it as another gzip member: the old .gz and
//                                  the new member go to a temp file that replaces it, so a failure leaves it intact.
//                                  Synchronous: for files up to a few MB. Big or busy logs: await gzipFile(file).
//   gzipFile(file, opts)           the same for one file, streamed (no blocking read of a 40 MB day)
//   readLines(file)                lines of a .jsonl or .jsonl.gz file (plain text or gzip, by extension)
//   health(ok, extra)              the /healthz body: { ok, ...extra }
//   sendJson(res, status, body)    JSON answer with Content-Length and no-store
//   sendError(res, status, code, message)   { error: { code, message } }
//   nowMs(), iso(ms)               storage timestamps are integer ms; wire timestamps are ISO 8601 UTC
//   buildInfo(srcDir)              which build runs, for /healthz "build": { commit, dirty, built_at, source }. From env
//                                  SPHERE_BUILD (JSON, set in images; source "env"), else git in srcDir (default: this
//                                  file's folder; source "git"), else all null (source "none"). Cached per folder.
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import crypto from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { pipeline } from 'node:stream/promises';

const BUSY = new Set(['EPERM', 'EBUSY', 'EACCES']);
// The sync path blocks the whole process while it waits, so it waits little: 4 tries, 250 ms in all.
const SYNC_WAITS = [25, 50, 75, 100];
// The async path waits with timers: 20 tries, ~5 s in all, while the app keeps serving.
const ASYNC_WAITS = Array.from({ length: 20 }, (_, i) => 25 * (i + 1));
const blockFor = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);

function writeTemp(file, data, mode) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const tmp = `${file}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
  const fd = fs.openSync(tmp, 'wx', mode);
  try {
    fs.writeSync(fd, typeof data === 'string' ? Buffer.from(data, 'utf8') : data);
    fs.fsyncSync(fd);
  } catch (e) {
    fs.closeSync(fd);
    try { fs.unlinkSync(tmp); } catch { /* gone */ }
    throw e;
  }
  fs.closeSync(fd);
  return tmp;
}

// One rename try: true when done, false when Windows holds the target (a reader: antivirus, backup, another
// process) and a retry may work. Anything else, or the last try, removes the temp file and throws.
function tryRename(tmp, file, last) {
  try { fs.renameSync(tmp, file); return true; } catch (e) {
    if (!BUSY.has(e.code) || last) { try { fs.unlinkSync(tmp); } catch { /* gone */ } throw e; }
    return false;
  }
}

export function writeAtomic(file, data, mode = 0o666) {
  const tmp = writeTemp(file, data, mode);
  for (let i = 0; !tryRename(tmp, file, i >= SYNC_WAITS.length); i++) blockFor(SYNC_WAITS[i]);
}

export async function writeAtomicAsync(file, data, mode = 0o666) {
  const tmp = writeTemp(file, data, mode);
  for (let i = 0; !tryRename(tmp, file, i >= ASYNC_WAITS.length); i++) {
    await new Promise((resolve) => setTimeout(resolve, ASYNC_WAITS[i]));
  }
}

const jsonText = (value, pretty) => (pretty ? JSON.stringify(value, null, 2) + '\n' : JSON.stringify(value));

export function writeJson(file, value, { pretty = false } = {}) {
  writeAtomic(file, jsonText(value, pretty));
}

export function writeJsonAsync(file, value, { pretty = false } = {}) {
  return writeAtomicAsync(file, jsonText(value, pretty));
}

// Copies a corrupt file to <file>.bad-<mtime ms>, once per version (the same mtime is not copied again).
function keepBadCopy(file, raw) {
  try {
    const copy = `${file}.bad-${Math.floor(fs.statSync(file).mtimeMs)}`;
    if (!fs.existsSync(copy)) {
      fs.writeFileSync(copy, raw, { flag: 'wx' });
      console.error(`sphere-kit: ${file} is not valid JSON; kept a copy as ${copy}`);
    }
    return copy;
  } catch { return undefined; }
}

export function readJsonState(file) {
  let raw;
  try { raw = fs.readFileSync(file); } catch (e) {
    return e.code === 'ENOENT' ? { state: 'missing', value: undefined } : { state: 'unreadable', value: undefined, error: e };
  }
  try {
    return { state: 'ok', value: JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(raw)) };
  } catch {
    return { state: 'corrupt', value: undefined, copy: keepBadCopy(file, raw) };
  }
}

export function readJson(file, fallback = null) {
  const r = readJsonState(file);
  return r.state === 'ok' ? r.value : fallback;
}

// Logs are written as plain .jsonl for the current day and gzipped once finished (JSON lines compress ~8-12x).
// A .gz may hold several gzip members (every reader here, zlib and Python's gzip read them as one stream), so lines
// written after a day was gzipped are appended to it instead of replacing it.
function finished(st, { utc = false, keepPlainMs = 0 }) {
  const day = new Date();
  if (utc) day.setUTCHours(0, 0, 0, 0); else day.setHours(0, 0, 0, 0);
  return st.isFile() && st.mtimeMs < Math.min(day.getTime(), Date.now() - keepPlainMs);
}

export function gzipOld(dir, { exts = ['.jsonl', '.log', '.ndjson'], keepPlainMs = 0, level = 6, utc = false } = {}) {
  let done = 0;
  let names = [];
  try { names = fs.readdirSync(dir); } catch { return 0; }
  for (const name of names) {
    if (!exts.includes(path.extname(name))) continue;
    const file = path.join(dir, name);
    let st;
    try { st = fs.statSync(file); } catch { continue; }
    if (!finished(st, { utc, keepPlainMs })) continue;
    try {
      let gz = zlib.gzipSync(fs.readFileSync(file), { level });
      // Old members + the new one into a temp file that replaces the .gz: never appended in place.
      if (fs.existsSync(`${file}.gz`)) gz = Buffer.concat([fs.readFileSync(`${file}.gz`), gz]);
      writeAtomic(`${file}.gz`, gz);
      fs.utimesSync(`${file}.gz`, st.atime, st.mtime);
      fs.unlinkSync(file);
      done++;
    } catch { /* still open elsewhere: next pass */ }
  }
  return done;
}

export async function gzipFile(file, { level = 6, utc = false, keepPlainMs = 0, force = false } = {}) {
  let st;
  try { st = fs.statSync(file); } catch { return false; }
  if (!force && !finished(st, { utc, keepPlainMs })) return false;
  const gz = `${file}.gz`;
  const tmp = `${gz}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
  try {
    // Old members first, then the new one, all in the temp file; it replaces the .gz only when complete.
    if (fs.existsSync(gz)) await pipeline(fs.createReadStream(gz), fs.createWriteStream(tmp, { flags: 'wx' }));
    await pipeline(fs.createReadStream(file), zlib.createGzip({ level }), fs.createWriteStream(tmp, { flags: fs.existsSync(tmp) ? 'a' : 'wx' }));
    const fd = fs.openSync(tmp, 'r+');
    try { fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
  } catch (e) {
    try { fs.unlinkSync(tmp); } catch { /* gone */ }
    throw e;
  }
  for (let i = 0; !tryRename(tmp, gz, i >= ASYNC_WAITS.length); i++) {
    await new Promise((resolve) => setTimeout(resolve, ASYNC_WAITS[i]));
  }
  fs.utimesSync(gz, st.atime, st.mtime);
  fs.unlinkSync(file);
  return true;
}

export function readLines(file) {
  const buf = fs.readFileSync(file);
  const text = file.endsWith('.gz') ? zlib.gunzipSync(buf).toString('utf8') : buf.toString('utf8');
  return text.split('\n').filter(Boolean);
}

export const health = (ok = true, extra = {}) => ({ ok: Boolean(ok), ...extra });

export function sendJson(res, status, body) {
  const data = Buffer.from(JSON.stringify(body));
  res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'content-length': data.length, 'cache-control': 'no-store' });
  res.end(data);
}

export const sendError = (res, status, code, message) => sendJson(res, status, { error: { code, message: message || code } });

export const nowMs = () => Date.now();
export const iso = (ms = Date.now()) => new Date(ms).toISOString();

// Build identity. Git flags: a CRLF checkout or a 9p mount's file modes must not count as changes.
const GIT_FLAGS = ['-c', 'core.autocrlf=true', '-c', 'core.filemode=false'];
const HEX = /^([0-9a-f]{40}|[0-9a-f]{64})$/;
const builds = new Map();

function buildFromEnv(text) {
  let v;
  try { v = JSON.parse(text); } catch { return null; }
  if (!v || typeof v !== 'object' || Array.isArray(v)) return null;
  const commit = typeof v.commit === 'string' && HEX.test(v.commit.toLowerCase()) ? v.commit.toLowerCase() : null;
  const dirty = typeof v.dirty === 'boolean' ? v.dirty : null;
  const builtAt = typeof v.built_at === 'string' && v.built_at ? v.built_at : null;
  return { commit, dirty, built_at: builtAt, source: 'env' };
}

function git(dir, args) {
  const r = spawnSync('git', [...GIT_FLAGS, ...args], {
    cwd: dir, encoding: 'utf8', timeout: 1000, windowsHide: true,
    stdio: ['ignore', 'pipe', 'ignore'], env: { ...process.env, GIT_OPTIONAL_LOCKS: '0' },
  });
  return r.status === 0 && !r.error ? r.stdout : null;
}

export function buildInfo(srcDir = path.dirname(fileURLToPath(import.meta.url))) {
  const key = path.resolve(srcDir);
  if (builds.has(key)) return { ...builds.get(key) };
  let info = process.env.SPHERE_BUILD ? buildFromEnv(process.env.SPHERE_BUILD) : null;
  if (!info) {
    const head = (git(key, ['rev-parse', 'HEAD']) || '').trim().toLowerCase();
    if (HEX.test(head)) {
      const status = git(key, ['status', '--porcelain', '--untracked-files=no']);
      info = { commit: head, dirty: status === null ? null : status.trim() !== '', built_at: null, source: 'git' };
    }
  }
  if (!info) info = { commit: null, dirty: null, built_at: null, source: 'none' };
  builds.set(key, info);
  return { ...info };
}
