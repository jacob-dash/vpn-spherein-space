// Generated from auth-spherein-space/clients/sphere-kit.mjs. Do not edit in place: change the canonical file and run npm run clients:sync there.
// sphere-kit: the shared storage and wire helpers every spherein.space Node app uses (see docs/conventions.md).
// One canonical copy per language (sphere-kit.mjs, sphere_kit.py, rust/sphere_kit.rs), vendored by clients:sync.
//
//   writeAtomic(file, data, mode)  unique temp file (created with mode, e.g. 0o600 for secrets) + fsync + rename,
//                                  retried while Windows holds the target
//   writeJson(file, value, opts)   compact UTF-8 JSON through writeAtomic ({ pretty: true } for files people edit)
//   readJson(file, fallback)       parsed value, or fallback when the file is missing or unreadable
//   gzipOld(dir, opts)             gzip finished log files (not written since midnight, local or { utc: true }); a plain
//                                  file written after its .gz is added to it as another gzip member, never over it.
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
const sleep = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);

export function writeAtomic(file, data, mode = 0o666) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const tmp = `${file}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
  const fd = fs.openSync(tmp, 'wx', mode);
  try {
    fs.writeSync(fd, typeof data === 'string' ? Buffer.from(data, 'utf8') : data);
    fs.fsyncSync(fd);
  } finally { fs.closeSync(fd); }
  for (let i = 0; ; i++) {
    try { fs.renameSync(tmp, file); return; } catch (e) {
      // A reader (antivirus, backup, another process) can hold the target for a moment on Windows.
      if (!BUSY.has(e.code) || i >= 20) { try { fs.unlinkSync(tmp); } catch { /* gone */ } throw e; }
      sleep(25 * (i + 1));
    }
  }
}

export function writeJson(file, value, { pretty = false } = {}) {
  writeAtomic(file, pretty ? JSON.stringify(value, null, 2) + '\n' : JSON.stringify(value));
}

export function readJson(file, fallback = null) {
  try { return JSON.parse(fs.readFileSync(file, 'utf8')); } catch { return fallback; }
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
      const gz = zlib.gzipSync(fs.readFileSync(file), { level });
      if (fs.existsSync(`${file}.gz`)) fs.appendFileSync(`${file}.gz`, gz); else writeAtomic(`${file}.gz`, gz);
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
  await pipeline(fs.createReadStream(file), zlib.createGzip({ level }), fs.createWriteStream(tmp, { flags: 'wx' }));
  if (fs.existsSync(gz)) {
    await pipeline(fs.createReadStream(tmp), fs.createWriteStream(gz, { flags: 'a' }));
    fs.unlinkSync(tmp);
  } else {
    fs.renameSync(tmp, gz);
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
