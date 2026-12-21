// Generated from auth-spherein-space/clients/sphere-auth.mjs. Do not edit in place: change the canonical file and run npm run clients:sync there.
// Trust the sphere-auth gateway's X-Sphere-Auth header in a Node site.
//   import { identity, isGuest } from './sphere-auth.mjs';
//   const who = identity(req.headers['x-sphere-auth'], null, { expectHost: 'music.spherein.space' });
//   if (who && ADMIN_IDS.includes(who.sub)) { ...signed in... }
// expectHost (the site's own name, or a list of its names) is required: without it nobody is
// signed in. The request's Host header is never used to decide which site an assertion is
// for: whoever sends the request picks that header, so an assertion minted for another site
// could be replayed here under a matching Host. The second argument is kept only so that
// existing calls still read the same; it is ignored.
//
// The header: v2.<base64url(JSON payload)>.<base64url(Ed25519 signature over "v2." + payload)>,
// payload { sub, login, host, amr, iat, exp }. The gateway mints one per request, valid 60 s.
// The old v1 (HMAC with a shared key) is refused: the gateway no longer has that key.
//
// Guest links and People: a guest's assertion carries the owner's `sub` with "guest" in amr.
// They are turned away (null) unless the site asks for them: identity(token, null, { expectHost, guests: true }),
// and then the site must check isGuest(who) before anything a guest shouldn't do.
//
// The public key is %LOCALAPPDATA%\sphere-auth\signing.pub (SPHERE_AUTH_PUBLIC_KEY_FILE
// overrides); it is read again whenever the file's modification time or size changes. A read
// that fails or finds no key keeps the last good keys (retried after 5 s). No key file: always null.
// Clocks: an assertion is taken up to 30 s past its exp (CLOCK_SLACK), for drift between machines.
//
// The file may hold several PEM public keys (at most 8), one after the other: an assertion signed
// by any of them is accepted. That is how the gateway's signing key is replaced without a moment
// where sites refuse sign-ins: the new key is listed beside the old one first, the gateway then
// signs with the new one, and the old one is taken out last (scripts/rotate-key.mjs).
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export const HEADER = 'x-sphere-auth';

const keyFile = () => process.env.SPHERE_AUTH_PUBLIC_KEY_FILE || path.join(process.env.LOCALAPPDATA || '', 'sphere-auth', 'signing.pub');

const MAX_KEYS = 8;
const PEM = /-----BEGIN PUBLIC KEY-----[\s\S]*?-----END PUBLIC KEY-----/g;
// The Ed25519 keys in a PEM text, in order (anything else in it is skipped).
export function keysFromPem(text) {
  const out = [];
  for (const block of String(text || '').match(PEM) || []) {
    try {
      const k = crypto.createPublicKey(block);
      if (k.asymmetricKeyType === 'ed25519') out.push(k);
    } catch { /* not a key: skipped */ }
    if (out.length >= MAX_KEYS) break;
  }
  return out;
}

// A read that fails, comes up short of the file's size, or finds no key is never cached as the
// answer: the last good keys stay in use and the file is read again after KEY_RETRY_MS (or at once
// when its time or size changes). One EBUSY or a write caught half-way must not sign everyone out.
// Only a missing file drops the keys.
export const KEY_RETRY_MS = 5000;
const cache = new Map();
function publicKeys() {
  const f = keyFile(), t = Date.now();
  let st = null;
  try { st = fs.statSync(f); } catch (e) {
    if (e.code === 'ENOENT' || e.code === 'ENOTDIR') { cache.delete(f); return []; }
  }
  const stamp = st && `${st.mtimeMs}:${st.size}`;
  const c = cache.get(f);
  if (c && stamp === c.stamp && (c.ok || Math.abs(t - c.at) < KEY_RETRY_MS)) return c.k;
  let k = [];
  if (st) {
    try {
      const buf = fs.readFileSync(f);
      if (buf.length === st.size) k = keysFromPem(buf.toString('utf8'));
    } catch { /* unreadable this time */ }
  }
  if (k.length) cache.set(f, { stamp, ok: true, k });
  else cache.set(f, { stamp, ok: false, k: c?.k || [], at: t });
  return cache.get(f).k;
}

// Seconds an assertion is still taken past its exp, and may be issued ahead of this clock.
export const CLOCK_SLACK = 30;

const norm = (x) => String(x || '').split(':')[0].toLowerCase();

// True when a verified payload came from a guest link or a People member.
export const isGuest = (p) => Array.isArray(p?.amr) && p.amr.includes('guest');

// expectHost: the site's own hostname (or a list of them). The assertion must name one of
// those. `_host` (the request's Host header in old calls) is not consulted at all.
export function identity(token, _host, { guests = false, now = Date.now() / 1000, expectHost } = {}) {
  if (typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  const [v, body, sig] = parts;
  if (v !== 'v2' || !body || !sig) return null;
  const keys = publicKeys();
  if (!keys.length) return null;
  const signed = Buffer.from('v2.' + body), signature = Buffer.from(sig, 'base64url');
  let ok = false;
  for (const k of keys) {
    try { ok = crypto.verify(null, signed, k, signature); } catch { ok = false; }
    if (ok) break;
  }
  if (!ok) return null;
  let p; try { p = JSON.parse(Buffer.from(body, 'base64url').toString('utf8')); } catch { return null; }
  const allowed = [].concat(expectHost ?? []).map(norm);
  if (!allowed.length || allowed.includes('')) return null;   // no pinned name: nobody
  if (!p || typeof p !== 'object' || typeof p.host !== 'string' || !allowed.includes(norm(p.host))) return null;
  if (typeof p.exp !== 'number' || typeof p.iat !== 'number') return null;
  // The gateway mints them for 60 s: anything claiming to live much longer was not made by it.
  // CLOCK_SLACK on both sides: the gateway's clock (WSL) and the site's (Windows) drift apart.
  if (!(p.exp >= now - CLOCK_SLACK && p.iat <= now + CLOCK_SLACK && p.exp <= now + 120 && p.exp - p.iat <= 120)) return null;
  if (!Array.isArray(p.amr)) return null;
  if (!guests && isGuest(p)) return null;
  return p;
}

// ---------- api.<domain> opt-in (apiRoutes) ----------
// The API gateway calls a site as the key's owner with amr ["api"] (["api", "write"] for a write
// the key was allowed to make). A site that wants to answer some of those lists them:
//   const API_ROUTES = ['/api/stats', '/api/items', 'POST /api/items/*/skip'];
//   if (!amrAllows(who, { method: req.method, path: url.pathname, apiRoutes: API_ROUTES })) ...refuse...
// - A plain path is GET (and HEAD) only. A method in front ("POST /x") allows that method, and only
//   when amr also has "write".
// - "*" stands for exactly one path segment of letters, digits, "_" or "-" (1 to 128 of them), so
//   nothing like "..", "%2e" or "%2f" can stand in for it. Anything else must match exactly,
//   compared against the path the site routes on (no query string, no trailing-slash tidying).
// - Everything not listed still needs a security key: amr "hwk" and no "api". An API assertion
//   never counts as a security-key session, whatever else its amr says.
// With no apiRoutes this is the plain "signed in with a security key" check.
const API_SEGMENT = /^[A-Za-z0-9_-]{1,128}$/;
const amrOf = (p) => (p && Array.isArray(p.amr) ? p.amr : null);
export const isApi = (p) => !!amrOf(p)?.includes('api');
export function apiRouteMatches(entry, method, path) {
  const m = /^(?:([A-Za-z]+)\s+)?(\/\S*)$/.exec(String(entry || '').trim());
  if (!m) return false;
  const want = (m[1] || 'GET').toUpperCase(), have = String(method || '').toUpperCase();
  if (!(have === want || (want === 'GET' && have === 'HEAD'))) return false;
  const a = m[2].split('/'), b = String(path || '').split('?')[0].split('/');
  return a.length === b.length && a.every((s, i) => (s === '*' ? API_SEGMENT.test(b[i]) : s === b[i]));
}
export function amrAllows(p, { method = 'GET', path = '', apiRoutes = [] } = {}) {
  const amr = amrOf(p);
  if (!amr) return false;
  if (!amr.includes('api')) return amr.includes('hwk');
  const write = !['GET', 'HEAD'].includes(String(method || '').toUpperCase());
  if (write && !amr.includes('write')) return false;
  return [].concat(apiRoutes || []).some((e) => apiRouteMatches(e, method, path));
}
