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
// overrides); the gateway writes a new one on every start, so it is read again whenever the
// file's modification time changes. No key file: always null.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export const HEADER = 'x-sphere-auth';

const keyFile = () => process.env.SPHERE_AUTH_PUBLIC_KEY_FILE || path.join(process.env.LOCALAPPDATA || '', 'sphere-auth', 'signing.pub');

const cache = new Map();
function publicKey() {
  const f = keyFile();
  let m;
  try { m = fs.statSync(f).mtimeMs; } catch { return null; }
  const c = cache.get(f);
  if (c && c.m === m) return c.k;
  let k = null;
  try { k = crypto.createPublicKey(fs.readFileSync(f, 'utf8')); } catch { k = null; }
  cache.set(f, { m, k });
  return k;
}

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
  const k = publicKey();
  if (!k) return null;
  let ok = false;
  try { ok = crypto.verify(null, Buffer.from('v2.' + body), k, Buffer.from(sig, 'base64url')); } catch { return null; }
  if (!ok) return null;
  let p; try { p = JSON.parse(Buffer.from(body, 'base64url').toString('utf8')); } catch { return null; }
  const allowed = [].concat(expectHost ?? []).map(norm);
  if (!allowed.length || allowed.includes('')) return null;   // no pinned name: nobody
  if (!p || typeof p !== 'object' || typeof p.host !== 'string' || !allowed.includes(norm(p.host))) return null;
  if (typeof p.exp !== 'number' || typeof p.iat !== 'number') return null;
  // The gateway mints them for 60 s: anything claiming to live much longer was not made by it.
  if (!(p.exp >= now && p.iat <= now + 30 && p.exp <= now + 120 && p.exp - p.iat <= 120)) return null;
  if (!Array.isArray(p.amr)) return null;
  if (!guests && isGuest(p)) return null;
  return p;
}
