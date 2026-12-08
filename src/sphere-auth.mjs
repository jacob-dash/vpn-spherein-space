// Copied from the sphere-auth gateway's clients/sphere-auth.mjs (its verifier).
// Trust the sphere-auth gateway's X-Sphere-Auth header in a Node site.
//   import { identity } from './sphere-auth.mjs';
//   const who = identity(req.headers['x-sphere-auth'], req.headers.host);
//   if (who && ADMIN_IDS.includes(who.sub)) { ...signed in... }
// Better, pin the site's own name instead of trusting the Host header:
//   identity(req.headers['x-sphere-auth'], null, { expectHost: 'music.spherein.space' })
//
// Guest links: a guest's assertion carries the owner's `sub` with amr ["guest"]. They are
// turned away (null) unless the site asks for them: identity(token, host, { guests: true }),
// and then the site must check `who.amr.includes('guest')` before anything a guest
// shouldn't do (settings, admin).
//
// v2 (Ed25519): the public key %LOCALAPPDATA%\sphere-auth\signing.pub (SPHERE_AUTH_PUBLIC_KEY_FILE
// overrides), read on every call because it changes whenever the gateway restarts.
// v1 (HMAC): %LOCALAPPDATA%\sphere-auth\shared.key (SPHERE_AUTH_KEY_FILE overrides).
// Set `"assertion": "v2"` for the site in the gateway's config once it runs this version.
// No key file: always null.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const dataFile = (name) => path.join(process.env.LOCALAPPDATA || '', 'sphere-auth', name);

function sharedKey() {
  try { return Buffer.from(fs.readFileSync(process.env.SPHERE_AUTH_KEY_FILE || dataFile('shared.key'), 'utf8').trim(), 'hex'); } catch { return null; }
}
function publicKey() {
  try { return crypto.createPublicKey(fs.readFileSync(process.env.SPHERE_AUTH_PUBLIC_KEY_FILE || dataFile('signing.pub'), 'utf8')); } catch { return null; }
}

function checked(v, body, sig) {
  if (v === 'v1') {
    const k = sharedKey();
    if (!k?.length) return false;
    const want = crypto.createHmac('sha256', k).update('v1.' + body).digest();
    const got = Buffer.from(sig, 'base64url');
    return got.length === want.length && crypto.timingSafeEqual(got, want);
  }
  if (v === 'v2') {
    const k = publicKey();
    if (!k) return false;
    try { return crypto.verify(null, Buffer.from('v2.' + body), k, Buffer.from(sig, 'base64url')); } catch { return false; }
  }
  return false;
}

// expectHost: the site's own hostname (or a list of them). When given, the assertion must
// name one of those, and the request's Host header (`host`) is not consulted at all, so a
// token minted for another site can never be replayed here by sending a matching Host.
// Without it the Host header is trusted, as before.
export function identity(token, host, { guests = false, now = Date.now() / 1000, expectHost } = {}) {
  if (typeof token !== 'string') return null;
  const [v, body, sig] = token.split('.');
  if (!body || !sig || !checked(v, body, sig)) return null;
  let p; try { p = JSON.parse(Buffer.from(body, 'base64url').toString('utf8')); } catch { return null; }
  const norm = (x) => String(x || '').split(':')[0].toLowerCase();
  const allowed = expectHost ? [].concat(expectHost).map(norm) : [norm(host)];
  if (!p || typeof p.host !== 'string' || !p.host || !allowed.includes(p.host) || !(p.exp >= now) || p.iat > now + 30
      // The gateway mints them for 60 s: anything claiming to live much longer was not made by it.
      || !(p.exp <= now + 120) || !(p.exp - p.iat <= 120)) return null;
  if (!guests && (!Array.isArray(p.amr) || p.amr.includes('guest'))) return null;
  return p;
}
