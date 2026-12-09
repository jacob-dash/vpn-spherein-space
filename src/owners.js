// The owner allowlist (rust/src/owners.rs does the same). The gateway's assertion says *who*
// signed in; this says whether that account is the owner.
//
// Where the ids come from, first match wins:
//   1. SPHERE_OWNER_IDS: GitHub user ids, separated by commas or spaces.
//   2. `allowedGithubIds` in the gateway's sphere.config.json: SPHERE_AUTH_DIR\sphere.config.json,
//      else auth-spherein-space\sphere.config.json next to a folder above this repo. Re-read when
//      the file changes.
// Nothing readable means nobody gets in (logged once): never "everyone".
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const parseList = (s) => String(s).split(/[\s,]+/).filter((x) => /^\d+$/.test(x));

export function fromConfig(raw) {
  try {
    const ids = JSON.parse(String(raw).replace(/^﻿/, '')).allowedGithubIds;
    if (!Array.isArray(ids)) return [];
    return ids.map((x) => (Number.isSafeInteger(x) && x >= 0 ? String(x) : typeof x === 'string' && /^\d+$/.test(x) ? x : null))
      .filter(Boolean);
  } catch { return []; }
}

export function configFile() {
  if (process.env.SPHERE_AUTH_DIR) return path.join(process.env.SPHERE_AUTH_DIR, 'sphere.config.json');
  let dir = path.dirname(fileURLToPath(import.meta.url));
  for (;;) {
    const parent = path.dirname(dir);
    if (parent === dir) return null;
    dir = parent;
    const f = path.join(dir, 'auth-spherein-space', 'sphere.config.json');
    if (fs.existsSync(f)) return f;
  }
}

let cache = { file: null, mtime: null, ids: [] };
let warned = false;

export function allowedIds() {
  if (process.env.SPHERE_OWNER_IDS !== undefined) return parseList(process.env.SPHERE_OWNER_IDS);
  let ids = [];
  const f = configFile();
  if (f) {
    let mtime = null;
    try { mtime = fs.statSync(f).mtimeMs; } catch {}
    if (cache.file === f && cache.mtime === mtime && mtime != null) ids = cache.ids;
    else {
      try { ids = fromConfig(fs.readFileSync(f, 'utf8')); } catch { ids = []; }
      cache = { file: f, mtime, ids };
    }
  }
  if (!ids.length && !warned) {
    warned = true;
    console.log(new Date().toISOString(), "no owner ids (SPHERE_OWNER_IDS or the gateway's sphere.config.json allowedGithubIds): every signed-in request is refused");
  } else if (ids.length) warned = false;
  return ids;
}

export const subIn = (p, ids) => {
  const sub = typeof p?.sub === 'string' ? p.sub : Number.isFinite(p?.sub) ? String(p.sub) : '';
  return sub !== '' && ids.includes(sub);
};

export const isOwner = (p) => subIn(p, allowedIds());
