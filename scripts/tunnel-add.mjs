// Publishes vpn.spherein.space on the existing Cloudflare tunnel, touching nothing else.
//
//   node scripts/tunnel-add.mjs add      back up the ingress, add one rule (vpn -> gateway) before the
//                                        catch-all, create the DNS CNAME if the name is free, probe every
//                                        other hostname before and after, restore the backup if any got worse
//   node scripts/tunnel-add.mjs remove   take the rule and the DNS record (only if this script made it) out again
//
// Credentials, from environment variables:
//   CLOUDFLARE_API_TOKEN, CLOUDFLARE_ACCOUNT_ID, CLOUDFLARE_ZONE_ID, CLOUDFLARE_TUNNEL_ID
// or from a JSON file named by CLOUDFLARE_CONFIG with the same keys in lower case
// (cloudflare_account_id, ...; cloudflare_key_file may name a file holding the token).
import fs from 'node:fs';
import path from 'node:path';

const HOST = 'vpn.spherein.space';
const GATEWAY = 'http://127.0.0.1:8700';
const COMMENT = 'sphere-vpn (Cloudflare Tunnel, via sphere-auth)';
const DATA = path.join(process.env.LOCALAPPDATA || '.', 'sphere-vpn');
const FILE = process.env.CLOUDFLARE_CONFIG;
const cfg = FILE && fs.existsSync(FILE) ? JSON.parse(fs.readFileSync(FILE, 'utf8').replace(/^﻿/, '')) : {};
const pick = (k) => process.env[k.toUpperCase()] || cfg[k];
const token = pick('cloudflare_api_token')
  || (cfg.cloudflare_key_file && fs.readFileSync(cfg.cloudflare_key_file, 'utf8').replace(/^﻿/, '').trim());
const ACC = pick('cloudflare_account_id'), ZONE = pick('cloudflare_zone_id'), TUN = pick('cloudflare_tunnel_id');
if (!token || !ACC || !ZONE || !TUN) {
  console.error('Set CLOUDFLARE_API_TOKEN, CLOUDFLARE_ACCOUNT_ID, CLOUDFLARE_ZONE_ID and CLOUDFLARE_TUNNEL_ID (or CLOUDFLARE_CONFIG).');
  process.exit(2);
}
const CONFIG_PATH = `/accounts/${ACC}/cfd_tunnel/${TUN}/configurations`;

async function cf(method, p, body) {
  const r = await fetch('https://api.cloudflare.com/client/v4' + p, { method,
    headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' }, body: body && JSON.stringify(body) });
  const j = await r.json();
  if (!j.success) throw new Error(`${method} ${p}: ${JSON.stringify(j.errors)}`);
  return j.result;
}
const getConfig = async () => (await cf('GET', CONFIG_PATH)).config || {};
const putConfig = (config) => cf('PUT', CONFIG_PATH, { config });
async function probe(host) {
  try { return (await fetch(`https://${host}/`, { redirect: 'manual', signal: AbortSignal.timeout(15000) })).status; } catch (e) { return e.cause?.code || e.name; }
}
const probeAll = async (hosts) => Object.fromEntries(await Promise.all(hosts.map(async (h) => [h, await probe(h)])));
const bad = (c) => typeof c !== 'number' || c >= 500;

async function add() {
  const c = await getConfig();
  const ingress = c.ingress || [];
  const existing = ingress.find((r) => r.hostname === HOST);
  if (existing && existing.service === GATEWAY) console.log(`${HOST} is already on the tunnel -> ${GATEWAY}`);
  else if (existing) throw new Error(`${HOST} is on the tunnel already but points at ${existing.service}; left alone.`);

  // DNS first: if the name is taken by something else, stop before touching the ingress.
  const target = `${TUN}.cfargotunnel.com`;
  const recs = await cf('GET', `/zones/${ZONE}/dns_records?name=${HOST}`);
  if (recs.length && !recs.some((r) => r.type === 'CNAME' && r.content === target)) {
    throw new Error(`${HOST} already has a DNS record that is not this tunnel; nothing changed.`);
  }

  if (!existing) {
    fs.mkdirSync(DATA, { recursive: true });
    const backup = path.join(DATA, `ingress-backup-${Date.now()}.json`);
    fs.writeFileSync(backup, JSON.stringify(c, null, 2));
    console.log(`Backed up the ingress to ${backup}`);
    const others = ingress.filter((r) => r.hostname).map((r) => r.hostname);
    const before = await probeAll(others);
    const catchAll = ingress.findIndex((r) => !r.hostname);
    const next = [...ingress];
    next.splice(catchAll < 0 ? next.length : catchAll, 0, { hostname: HOST, service: GATEWAY, originRequest: {} });
    if (catchAll < 0) next.push({ service: 'http_status:404' });
    await putConfig({ ...c, ingress: next });
    console.log(`Added ${HOST} -> ${GATEWAY}`);
    await new Promise((r) => setTimeout(r, 5000));
    const after = await probeAll(others);
    // A single failed lookup or timeout is usually the local resolver, not the tunnel:
    // ask again before calling a hostname worse.
    for (let i = 0; i < 3; i++) {
      const suspects = others.filter((h) => bad(after[h]) && !bad(before[h]));
      if (!suspects.length) break;
      await new Promise((r) => setTimeout(r, 3000));
      Object.assign(after, await probeAll(suspects));
    }
    let worse = false;
    for (const h of others) {
      const broke = bad(after[h]) && !bad(before[h]);
      worse ||= broke;
      console.log(`${h.padEnd(28)} before ${String(before[h]).padEnd(14)} after ${after[h]}${broke ? '   <-- worse' : ''}`);
    }
    if (worse) {
      await putConfig(c);
      throw new Error('Another hostname got worse: the ingress was put back exactly as it was.');
    }
  }
  if (!recs.length) {
    await cf('POST', `/zones/${ZONE}/dns_records`, { type: 'CNAME', name: HOST, content: target, proxied: true, comment: COMMENT });
    console.log(`Created DNS ${HOST} -> ${target} (proxied)`);
  }
  await new Promise((r) => setTimeout(r, 4000));
  console.log(`${HOST} answers ${await probe(HOST)}`);
}

async function remove() {
  const c = await getConfig();
  const ingress = (c.ingress || []).filter((r) => r.hostname !== HOST);
  if (ingress.length !== (c.ingress || []).length) { await putConfig({ ...c, ingress }); console.log(`Removed ${HOST} from the tunnel`); }
  for (const r of await cf('GET', `/zones/${ZONE}/dns_records?name=${HOST}`)) {
    if (r.comment === COMMENT) { await cf('DELETE', `/zones/${ZONE}/dns_records/${r.id}`); console.log(`Deleted DNS record ${r.id}`); }
  }
}

const run = { add, remove }[process.argv[2]];
if (!run) { console.log('usage: node scripts/tunnel-add.mjs add|remove'); process.exit(2); }
run().catch((e) => { console.error(e.message); process.exit(1); });
