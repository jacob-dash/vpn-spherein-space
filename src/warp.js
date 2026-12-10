// Anonymous Cloudflare WARP registration: no account, no login. The same call the
// WARP app makes on first launch (and wgcf/warp-plus repeat): send a fresh X25519
// public key, get back the WireGuard peer, our tunnel addresses and the 3-byte
// "reserved" client id. The private key never leaves this PC.
import crypto from 'node:crypto';

const API = 'https://api.cloudflareclient.com/v0a2158';
const HEADERS = { 'user-agent': 'okhttp/3.12.1', 'cf-client-version': 'a-6.30-2158', 'content-type': 'application/json; charset=UTF-8' };
const b64 = (u) => Buffer.from(u, 'base64url').toString('base64');

export async function register() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('x25519');
  const pub = b64(publicKey.export({ format: 'jwk' }).x);
  const priv = b64(privateKey.export({ format: 'jwk' }).d);
  const r = await fetch(`${API}/reg`, { method: 'POST', headers: HEADERS, signal: AbortSignal.timeout(20000),
    body: JSON.stringify({ key: pub, install_id: '', fcm_token: '', tos: new Date().toISOString(), model: 'PC', serial_number: '', locale: 'en_US' }) });
  if (!r.ok) throw new Error(`WARP registration answered HTTP ${r.status}`);
  const j = await r.json();
  const c = j.config || j.result?.config;
  if (!c?.peers?.[0]?.public_key) throw new Error('WARP registration returned no peer');
  const reserved = [...Buffer.from(c.client_id || '', 'base64')].slice(0, 3);
  return {
    id: j.id, private_key: priv,   // the account token is not kept: nothing uses it peer_public_key: c.peers[0].public_key,
    endpoint: c.peers[0].endpoint?.host || 'engage.cloudflareclient.com:2408',
    v4: c.interface?.addresses?.v4, v6: c.interface?.addresses?.v6, reserved, registered: new Date().toISOString(),
  };
}
