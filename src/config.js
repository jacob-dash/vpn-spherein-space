// Settings, secrets and the two generated configs (sing-box.json, torrc).
//
// Everything secret lives in %LOCALAPPDATA%\sphere-vpn\state.json, never in the repo:
// the WARP WireGuard key, the per-profile VLESS UUIDs, the secret websocket path and
// the sing-box controller secret.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { writeAtomic } from './sphere-kit.mjs';

export const DATA = path.join(process.env.LOCALAPPDATA || '.', 'sphere-vpn');
export const BIN = path.join(DATA, 'bin');
export const PORTS = {
  ui: 8850,        // this server (the gateway sends vpn.spherein.space here)
  vless: 8851,     // sing-box VLESS-over-websocket inbound; reached only through this server
  local: 2080,     // SOCKS5 + HTTP proxy for this PC, follows the chosen default exit
  warp: 2081,      // SOCKS5, always WARP (Tor's own upstream, and the WARP test)
  tor: 2082,       // SOCKS5, always Tor (via sing-box, so it shows in the traffic counters)
  direct: 2083,    // SOCKS5, always this PC's own connection (the baseline in the tests)
  torSocks: 9052,  // tor.exe's own SOCKS port
  torControl: 9053,
  api: 9095,       // sing-box clash API (loopback, secret)
};
export const HOST = 'vpn.spherein.space';
export const EXITS = ['warp', 'tor', 'direct'];
export const PROFILES = [
  { name: 'auto', label: 'Default exit', note: 'Follows the default chosen on this page' },
  { name: 'warp', label: 'Cloudflare WARP', note: 'Fast, Cloudflare network, hides you from your network' },
  { name: 'tor', label: 'Tor (over WARP)', note: 'Anonymous, slower; sites see a Tor exit' },
];

const STATE = path.join(DATA, 'state.json');
const rand = (n) => crypto.randomBytes(n).toString('base64url');
export const newWsPath = () => `/t/${rand(18)}`;

// A state.json that exists but can't be read or parsed is an error, never "no state": starting
// fresh would replace the WARP key, every UUID and the websocket path and lock every device out.
export function loadState() {
  let s = {};
  let text = null;
  for (let i = 0; ; i++) {
    try { text = fs.readFileSync(STATE, 'utf8'); break; } catch (e) {
      if (e.code === 'ENOENT') break;
      if (i >= 10) throw new Error(`cannot read ${STATE}: ${e.message}`);
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 500);   // held by a scanner for a moment
    }
  }
  if (text != null) {
    try { s = JSON.parse(text.replace(/^\uFEFF/, '')); } catch (e) { throw new Error(`${STATE} is not valid JSON: ${e.message}`); }
    if (!s || typeof s !== 'object' || Array.isArray(s)) throw new Error(`${STATE} is not a JSON object`);
  }
  if (s.warp) delete s.warp.token;   // never used; it only widened what a leaked state.json gives away
  s.wsPath ||= newWsPath();
  s.apiSecret ||= rand(24);
  s.users ||= {};
  for (const p of PROFILES) s.users[p.name] ||= crypto.randomUUID();
  s.exit = EXITS.includes(s.exit) ? s.exit : 'warp';
  s.torOverWarp ??= true;
  return s;
}

// The gateway lets the websocket path through without a portal session. It reads the
// path from this file (its site entry's `openFile`), so the path never sits in its repo.
export const GATEWAY_OPEN = path.join(DATA, 'gateway-open.json');

export function saveState(s) {
  fs.mkdirSync(DATA, { recursive: true });
  writeAtomic(STATE, JSON.stringify(s, null, 2));
  writeAtomic(GATEWAY_OPEN, JSON.stringify({ open: [s.wsPath] }) + '\n');
}

export function vlessLink(s, profile) {
  const q = new URLSearchParams({ encryption: 'none', security: 'tls', sni: HOST, fp: 'chrome', alpn: 'http/1.1',
    type: 'ws', host: HOST, path: `${s.wsPath}?ed=2048` });
  return `vless://${s.users[profile.name]}@${HOST}:443?${q}#${encodeURIComponent(`Spherein · ${profile.label}`)}`;
}

// Addresses a remote device must never reach: private, loopback, link-local, CGNAT,
// "this network", multicast and broadcast. ::ffff:0:0/96 (IPv4-mapped IPv6, e.g.
// ::ffff:127.0.0.1) is refused whole: an IPv4 range never matches its mapped form, and
// whether ip_is_private unmaps first is not something to rely on.
const LOCAL_ONLY = [
  { inbound: ['remote'], ip_is_private: true, action: 'reject' },
  { inbound: ['remote'], ip_cidr: ['0.0.0.0/8', '100.64.0.0/10', '169.254.0.0/16', '224.0.0.0/3', '::/128', '::1/128', '::ffff:0:0/96',
    'fe80::/10', 'fc00::/7', 'ff00::/8'],
    action: 'reject' },
];

// The outbound for remote UDP on the Default-exit profile, given the default exit.
export const udpExit = (exit) => (exit === 'tor' ? 'tor' : 'warp');

// How private an exit is; a switch to a more private default closes connections on less private ones.
export const privacyRank = (e) => ({ tor: 2, warp: 1 })[e] || 0;

// Selector changes for a new default exit, in order: [selector, new, old]. Moving to Tor sets UDP
// first, moving away sets TCP first, so remote UDP is never less private than TCP in between.
export function exitPlan(exit, oldExit, oldUdp) {
  const tcp = ['exit', exit, oldExit], udp = ['udp-exit', udpExit(exit), oldUdp];
  return (exit === 'tor' ? [udp, tcp] : [tcp, udp]).filter(([, n, o]) => n !== o);
}

export const linksId = (s) => crypto.createHash('sha256').update(PROFILES.map((p) => vlessLink(s, p)).join('\n')).digest('hex').slice(0, 12);

export function singBoxConfig(s) {
  const w = s.warp;
  const [host, port] = (w.endpoint || 'engage.cloudflareclient.com:2408').split(':');
  return {
    log: { level: 'warn', timestamp: true, output: path.join(DATA, 'sing-box.log') },
    dns: {
      // Lookups for WARP and Direct traffic go over DNS-over-HTTPS through WARP, so
      // the home network never sees them. Tor traffic is never resolved here: the
      // hostname goes to Tor as-is and the exit resolves it.
      servers: [
        { type: 'https', tag: 'doh', server: '1.1.1.1', detour: 'warp' },
        { type: 'local', tag: 'boot' },
      ],
      final: 'doh',
      strategy: 'prefer_ipv4',
    },
    endpoints: [{
      type: 'wireguard', tag: 'warp', system: false, mtu: 1280,
      address: [`${w.v4}/32`, `${w.v6}/128`],
      private_key: w.private_key,
      peers: [{ address: host, port: Number(port) || 2408, public_key: w.peer_public_key,
        allowed_ips: ['0.0.0.0/0', '::/0'], reserved: w.reserved, persistent_keepalive_interval: 25 }],
      domain_resolver: 'boot',
    }],
    inbounds: [
      { type: 'vless', tag: 'remote', listen: '127.0.0.1', listen_port: PORTS.vless,
        users: PROFILES.map((p) => ({ name: p.name, uuid: s.users[p.name] })),
        transport: { type: 'ws', path: s.wsPath, max_early_data: 2048, early_data_header_name: 'Sec-WebSocket-Protocol' } },
      { type: 'mixed', tag: 'local', listen: '127.0.0.1', listen_port: PORTS.local },
      { type: 'socks', tag: 'local-warp', listen: '127.0.0.1', listen_port: PORTS.warp },
      { type: 'socks', tag: 'local-tor', listen: '127.0.0.1', listen_port: PORTS.tor },
      { type: 'socks', tag: 'local-direct', listen: '127.0.0.1', listen_port: PORTS.direct },
    ],
    outbounds: [
      { type: 'socks', tag: 'tor', server: '127.0.0.1', server_port: PORTS.torSocks, version: '5' },
      { type: 'direct', tag: 'direct' },
      { type: 'selector', tag: 'exit', outbounds: EXITS, default: s.exit, interrupt_exist_connections: false },
      // UDP from remote devices on the Default-exit profile. Never Direct (see the route
      // rules); the server switches it to 'tor' while Tor is the default, and Tor can't
      // carry UDP, so those datagrams fail instead of leaving another way.
      { type: 'selector', tag: 'udp-exit', outbounds: ['warp', 'tor'], default: udpExit(s.exit), interrupt_exist_connections: false },
    ],
    route: {
      rules: [
        { action: 'sniff' },
        { protocol: 'dns', action: 'hijack-dns' },
        // Nothing that comes in over the tunnel may reach this PC or the home network.
        // Literal addresses are checked first; then the Tor profile leaves with its
        // hostname unresolved (the Tor exit resolves it and refuses private ranges);
        // everything else is resolved here and checked again, so a public name that
        // points at 127.0.0.1 or 192.168.x.x can't get through.
        ...LOCAL_ONLY,
        // The proxies for this PC (2080-2083) have no password; they never carry a connection
        // back to this PC's own loopback, so a request can't loop through sing-box into itself.
        { inbound: ['local', 'local-warp', 'local-tor', 'local-direct'], ip_cidr: ['127.0.0.0/8', '::1/128', '::ffff:127.0.0.0/104', '0.0.0.0/32', '::/128'],
          domain: ['localhost'], domain_suffix: ['.localhost'], action: 'reject' },
        // Names are resolved (DoH through WARP) and the address checked again, so a public name that
        // points at 127.0.0.1 can't get through Direct. Tor-only keeps names for the Tor exit.
        { inbound: ['local', 'local-warp', 'local-direct'], action: 'resolve' },
        { inbound: ['local', 'local-warp', 'local-direct'], ip_cidr: ['127.0.0.0/8', '::1/128', '::ffff:127.0.0.0/104', '0.0.0.0/32', '::/128'], action: 'reject' },
        // sing-box routes a UDP association on its first packet only; later datagrams in
        // the same association may name any address. Through Direct that would let a
        // device reach 127.0.0.1 or the LAN, so remote UDP never takes Direct: it goes
        // through WARP (where private addresses lead nowhere), and the Tor profile,
        // which can't carry UDP, has it refused rather than sent around Tor.
        { inbound: ['remote'], network: 'udp', auth_user: ['tor'], action: 'reject' },
        { auth_user: ['tor'], outbound: 'tor' },
        { inbound: ['remote'], action: 'resolve' },
        ...LOCAL_ONLY,
        { inbound: ['remote'], network: 'udp', auth_user: ['auto'], outbound: 'udp-exit' },
        { inbound: ['remote'], network: 'udp', outbound: 'warp' },
        { inbound: ['local-warp'], outbound: 'warp' },
        { inbound: ['local-tor'], outbound: 'tor' },
        { inbound: ['local-direct'], outbound: 'direct' },
        { auth_user: ['warp'], outbound: 'warp' },
      ],
      final: 'exit',
      default_domain_resolver: 'doh',
    },
    experimental: {
      clash_api: { external_controller: `127.0.0.1:${PORTS.api}`, secret: s.apiSecret },
      cache_file: { enabled: true, path: path.join(DATA, 'cache.db'), store_fakeip: false },
    },
  };
}

export function torrc(s) {
  const lines = [
    `SocksPort 127.0.0.1:${PORTS.torSocks}`,
    `ControlPort 127.0.0.1:${PORTS.torControl}`,
    'CookieAuthentication 1',
    `DataDirectory ${path.join(DATA, 'tor-data')}`,
    `GeoIPFile ${path.join(BIN, 'tor-data', 'geoip')}`,
    `GeoIPv6File ${path.join(BIN, 'tor-data', 'geoip6')}`,
    'ClientOnly 1',
    'AvoidDiskWrites 1',
    'Log notice file ' + path.join(DATA, 'tor.log'),
    'Log notice stdout',
  ];
  // Tor reaches its guard through WARP: the home network sees only Cloudflare, and the
  // guard sees a Cloudflare address instead of the home one.
  if (s.torOverWarp) lines.push(`Socks5Proxy 127.0.0.1:${PORTS.warp}`);
  return lines.join('\n') + '\n';
}
