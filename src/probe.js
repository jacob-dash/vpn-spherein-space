// Quality checks for each exit, run through that exit's own loopback SOCKS port with
// Windows' curl.exe:
//   identity   https://www.cloudflare.com/cdn-cgi/trace  -> exit IP, country, warp=on/off
//   tor        https://check.torproject.org/api/ip       -> IsTor (Tor exit only)
//   latency    median total time of three small HTTPS requests
//   speed      a timed download from speed.cloudflare.com (5 MB, 1 MB through Tor)
// The remote check goes the whole way a phone does: a throwaway sing-box client dials
// vpn.spherein.space:443 (Cloudflare, the tunnel, the gateway, this server) with the
// Default-exit profile and asks for the trace page through it.
import { execFile, spawn } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { BIN, DATA, HOST, PORTS } from './config.js';
import { writeAtomic } from './sphere-kit.mjs';

const CURL = path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'curl.exe');
const TRACE = 'https://www.cloudflare.com/cdn-cgi/trace';
const SOCKS = { warp: PORTS.warp, tor: PORTS.tor, direct: PORTS.direct };
// Mbps / ms that count as good for each kind of exit (Tor is slow by design).
export const GOOD = { warp: { mbps: 20, ms: 800 }, tor: { mbps: 1.5, ms: 3000 }, direct: { mbps: 20, ms: 800 } };

function curl(args, timeoutSec) {
  return new Promise((resolve) => {
    execFile(CURL, ['-sS', '--max-time', String(timeoutSec), ...args], { windowsHide: true, maxBuffer: 1 << 20, timeout: (timeoutSec + 5) * 1000 },
      (err, stdout, stderr) => resolve({ ok: !err, out: String(stdout), err: err ? (String(stderr).trim().split('\n').pop() || err.message).slice(0, 160) : '' }));
  });
}
const via = (port) => ['--socks5-hostname', `127.0.0.1:${port}`];
const parseTrace = (t) => Object.fromEntries(t.split('\n').map((l) => l.split('=')).filter((p) => p.length === 2));
const median = (a) => { const s = [...a].sort((x, y) => x - y); return s.length ? s[Math.floor(s.length / 2)] : null; };

async function identity(port, timeout) {
  const r = await curl([...via(port), TRACE], timeout);
  if (!r.ok) return { error: r.err };
  const t = parseTrace(r.out);
  return t.ip ? { ip: t.ip, country: t.loc, colo: t.colo, warp: t.warp } : { error: 'no trace answer' };
}

export async function testExit(exit) {
  const port = SOCKS[exit];
  const slow = exit === 'tor';
  const started = new Date().toISOString();
  const id = await identity(port, slow ? 45 : 20);
  if (id.error) return { exit, ok: false, started, error: id.error };
  const result = { exit, ok: true, started, ...id };
  if (exit === 'tor') {
    const r = await curl([...via(port), 'https://check.torproject.org/api/ip'], 45);
    try { result.isTor = JSON.parse(r.out).IsTor === true; } catch { result.isTor = false; }
  }
  const times = [];
  for (let i = 0; i < 3; i++) {
    const r = await curl([...via(port), '-o', 'NUL', '-w', '%{time_total}', TRACE], slow ? 30 : 15);
    if (r.ok) times.push(Number(r.out) * 1000);
  }
  result.latencyMs = times.length ? Math.round(median(times)) : null;
  // Small payloads: this runs every 30 minutes on every exit (about 0.5 GB a day in all,
  // down from 2.6 GB with 25 MB / 5 MB). Enough to tell good from poor on a home line.
  const bytes = slow ? 1_000_000 : 5_000_000;
  const d = await curl([...via(port), '-o', 'NUL', '-w', '%{speed_download} %{size_download}', `https://speed.cloudflare.com/__down?bytes=${bytes}`], slow ? 40 : 25);
  const [bps, size] = d.out.trim().split(' ').map(Number);
  // A download cut off by --max-time still tells us the speed it reached.
  result.mbps = size > 200_000 ? Math.round((bps * 8 / 1e6) * 10) / 10 : null;
  if (!d.ok && result.mbps == null) result.speedError = d.err;
  const g = GOOD[exit];
  result.grade = !result.ok ? 'down'
    : (exit === 'warp' && id.warp !== 'on') || (exit === 'tor' && !result.isTor) ? 'degraded'
      : result.mbps != null && result.mbps >= g.mbps && result.latencyMs != null && result.latencyMs <= g.ms ? 'good'
        : result.mbps != null ? 'fair' : 'degraded';
  return result;
}

const freePort = () => new Promise((resolve, reject) => {
  const s = net.createServer().listen(0, '127.0.0.1', () => { const { port } = s.address(); s.close(() => resolve(port)); }).on('error', reject);
});

const listening = (port) => new Promise((resolve) => {
  const s = net.connect(port, '127.0.0.1', () => { s.destroy(); resolve(true); });
  s.on('error', () => resolve(false));
});

export async function testRemote(state) {
  const started = new Date().toISOString();
  const port = await freePort();
  const cfgPath = path.join(DATA, 'remote-test.json');
  writeAtomic(cfgPath, JSON.stringify({
    log: { level: 'error' },
    inbounds: [{ type: 'socks', listen: '127.0.0.1', listen_port: port }],
    outbounds: [{ type: 'vless', server: HOST, server_port: 443, uuid: state.users.auto,
      tls: { enabled: true, server_name: HOST, alpn: ['http/1.1'], utls: { enabled: true, fingerprint: 'chrome' } },
      transport: { type: 'ws', path: state.wsPath, headers: { Host: HOST }, max_early_data: 2048, early_data_header_name: 'Sec-WebSocket-Protocol' } }],
  }));
  const child = spawn(path.join(BIN, 'sing-box.exe'), ['run', '-c', cfgPath], { windowsHide: true, stdio: 'ignore' });
  try {
    // Wait until the throwaway client listens (a fixed 1.5 s was sometimes too short).
    for (const until = Date.now() + 10_000; Date.now() < until && !(await listening(port));) await new Promise((r) => setTimeout(r, 250));
    const t0 = Date.now();
    const id = await identity(port, 25);
    if (id.error) return { exit: 'remote', ok: false, started, error: id.error };
    return { exit: 'remote', ok: true, started, ...id, latencyMs: Date.now() - t0, grade: 'good' };
  } finally {
    child.kill();
    fs.rmSync(cfgPath, { force: true });
  }
}
