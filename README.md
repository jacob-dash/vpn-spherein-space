<img src="assets/icon.svg" width="64" height="64" alt="">

# vpn.spherein.space

A private VPN/proxy for your devices with free, account-free exits, run from this PC
and reached from anywhere through the existing Cloudflare tunnel. No ports are opened
on the router.

```
phone/PC (Hiddify, v2rayN…) ─TLS─► Cloudflare ─► cloudflared ─► sphere-auth :8700 ─► sphere-vpn :8850
                                                                  │ enforce            ├ <secret ws path> ─► sing-box VLESS :8851 ─┬► WARP (WireGuard)
                                                                  │ (only the ws path  │                                          ├► Tor ─► (through WARP) ─► Tor network
                                                                  │  passes unsigned)  └ control page + /api (X-Sphere-Auth)      └► direct
```

## Exits

| Exit | What it is | Login? |
| --- | --- | --- |
| **Cloudflare WARP** | WireGuard to Cloudflare's network, anonymous device registration (same call the WARP app makes on first launch). Fast; hides traffic from your network/ISP. Sites see a Cloudflare IP. | none |
| **Tor** | Tor Expert Bundle, its guard connection made **through WARP**, so your ISP only sees Cloudflare and the guard never sees your home IP. Hostnames are resolved by the Tor exit (no DNS leak). | none |
| **Direct** | Your own connection; the test baseline. | — |

DNS for WARP/Direct traffic goes over DNS-over-HTTPS to 1.1.1.1 *through WARP*. Remote
clients can't reach this PC or the home LAN: private, loopback, link-local and CGNAT
addresses are rejected, both as typed and after resolving a hostname (so a public name
pointing at `127.0.0.1` doesn't get through). The *Tor* profile hands hostnames to Tor
unresolved; the *Default exit* profile resolves them first (over DoH through WARP), even
while Tor is the default.

UDP from remote devices never uses the Direct exit. sing-box picks a UDP association's
route from its first packet, and later packets in the same association can name any
address, so through Direct a device could reach this PC or the LAN. Remote UDP goes
through WARP instead (on the *Default exit* profile it is sent to Tor, and so fails,
while Tor is the default), and the *Tor* profile refuses UDP outright, since Tor can't
carry it.

## Security model

- The control page and `/api` only answer requests the gateway signed for a signed-in
  owner (`X-Sphere-Auth`). Guest links are refused, and the `Host` header is never trusted,
  so nothing local can skip the sign-in by talking to `127.0.0.1:8850` directly.
- **Replace links** needs a session made with the security key. It issues new UUIDs *and*
  a new websocket path.
- The websocket path lives only in `%LOCALAPPDATA%\sphere-vpn\`. The gateway reads it from
  `gateway-open.json` (its `openFile` setting), never from a repo.

## Using it

1. Sign in at `https://vpn.spherein.space` (the portal at auth.spherein.space).
2. Under **Devices**, copy a link or scan its QR code into **Hiddify** (all
   platforms), **v2rayN** (Windows), **v2rayNG** (Android) or **Streisand** (iOS) and turn
   on VPN/TUN mode.
   - *Default exit* follows the exit chosen on the page; *WARP* and *Tor* are fixed.
3. On this PC: `127.0.0.1:2080` is an HTTP + SOCKS5 proxy on the default exit;
   `127.0.0.1:2081` is WARP only, `127.0.0.1:2082` is Tor only.

The page tests every exit (exit IP, country, WARP/Tor confirmation, response time,
download speed from a 5 MB file, 1 MB through Tor) at start and every 30 minutes, plus a full remote-path test that
connects through `vpn.spherein.space:443` like a phone does. Remote speed is limited by
the home connection's **upload**, since everything a remote device downloads leaves
the house upstream.

Each link carries its own UUID, and that UUID is what lets a device in. The websocket path
only keeps scanners out. **Replace all links…** issues new UUIDs.

## Running it

| | |
| --- | --- |
| Service | scheduled task **SphereVPN** (`scripts/install-task.ps1`) runs `dist\sphere-vpn.exe`, the Rust port of `src/server.js` in `rust/` (about 2 MB of memory instead of Node's 59 MB). It starts and restarts sing-box and Tor itself. Build: `cargo build --release --manifest-path rust\Cargo.toml`, then copy `rust\target\release\sphere-vpn.exe` to `dist\`. The Node panel still works: `install-task.ps1 -Node` (hidden via `scripts/sphere-vpn-hidden.vbs`). A change to `src/` must be made in `rust/src/` too |
| Binaries | `%LOCALAPPDATA%\sphere-vpn\bin`: sing-box 1.14.8 (sha256 checked against the GitHub release), Tor 0.4.9.17 from Tor Expert Bundle 16.0.3 (GPG signature checked against the Tor Browser signing key). Pinned in `bin.sha256`, see below |
| Data | `%LOCALAPPDATA%\sphere-vpn\`: `state.json` (WARP key, UUIDs, ws path, API secret: **private**), `results.json`, generated `sing-box.json` and `torrc`, `server.log`, `sing-box.log`, `tor.log`, ingress backups |
| Gateway | `vpn.spherein.space` in sphere-auth's `sphere.config.json`: `enforce`, `"openFile": "%LOCALAPPDATA%\\sphere-vpn\\gateway-open.json"` (written by this service on every save) |
| Tunnel | the shared script in auth-spherein-space: `npm run tunnel-add -- vpn.spherein.space` there adds one ingress rule and the DNS record, probes every other host before and after, and puts the ingress back if anything gets worse (`--dry-run` only looks); `node scripts/tunnel-add.mjs remove vpn.spherein.space` undoes it. Credentials come from Nova's config.json or the `CLOUDFLARE_*` variables |
| Status | `GET /healthz` (no sign-in needed locally; JSON with process and exit health) |

Restart: stop the process listening on 127.0.0.1:8850 together with its children, wait for the
task to finish, then start the task (`schtasks /End` alone leaves it running, and
`schtasks /Run` straight after a kill is dropped). A restart also restarts sing-box and Tor,
so connected devices drop for a few seconds.

Logs are capped: `server.log` becomes `server.log.1` past 1 MB; `sing-box.log` and `tor.log`
are moved to `.1` past 2 MB, when their process starts and every 30 minutes while it runs.
The page's own files are served with an ETag and `Cache-Control: private, no-cache`, so a
signed-in browser gets a 304 for them; `/api` answers stay `no-store`.

Bad requests are answered 400 and logged; uncaught errors are logged and the server keeps
running. The tunnel takes at most 64 connections at once and drops one where sing-box or
the device has sent nothing 10 s after the upgrade. A crashed sing-box or Tor restarts
with a backoff that resets after a minute of uptime.

## Binary integrity

`bin.sha256` lists the SHA-256 of every binary under `%LOCALAPPDATA%\sphere-vpn\bin` that
runs (sing-box, tor, and the lyrebird and conjure-client transports Tor can launch), by
path relative to that folder. Before starting sing-box or Tor the server hashes them. On a
mismatch, a missing file or a missing entry it logs a line starting `INTEGRITY:` to
`server.log`, does not start that process (`/healthz` turns not-ok, the page's process
list shows it as blocked) and checks again every 5 minutes.

After a deliberate upgrade (verify the download's signature or published checksum first):

1. Replace the files in `bin`.
2. From the `bin` folder in Git Bash, write the new hashes into the repo:
   `sha256sum sing-box.exe tor/tor.exe tor/pluggable_transports/lyrebird.exe tor/pluggable_transports/conjure-client.exe > <repo>/bin.sha256`
   (in PowerShell, `Get-FileHash -Algorithm SHA256` works too: one `<hash>  <relative path>`
   line per file).
3. Update the versions in the table above, commit `bin.sha256`, and restart the service.
