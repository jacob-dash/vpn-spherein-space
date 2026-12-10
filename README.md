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

The proxies for this PC (`127.0.0.1:2080-2083`) never reach this PC's own loopback, neither by
a typed address nor by a name that resolves to one: names are resolved over DoH through WARP
and checked again (the Tor-only proxy hands names to Tor unresolved).

## Security model

- The control page and `/api` only answer requests the gateway signed for a signed-in
  owner (`X-Sphere-Auth`). Guest links are refused, and the `Host` header is never trusted,
  so nothing local can skip the sign-in by talking to `127.0.0.1:8850` directly.
- The page, the connection links (`/api/links`) and every change need a session made with the
  security key (`hwk`), checked here as well as at the gateway. Any other owner session, such
  as an api.spherein.space key, may only read `/api/state`, which never contains the links.
  The page fetches the links only when it needs them (`linksId` in the status says when they
  changed) and stops polling while its tab is hidden.
- **Replace links** issues new UUIDs *and* a new websocket path.
- Errors are answered with a fixed message; the details go to `server.log`.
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
only keeps scanners out. **Replace links** issues new UUIDs.

## Running it

| | |
| --- | --- |
| Service | scheduled task **SphereVPN** (`scripts/install-task.ps1`) runs `dist\sphere-vpn.exe`, the Rust port of `src/server.js` in `rust/` (about 2 MB of memory instead of Node's 59 MB). It starts and restarts sing-box and Tor itself. Build: `cargo build --release --manifest-path rust\Cargo.toml`, then copy `rust\target\release\sphere-vpn.exe` to `dist\`. The Node panel still works: `install-task.ps1 -Node` (hidden via `scripts/sphere-vpn-hidden.vbs`). A change to `src/` must be made in `rust/src/` too |
| Linux | systemd service `sphere-vpn` (Ubuntu 24.04): `sudo deploy/linux/install.sh`, then `systemctl enable --now sphere-vpn`. Same ports and files; data in `/var/lib/sphere/vpn`, settings in `/etc/sphere/vpn.env`, log in the journal. Build, install, settings and what to carry over from Windows: [deploy/linux/README.md](deploy/linux/README.md). The Node panel is Windows-only |
| Binaries | `%LOCALAPPDATA%\sphere-vpn\bin`: sing-box 1.14.8 (sha256 checked against the GitHub release), Tor 0.4.9.17 from Tor Expert Bundle 16.0.3 (GPG signature checked against the Tor Browser signing key). Pinned in `bin.sha256`, see below |
| Data | `%LOCALAPPDATA%\sphere-vpn\`: `state.json` (WARP key, UUIDs, ws path, API secret: **private**), `results.json`, generated `sing-box.json` and `torrc`, `server.log`, `sing-box.log`, `tor.log`, `children.pids`. A `state.json` that exists but can't be read or parsed is never replaced: the panel logs a `STATE:` line and exits (the task retries every minute), so a damaged file can't silently hand out new links |
| Gateway | `vpn.spherein.space` in sphere-auth's `sphere.config.json`: `enforce`, `"openFile": "%LOCALAPPDATA%\\sphere-vpn\\gateway-open.json"` (written by this service on every save) |
| Tunnel | the shared script in auth-spherein-space: `npm run tunnel-add -- vpn.spherein.space` there adds one ingress rule and the DNS record, probes every other host before and after, and puts the ingress back if anything gets worse (`--dry-run` only looks); `node scripts/tunnel-add.mjs remove vpn.spherein.space` undoes it. Credentials come from Nova's config.json or the `CLOUDFLARE_*` variables |
| Status | `GET /healthz` (no sign-in needed locally; JSON with process and exit health) |
| Test copy | `SPHERE_VPN_TEST_PORTS` (nine ports, none of the live ones) **and** `SPHERE_VPN_DATA` (its own folder) are both required, else it exits with code 2. `SPHERE_VPN_BIN` may point at the live `bin` folder (only read and run), `SPHERE_VPN_ROOT` at this repo. It never touches the live panel's files or processes |

Restart: stop the process listening on 127.0.0.1:8850 (its sing-box and Tor are in a
kill-on-close job and end with it), wait for the task to finish, then start the task (`schtasks /End` alone leaves it running, and
`schtasks /Run` straight after a kill is dropped). A restart also restarts sing-box and Tor,
so connected devices drop for a few seconds.

Logs are capped: `server.log` becomes `server.log.1` past 1 MB; `sing-box.log` and `tor.log`
are moved to `.1` past 2 MB, when their process starts and every 30 minutes while it runs.
The Rust panel serves the page's own files with an ETag and `Cache-Control: private, no-cache`,
so a signed-in browser gets a 304 for them; `/api` answers stay `no-store`.

A request's headers and body must arrive within 30 s in all (else 408); past 512 open
connections new ones get a 503. The tunnel counts a connection once sing-box has answered
101 and then sent data (which takes a valid UUID); any other answer is passed on but never
counted. At most 64 counted tunnels and 128 pending ones (16 per visitor address); a pending
one is dropped 10 s after the upgrade, a counted one after 30 minutes with no bytes either way.
A crashed sing-box or Tor restarts with a backoff that resets after a minute of uptime. sing-box,
Tor and the remote-test client run in a kill-on-close job, so they end with the panel however it
ends; `children.pids` lets the next start end any that survived anyway (by PID and exe path).

Switching the default exit changes the two selectors in a safe order (UDP first when moving to
Tor, TCP first when leaving it) and undoes the first if the second fails. A switch to a more
private exit closes the connections still leaving through a less private one.

## Binary integrity

`bin.sha256` lists the SHA-256 of every binary under `%LOCALAPPDATA%\sphere-vpn\bin` that
runs (sing-box, tor, and the lyrebird and conjure-client transports Tor can launch), by
path relative to that folder. Before every start of sing-box or Tor (and the remote-test client)
the server hashes the file through a handle that lets nobody write, rename or delete it, and
keeps that handle until the process has started, so the checked file is the one that runs. Tor
starts its transports itself later, so for those the check is the hash alone. This guards against
a swapped, half-copied or accidentally replaced binary; it is not a defence against someone who
can already write to this account's files. On a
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
