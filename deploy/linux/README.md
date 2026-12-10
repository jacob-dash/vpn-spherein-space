# sphere-vpn on Linux (Ubuntu 24.04)

The Rust panel (`rust/`) runs on Linux as the systemd service `sphere-vpn`, with the same ports,
files and behaviour as on Windows. The Node panel in `src/` is Windows-only and is not installed.

```
gateway (8700) -> sphere-vpn 127.0.0.1:8850 -+- <secret ws path> -> sing-box VLESS 127.0.0.1:8851
                                             '- page + /api (X-Sphere-Auth, owner, security key)
sing-box: 2080-2083 local proxies, 9095 controller API; tor: 9052 SOCKS, 9053 control
```

It needs no PostgreSQL, no cluster and no other sphere service to start: it works with the
cluster down. Outbound it needs the internet (WARP, Tor, the exit tests) and nothing else.

## Install

```
git clone https://github.com/jacob-dash/vpn-spherein-space && cd vpn-spherein-space
sudo deploy/linux/install.sh          # builds, installs, does not start
sudoedit /etc/sphere/vpn.env          # SPHERE_OWNER_IDS, gateway key path (see below)
sudo systemctl enable --now sphere-vpn
curl -s http://127.0.0.1:8850/healthz
```

`install.sh` is idempotent; run it again after pulling a new version, after `apt upgrade tor`, or
after changing the sing-box pin. Options: `--binary FILE` (a panel built elsewhere),
`--sing-box-tarball FILE` (offline; still checked), `--tor FILE`, `--no-apt`, `--start`.
The build runs as the user who called sudo (their rustup), `cargo build --release --locked -j 3`
under `nice` (`BUILD_JOBS` changes `-j`).

What it puts where:

| Path | What | Owner, mode |
| --- | --- | --- |
| `/opt/sphere/vpn/dist/sphere-vpn` | the panel | root, 755 |
| `/opt/sphere/vpn/public/` | the control page | root, read-only |
| `/opt/sphere/vpn/bin/sing-box` | sing-box from the official release tarball; the tarball's sha256 must match `deploy/linux/sing-box.sha256` (the digests GitHub publishes for the release assets) | root, 755 |
| `/opt/sphere/vpn/bin/tor/tor`, `bin/tor-data/geoip{,6}` | a copy of Ubuntu's `tor` and `tor-geoipdb` (apt checked their signatures) | root |
| `/opt/sphere/vpn/bin.sha256` | the pins the panel checks before every start of sing-box or Tor, written by install.sh from the files above | root, 644 |
| `/var/lib/sphere/vpn/` | data: `state.json` (secrets), `results.json`, generated `sing-box.json` and `torrc`, `sing-box.log`, `tor.log`, `tor-data/`, `cache.db`, `children.pids` | sphere-vpn, 700 (files 600) |
| `/var/lib/sphere/vpn-open/` | optional home for `gateway-open.json` (see below) | sphere-vpn:sphere, 750 (file 644) |
| `/etc/sphere/vpn.env` | settings, from `vpn.env.example` | root, 600 |
| `/etc/systemd/system/sphere-vpn.service` | the unit | root, 644 |

The service runs as the system user `sphere-vpn` (group `sphere`) and cannot write anything under
`/opt/sphere/vpn`, so it cannot replace the binaries it runs. Tor is copied rather than run from
`/usr/sbin/tor` so an unattended apt upgrade can't change a pinned file under the running panel
(that would stop Tor with an `INTEGRITY:` line until install.sh is run again); the copy keeps
using the system's shared libraries. The package's own `tor.service` is disabled when install.sh
installed the package itself (the panel runs its own Tor on 9052/9053).

## Settings (`/etc/sphere/vpn.env`)

| Key | Default | Meaning |
| --- | --- | --- |
| `SPHERE_AUTH_PUBLIC_KEY_FILE` | none | the gateway's public signing key (PEM). Without it nobody is signed in |
| `SPHERE_OWNER_IDS` | none | owner GitHub id(s); empty means every signed-in request is refused. Or `SPHERE_AUTH_DIR` = a folder with the gateway's `sphere.config.json` (`allowedGithubIds`) |
| `SPHERE_VPN_GATEWAY_OPEN` | `<data>/gateway-open.json` | where the websocket path for the gateway's `openFile` is written; put it in `/var/lib/sphere/vpn-open/` when the gateway runs as another user |
| `SPHERE_VPN_BIND` | `127.0.0.1` | the panel's own listener only (sing-box stays on loopback); for a gateway that can't reach this host's loopback |
| `SPHERE_VPN_DATA`, `SPHERE_VPN_BIN`, `SPHERE_VPN_ROOT` | set by the unit | data folder, binaries, folder with `public/` and `bin.sha256` |
| `SPHERE_VPN_LOG` | journal under systemd | `file` writes `server.log` in the data folder instead; `stderr` forces stderr |
| `SPHERE_VPN_LOG_CAP` | 1048576 | log cap in bytes (server.log; sing-box.log and tor.log get twice this) |
| `SPHERE_VPN_TEST_PORTS` | unset | a test copy: nine ports, none of the live ones, and `SPHERE_VPN_DATA` must differ from the live folder (else exit 2) |
| `SPHERE_VPN_CURL` | `curl` | the curl the exit tests and WARP registration run |

## Moving from the Windows PC

Stop the Windows panel first (`SphereVPN` task disabled, process on 8850 stopped): both running
with the same `state.json` would use the same WARP key from two places.

Carry over, from `%LOCALAPPDATA%\sphere-vpn\`:

- `state.json`: **required to keep every device working** (WARP key, the per-profile UUIDs, the
  websocket path, the sing-box controller secret). It holds no paths, so it works as is. Copy it
  privately (it is a secret), then
  `sudo install -m 600 -o sphere-vpn -g sphere state.json /var/lib/sphere/vpn/state.json`.
  Without it the panel registers a new anonymous WARP device and makes new links, and every
  device must import its link again.
- `results.json`: optional (last test results; the panel tests again at start).
- Nothing else: `sing-box.json` and `torrc` are written fresh at every start with Linux paths,
  `bin\` holds Windows binaries, `tor-data\` and `cache.db` are rebuilt.

The gateway:

- Public key: copy the gateway's `signing.pub` to `/etc/sphere/gateway-signing.pub` (mode 644).
- Its `vpn.spherein.space` site entry's `"openFile"` must name the Linux file: by default
  `/var/lib/sphere/vpn/gateway-open.json`, which only the `sphere-vpn` user can read; for a gateway
  running as another user set `SPHERE_VPN_GATEWAY_OPEN=/var/lib/sphere/vpn-open/gateway-open.json`
  and give the gateway group `sphere` (or a read-only bind mount of that folder for a pod).
- Its upstream for the site stays `http://127.0.0.1:8850` when it runs on the same host (or a
  k3s pod with hostNetwork); otherwise set `SPHERE_VPN_BIND` to an address it can reach. Every page
  and API request still needs the gateway's signed assertion, so a wider bind exposes only
  `/healthz` and the (secret) tunnel path.
- The tunnel ingress for `vpn.spherein.space` points at the gateway as before.

## Differences from Windows

| | Windows | Linux |
| --- | --- | --- |
| Child lifetime | kill-on-close job object | each child in its own process group with `PR_SET_PDEATHSIG(SIGKILL)`: sing-box and Tor die with the panel, also on `kill -9`; systemd's `KillMode=control-group` covers a stop |
| Checked binary | held open with a share mode that forbids writes, renames and deletes until started | started through the descriptor that was hashed (`/proc/self/fd/N`), so a swapped path can't run; `ps` shows the right command line, but the short process name (`comm`, what `top` and `pgrep tor` use) is a number. Use `pgrep -f`, `ps -o args` or `systemctl status sphere-vpn` |
| Leftovers (`children.pids`) | ended by PID when the image path matches | ended by PID (and its process group) when `/proc/<pid>/exe` matches |
| Binaries | `sing-box.exe`, `tor\tor.exe` (+ pluggable transports), pinned in the repo's `bin.sha256` | `sing-box`, `tor/tor`, pinned in `/opt/sphere/vpn/bin.sha256` (written by install.sh); the torrc uses no pluggable transports, so none are installed |
| curl | `%SystemRoot%\System32\curl.exe` | `curl` from PATH |
| Log | `server.log` in the data folder | the journal (`journalctl -u sphere-vpn`); sing-box.log and tor.log stay in the data folder |
| Restart on failure | the task's 1-minute trigger | `Restart=on-failure`, 15 s; exit 2 (bad test ports or bind address) is not retried |
| File modes | per-user AppData | umask 077 (state.json 600, data folder 700); gateway-open.json 644 |

No capabilities are needed: everything listens on 127.0.0.1 above 1024, and WARP is sing-box's
userspace WireGuard endpoint (no TUN device, routes or firewall rules). The unit drops all
capabilities and uses `ProtectSystem=strict`, `MemoryDenyWriteExecute`, a `@system-service`
syscall filter and the rest (`systemd-analyze security sphere-vpn`: 1.5).

## Operating it

- Status: `systemctl status sphere-vpn`, `curl -s http://127.0.0.1:8850/healthz`.
- Logs: `journalctl -u sphere-vpn -f`; `/var/lib/sphere/vpn/{sing-box,tor}.log`.
- Restart: `sudo systemctl restart sphere-vpn` (restarts sing-box and Tor too; devices drop for a
  few seconds).
- A `STATE:` line and exit 1 means `state.json` exists but can't be read or parsed: it is never
  replaced. Fix or restore it (or move it away to start fresh with new links).
- An `INTEGRITY:` line means a binary doesn't match `bin.sha256`: that process is not started and
  is checked again every 5 minutes. After a deliberate upgrade run install.sh again.
- Upgrade sing-box: put the new version's tarball names and sha256 digests (from the GitHub release
  page or `gh api repos/SagerNet/sing-box/releases/tags/v<ver>`, field `digest`) in
  `deploy/linux/sing-box.sha256`, then run install.sh.
