<p align="center">
  <img src="assets/icon.svg" width="96" height="96" alt="">
</p>

<h1 align="center">vpn.spherein.space</h1>

<p align="center">
  A private VPN and proxy for your own devices, with free exits that need no account (Cloudflare WARP and Tor), run on a home Windows PC and reached through a Cloudflare tunnel. No router ports are opened.
</p>

<p align="center">
  <img alt="Rust" src="https://img.shields.io/badge/server-Rust-b7410e">
  <img alt="Windows" src="https://img.shields.io/badge/platform-Windows-0078d4">
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-blue"></a>
</p>

The panel (`sphere-vpn`) runs [sing-box](https://sing-box.sagernet.org/) and [Tor](https://www.torproject.org/) and keeps them running. It serves a small control page and passes one secret WebSocket path through to sing-box's VLESS inbound. Phones and laptops connect with any VLESS client (Hiddify, v2rayN, v2rayNG, Streisand). The panel sits behind the [sphere-auth gateway](https://github.com/jacob-dash/auth-spherein-space), so only the owner, signed in with a security key, can see the page or the connection links.

## Contents

- [Features](#features)
- [How it works](#how-it-works)
- [Exits](#exits)
- [Using it](#using-it)
- [Security model](#security-model)
- [Requirements](#requirements)
- [Build and run](#build-and-run)
- [Configuration](#configuration)
- [HTTP API](#http-api)
- [Deployment](#deployment)
- [Operations](#operations)
- [Binary integrity](#binary-integrity)
- [Project layout](#project-layout)
- [Troubleshooting](#troubleshooting)
- [License](#license)

## Features

**Exits**
- Cloudflare WARP over WireGuard, registered anonymously on first start (the same call the WARP app makes on first launch).
- Tor, with its guard connection made through WARP, so neither the ISP nor the guard sees the home address.
- Direct, used as the baseline in tests.
- One default exit, chosen on the page and switched live through sing-box's selectors.

**Devices**
- One link per device (up to 32), each with its own VLESS UUID and one of three profiles: *Default exit* (follows the page), *Cloudflare WARP* or *Tor (over WARP)*.
- Add, rename, give a new link to, or remove one device without touching the others. Its open tunnels close at once.
- Each device has a **subscription address** (`https://vpn.spherein.space/s/<secret>`) that Hiddify, v2rayN and v2rayNG fetch by themselves, so the device follows a new link or tunnel address without being set up again.
- Copy a `vless://` link or the subscription address, or scan either as a QR code.
- Per device: when it was last connected, how many tunnels it opened, and bytes up and down.
- **Replace all links** (after a leak) issues new UUIDs, subscription addresses and tunnel address in one step.
- The tunnel address can move by itself every day or week. The old one keeps working until the next move, so devices on a subscription follow it.
- **Ads and trackers** can be blocked per device, with the shield in its row (not for *Tor* devices). The names are refused on this server, so a phone needs no extra app. See [Ad blocking](#ad-blocking).
- None of these changes restarts sing-box or Tor: connected devices stay connected.

**On the PC itself**
- `127.0.0.1:2080` is an HTTP + SOCKS5 proxy on the default exit; `2081` is WARP only, `2082` is Tor only, `2083` is Direct.
- `127.0.0.1:2084` is the **task port**: an HTTP proxy where each task (a program such as the Subdomain Finder) has its own name and password and leaves by the exit chosen for it: WARP, Tor or a [pool of proxies](#proxy-pools).

**Checks and supervision**
- Exit tests at start and every 30 minutes: exit IP, country, WARP and Tor confirmation, response time and download speed. A remote test goes the whole way a phone does.
- sing-box and Tor restart with a backoff if they crash. They run in a kill-on-close job, so they end when the panel ends.
- Every binary is checked against pinned SHA-256 hashes before it starts ([Binary integrity](#binary-integrity)).
- `GET /healthz` reports process and exit health as JSON, with a one-line `reason` when it is not ok.
- A 7-day test history (speed and response time per exit, failed tests marked), as charts or a table.

**Tor settings**
- Exit countries (`ExitNodes`, strict) and bridges (obfs4, webtunnel, meek_lite or plain), applied to the running Tor through its control port and written to `torrc` for the next start.

**Footprint**
- The Rust server uses about 2 MB of memory, against 59 MB for the Node version. sing-box 1.14.8 uses about 58 MB even with an empty config. The blocklist added about 3 MB to it, and up to about 17 MB more after several refreshes.

## How it works

```mermaid
flowchart LR
    dev["Phone / PC<br/>(Hiddify, v2rayN, ...)"] -- "TLS, WebSocket" --> cf["Cloudflare edge"]
    cf --> cfd["cloudflared<br/>(tunnel)"]
    cfd --> gw["sphere-auth gateway<br/>mode: enforce"]
    gw -- "secret WS path<br/>(passes unsigned)" --> panel["sphere-vpn<br/>127.0.0.1:8850"]
    gw -- "page + /api<br/>(X-Sphere-Auth)" --> panel
    panel -- "pipe" --> vless["sing-box VLESS<br/>127.0.0.1:8851"]
    vless --> warp["WARP<br/>(WireGuard)"]
    vless --> tor["Tor"]
    vless --> direct["Direct"]
    tor -- "guard via WARP" --> warp
    warp --> net(("Internet"))
    tor --> tornet(("Tor network"))
    direct --> net
```

1. A device opens a TLS WebSocket to `vpn.spherein.space:443`. Cloudflare passes it through the tunnel to the gateway.
2. The gateway lets the secret WebSocket path through without a sign-in. It reads that path from `gateway-open.json`, which the panel writes (the gateway's `openFile` setting), so the path never sits in a repository. Every other path needs an owner session, and the gateway adds a signed `X-Sphere-Auth` assertion.
3. The panel compares the path in constant time, reads the device's VLESS UUID (from the WebSocket early data in `Sec-WebSocket-Protocol`, or else from the first WebSocket frame) and checks it against the device list. A known device's UUID is replaced by its profile's internal UUID, and the public path by the internal one, before the connection is piped to sing-box's VLESS inbound. The early-data value sing-box echoes is put back to the one the device sent. Unknown UUIDs, including the internal ones, never reach sing-box. sing-box knows only the five internal UUIDs (one per profile, and one more each for *Default exit* and *WARP* with ads blocked) and the internal path, which is why devices and the public path change without a restart.
4. sing-box routes by profile and default exit. Tor's SOCKS port is one of sing-box's outbounds, and Tor reaches its guard through sing-box's WARP-only SOCKS port.

## Exits

| Exit | What it is | Login |
| --- | --- | --- |
| **Cloudflare WARP** | WireGuard to Cloudflare's network, with an anonymous device registration. Fast, and it hides traffic from your network and ISP. Sites see a Cloudflare address. | none |
| **Tor** | Tor Expert Bundle. Its guard connection goes **through WARP**, so your ISP sees only Cloudflare and the guard never sees your home address. On the Tor profile and on `2082`, hostnames and the DNS packets a device sends itself are both resolved by a Tor exit. | none |
| **Direct** | Your own connection, used as the test baseline. | none |

### Routing rules

- **DNS packets.** Many clients in VPN/TUN mode send DNS packets of their own through the tunnel instead of passing hostnames on. sing-box recognises DNS packets by their content and answers them itself, whichever resolver they were meant for (`.local` lookups included). The profile decides who is asked:

  | Traffic | Who resolves the names |
  | --- | --- |
  | *Tor* profile, `2082` | A Tor exit, through Tor's own `DNSPort`. It looks up addresses (A and AAAA). HTTPS and SVCB questions get "no such record", which makes browsers and phones use the address; other types (TXT, MX, SRV) are answered "not implemented". |
  | *WARP* profile, `2081`, `2083` | `1.1.1.1` over DNS-over-HTTPS, through WARP |
  | *Default exit* profile, `2080` | `1.1.1.1` over DNS-over-HTTPS, through Tor while Tor is the default, else through WARP |

  No resolver stands in for another: while Tor or WARP is down, the lookups that need it fail. `.onion` names are never sent to `1.1.1.1`. The one name looked up on the home network is the WARP endpoint's own. A DNS packet that follows other UDP in the same association is not picked out: it leaves by the UDP exit, to the resolver the device chose (the *Tor* profile refuses it).
- **A device can still choose its own resolver.** DNS-over-HTTPS or DNS-over-TLS that a device does itself is ordinary traffic: it leaves by the device's exit, to the resolver the device picked.
- **No way back home.** Remote clients cannot reach this PC or the home LAN by a private address. Private, loopback, link-local, CGNAT, "this network", multicast and IPv4-mapped IPv6 addresses are rejected, both as typed and after a hostname is resolved, so a public name that points at `127.0.0.1` does not get through. `localhost` is refused on every profile. On the *Tor* profile, a name that resolves to a private address is left to Tor, which refuses it. Connections that arrive from the WARP side, addressed to our own WARP address, are rejected too. Public addresses are not checked against the home's own: with Direct as the default exit, the *Default exit* profile can reach whatever the home's public IPv4 address, or a public IPv6 address in the LAN, exposes.
- **Profiles and names.** The *Tor* profile hands hostnames to Tor unresolved. The *Default exit* profile resolves them first and connects to the address, also while Tor is the default, so `.onion` sites work only on the *Tor* profile.
- **UDP never uses Direct for remote devices.** sing-box picks a UDP association's route from its first packet, and later packets in the same association can name any address. Through Direct, a device could reach this PC or the LAN. Remote UDP therefore goes through WARP. On the *Default exit* profile it is sent to Tor while Tor is the default, so it fails, because Tor cannot carry UDP. The *Tor* profile refuses UDP outright, QUIC included; only DNS packets are answered.
- **Local proxies never loop back.** The proxies on `127.0.0.1:2080-2083` refuse `localhost` and loopback destinations, both typed and resolved. Names are resolved and checked again; the Tor-only proxy passes names to Tor unresolved. For UDP only the first packet of an association is checked.
- **Tasks have one exit and no way round it.** The task port `2084` is for programs that must never leave another way. A task signs in with its name and password and leaves by the exit chosen for it on the page, whatever the default exit is (`TASKS` in `rust/src/config.rs` lists the tasks and what each starts with; so far `subdomainfinder` and `relays`, the latter for Jabber accounts that ask for it, both on WARP). If that exit is down, the connection fails. TCP only. Private, loopback and other non-public addresses are refused, typed or behind a name; names are resolved by `1.1.1.1` over DNS-over-HTTPS through WARP. Without the right name and password nothing gets through. sing-box says `200` to a `CONNECT` before it has reached the other side, so a refusal shows as a closed connection.
- **Switching exits.** A change of default exit updates the two selectors (`exit` for TCP, `udp-exit` for remote UDP) in a safe order: UDP first when moving to Tor, TCP first when leaving it. If the second change fails, the first is undone. `sing-box.json` is rewritten with every switch, so a sing-box that crashes comes back on the current exit. A switch to a more private exit closes the connections still leaving through a less private one.

### Ad blocking

A device with the switch on gets another internal UUID for the same profile. It leaves by the same exit, with a list of names in front:

- **What is refused.** A name on the list and everything under it, less the exceptions. DNS packets for it get "no such name"; connections to it are ended, whether the device asked by name or by address (sing-box reads the name in the request, TLS or QUIC hello). A connection by address whose name is hidden (Encrypted Client Hello) and whose lookup went to the device's own encrypted resolver is not seen. Ads that come from the same names as the content, as in YouTube, stay.
- **Never touched:** *Tor* devices, the proxies on this PC and the tasks.
- **The list** is [HaGeZi's Multi LIGHT](https://github.com/hagezi/dns-blocklists) (GPL-3.0, about 104,000 names), the variant made to break nothing. The panel downloads it for its own use and it is not part of this repository. It is fetched through WARP once a day, refused if it is cut short, implausibly small or large, or not a list of names, compiled by the pinned sing-box, and test-loaded before it replaces the old one. After a failure the old list stays and the download is tried again an hour later (ten minutes while there is no list at all).
- **Exceptions** are under **Settings**, one site per line, each with everything under it. `spherein.space` is never blocked.
- **No restart.** sing-box watches both files and takes a new list or exception while it runs. Turning the switch closes that device's tunnels, so it connects again with the new setting; its apps may remember a refused name for a little longer.
- **Only a number is kept.** Refused lookups (type A) and TCP connections go to a counter in the panel, which reads no name. The page shows the total.

### Proxy pools

Bought SOCKS5 or HTTP proxies with a name and password, for tasks only. Devices and the default exit never use them.

- **The list.** Paste one proxy per line (`host:port:name:password`, `name:password@host:port`, or either as a `socks5://` or `http://` address), up to 64. Only public addresses are taken. The page never shows a name or password again; they are in `state.json` and `sing-box.json` and in no log. Adding and removing collect until **Apply**, which checks the new configuration and restarts sing-box (not Tor): devices drop for a few seconds. Switching one off, pools, tasks and rotation need no restart.
- **Tests.** Each proxy is tested when it is added and every 30 minutes, through a throwaway sing-box, so before it is applied too: does it work, exit address, country, response time. One that failed is tried again every 5 minutes. A proxy a task is on is asked every 2 minutes.
- **A pool** is a chosen set of them. A task uses one pool, and either stays on one proxy, takes a new one every so many minutes, or takes a new one per job: it asks for `http://proxy.task.invalid/next` through its own login on `2084` when a job starts, and gets `{"exit": "pool", "proxy": "<label>"}` (`/now` tells without moving). Connections already open finish where they are, so jobs that run at the same time under one task share the pool's turn. An address that changes its exit by itself is a pool of one.
- **Never another way.** A proxy that fails its test is left out until it works again, and connections through it end, also when the task has moved on. A pool that is empty or has no working proxy refuses (`503` to `/next`); nothing falls back to WARP, Tor or home. So does a sing-box that has just started, until the panel has chosen, a few seconds later. If sing-box does not take a change of a task's exit, it is restarted with the new setting (devices drop for a few seconds) rather than left on the old one. Putting back an exe from before the pools does not send a task on a pool or on Tor by WARP either: its password is kept where only an exe with pools looks, so it is refused.
- **Through WARP.** The proxies are reached through WARP, so their seller does not see the home address. While WARP is down, so is every pool; a test that fails because of WARP or of the test itself changes no result. The names a task asks for are looked up by `1.1.1.1` through WARP, and private addresses are refused before a proxy is asked.
- **Limits count per source, over all proxies together.** A pool is there so one blocked address does not stop a task, not to get more out of a source than it allows. This is up to the task: the panel does not see what it asks for.

### What the leak test proves

`cargo test` includes a leak test ([`rust/src/leak_test.rs`](rust/src/leak_test.rs)). It starts the pinned sing-box on the configuration this code generates, on spare loopback ports with throwaway keys, with recorders in place of the exits and of this PC's own resolver. For every profile and every local proxy, under each default exit, it sends TCP, UDP and DNS packets over IPv4 and IPv6, to names and to addresses, including private ones, and fails if anything reaches an exit that the table above does not allow. It also switches the default exit with the panel's own code while connections are open, crashes sing-box, and takes Tor and WARP down and up again. Devices with ads blocked go through all of it too, and a test of their own checks that listed names get nowhere for them, and stay ordinary names for everyone else, while the list and the exceptions change. For the pools it plays three proxies, a wrong password and a dead address, and checks that a task leaves by the chosen one only: while they rotate, when one dies with a connection open, after a crash, when the list changes, with nothing left in the pool, and with WARP down.

What it does not cover:

- The devices. What an app sends outside its tunnel (split tunnelling, a DNS setting that bypasses the VPN, WebRTC outside TUN mode) never reaches this server.
- The real exits. Tor and WARP are fakes there. The real `tor.exe` is only asked whether it accepts the generated `torrc`; the test that sends lookups through it (`the_real_tor_resolves_what_a_tor_device_asks`) needs a private Tor network ([`scripts/tor-lab.mjs`](scripts/tor-lab.mjs) runs one on loopback) and is skipped by default.
- The Direct exit is replaced by a recorder, so its own sockets are not tested. The gateway, the Cloudflare tunnel and the panel's UUID swap are not in the path either.
- Anonymity. Tor hides where traffic comes from, not what an app says about its user.

## Using it

1. Sign in at `https://vpn.spherein.space` through the gateway's portal.
2. Under **Devices**, add a device and choose its profile. Then add its subscription address (or copy its link, or scan either QR code) in **Hiddify** (all platforms), **v2rayN** (Windows), **v2rayNG** (Android) or **Streisand** (iOS), and turn on VPN/TUN mode.
   - *Default exit* follows the exit chosen on the page. *WARP* and *Tor* are fixed.
   - On the first start with device support, the three links that existed before become three devices with the same UUIDs, so nothing set up earlier stops working.
3. On the PC itself, point programs at `127.0.0.1:2080` (default exit), `2081` (WARP), `2082` (Tor) or `2083` (Direct).

The page tests every exit (exit IP, country, WARP/Tor confirmation, response time, download speed from a 5 MB file, 1 MB through Tor) at start and every 30 minutes. It also runs a full remote-path test: a throwaway sing-box client connects through `vpn.spherein.space:443` with the *Default exit* profile, as a phone does. Remote speed is limited by the home connection's **upload**, because everything a remote device downloads leaves the house upstream.

The page also shows the processes (running since, restarts, last exit, blocked), traffic counters, the WARP endpoint, and a button that asks Tor for new circuits.

## Security model

- **Gateway assertion only.** The control page and `/api` answer only requests that the gateway signed for the owner (`X-Sphere-Auth`, an Ed25519 v2 assertion checked against the gateway's public key, pinned to this host name). The `Host` header alone is never trusted, so nothing local can skip the sign-in by talking to `127.0.0.1:8850`. Without the key file, nobody is signed in.
- **Owner allowlist.** The assertion's `sub` must be one of the owner ids (`SPHERE_OWNER_IDS`, or `allowedGithubIds` in the gateway's `sphere.config.json`). If no ids can be read, every signed-in request is refused, and the panel logs this once.
- **Guests are refused.** Guest links never reach the page.
- **Security key for anything sensitive.** The page, the connection links, subscription addresses and bridge lines (`/api/links`) and every change need a session made with a security key (`amr` contains `hwk`). This is checked here as well as at the gateway. Any other owner session, such as an API key from the gateway, may read only `/api/state` and `/api/history`, which never contain links or subscription addresses.
- **Subscription addresses** are as secret as the link they hand out. The gateway lets exactly those paths through (from `gateway-open.json`); the panel compares the secret in constant time. The page fetches links only when it needs them (`linksId` in the status says when they changed), and it stops polling while its tab is hidden.
- **Cross-site requests.** POSTs must be `application/json`, and a foreign `Origin` is refused.
- **Fixed error text.** Errors are answered with a fixed message. The details go to `server.log`.
- **Secrets stay out of the repo.** The WARP key, UUIDs, WebSocket path and sing-box controller secret live only in `state.json` in the data folder. The unused WARP account token is not kept.
- **State is never silently replaced.** If `state.json` exists but cannot be read or parsed, the panel logs a `STATE:` line and exits instead of minting new links. The scheduled task tries again every minute.
- **Response headers.** `Content-Security-Policy` (`default-src 'none'`, scripts and styles from self only, `frame-ancestors 'none'`), `nosniff`, `Referrer-Policy: no-referrer`, `X-Robots-Tag: noindex, nofollow`. `/api` answers are `no-store`.

### Tunnel and request limits

| Limit | Value |
| --- | --- |
| Headers and body of one request | 30 s in all, else 408 |
| Request body | 60,000 bytes, else 413 |
| Open connections | 512, then new ones get 503 |
| Counted ("proven") tunnels | 64 |
| Pending tunnels | 128 in all, 16 per visitor address (from `X-Forwarded-For`, which the gateway sets from `CF-Connecting-IP`) |
| Pending tunnel lifetime | dropped 10 s after the upgrade unless proven |
| Proven tunnel idle timeout | 30 minutes with no bytes either way; 5 minutes if the other side stops reading |

A tunnel counts as proven once sing-box has answered `101 Switching Protocols` and then sent data, which happens only after a VLESS request with a valid UUID. Any other answer is passed on but never counted.

## Requirements

- **Windows.** The server uses Windows job objects, hidden child processes and the system `curl.exe` for the exit tests.
- **Rust** (stable, edition 2021) to build the main server. Its only dependencies are `ring`, `base64`, `serde` and `serde_json`; the leak test also uses `rustls` and `rcgen`.
- **sing-box** and **Tor Expert Bundle** binaries in the `bin` folder (see [Binary integrity](#binary-integrity)). The versions in use are sing-box 1.14.8 (SHA-256 checked against the GitHub release) and Tor 0.4.9.17 from Tor Expert Bundle 16.0.3 (GPG signature checked against the Tor Browser signing key).
- A **Cloudflare tunnel** and the **sphere-auth gateway** in front of it, for access from outside.

## Build and run

```powershell
# Build the Rust server and put it where the task expects it
cargo build --release --manifest-path rust\Cargo.toml
copy rust\target\release\sphere-vpn.exe dist\

# Run the tests. The leak test runs the pinned binaries from SPHERE_VPN_BIN, or from the live
# data folder's bin (only read and run), and fails if they are missing.
cargo test --manifest-path rust\Cargo.toml

# Run it in the foreground (normally the scheduled task starts it)
dist\sphere-vpn.exe
```

The server binds `127.0.0.1:8850` first. If another copy already holds the port, it exits with code 1 and leaves that copy's sing-box and Tor alone. On the first start it registers a WARP device, writes `state.json`, `gateway-open.json`, `sing-box.json` and `torrc`, then starts sing-box and Tor.

The original Node panel (`src/`) was removed on 2026-12-22, after two weeks of the Rust server in production; git history keeps it. It never knew devices, subscriptions, path moves, Tor settings or the history, so it is not a rollback for the current `state.json`. Roll back to an older `dist\sphere-vpn.before-<change>.exe` instead.

### A test copy beside the live one

A second copy can run next to the live panel without touching its files or processes:

```powershell
$env:SPHERE_VPN_TEST_PORTS = "18850,18851,12080,12081,12082,12083,19052,19053,19095,19054,12084"
$env:SPHERE_VPN_DATA = "C:\temp\vpn-test"
$env:SPHERE_VPN_BIN = "<live data folder>\bin"   # optional: only read and run
dist\sphere-vpn.exe
```

`SPHERE_VPN_TEST_PORTS` and `SPHERE_VPN_DATA` are both required. Without them, or with any live port in the list, the copy exits with code 2.

## Configuration

Everything is set by environment variables. Nothing secret is read from the repository.

| Variable | Default | Meaning |
| --- | --- | --- |
| `SPHERE_VPN_DATA` | `%LOCALAPPDATA%\sphere-vpn` | Data folder: state, results, generated configs, logs. |
| `SPHERE_VPN_BIN` | `<data>\bin` | Folder that holds `sing-box.exe` and `tor\tor.exe`. |
| `SPHERE_VPN_ROOT` | the folder above the exe (`dist\..`) | Repository root, for `public\` and `bin.sha256`. |
| `SPHERE_VPN_TEST_PORTS` | unset (live ports) | Eleven ports for a test copy, in this order: ui, vless, local, warp, tor, direct, tor-socks, tor-control, api, tor-dns, task. |
| `SPHERE_VPN_LOG_CAP` | `1048576` | Size in bytes at which `server.log` rotates. sing-box and Tor logs rotate at twice this. |
| `SPHERE_AUTH_PUBLIC_KEY_FILE` | `%LOCALAPPDATA%\sphere-auth\signing.pub` | The gateway's Ed25519 public key (PEM). Re-read when the file changes. |
| `SPHERE_OWNER_IDS` | unset | Owner GitHub user ids, separated by commas or spaces. Takes precedence over the gateway config. |
| `SPHERE_AUTH_DIR` | unset | Folder holding the gateway's `sphere.config.json` (for `allowedGithubIds`). Without it, the panel looks for `auth-spherein-space\sphere.config.json` in a folder above the exe. |

### Ports

| Port | What | Reachable from |
| --- | --- | --- |
| 8850 | The panel: page, `/api`, `/healthz`, the tunnel path | loopback (the gateway) |
| 8851 | sing-box VLESS-over-WebSocket inbound | loopback, through the panel only |
| 2080 | HTTP + SOCKS5 proxy, default exit | loopback |
| 2081 | SOCKS5, WARP only (also Tor's upstream and the WARP test) | loopback |
| 2082 | SOCKS5, Tor only | loopback |
| 2083 | SOCKS5, Direct only (test baseline) | loopback |
| 2084 | HTTP proxy, a name and password per task, each with its own exit or pool | loopback; `hostlink` carries it to the cluster, where only that task's pod may reach it |
| 9052 / 9053 | Tor SOCKS / control port (cookie auth) | loopback |
| 9054 (UDP) | Tor's `DNSPort`: DNS packets from the *Tor* profile and `2082` | loopback |
| 9095 | sing-box Clash API (secret) | loopback |

### Data folder

| File | Contents |
| --- | --- |
| `state.json` | WARP key, internal VLESS UUIDs (`users`) and path (`internalPath`), devices (UUID, subscription secret), public WebSocket path (and the previous one while it still works), path-move setting, Tor settings, sing-box API secret, default exit, the ad blocker's exceptions (`adblockAllow`), the proxies with their logins (`proxies`, and `proxiesApplied` as sing-box has them), `pools`, what each task uses (`taskUse`), the secret of the port where tasks ask for the next proxy (`controlSecret`, new at every start), one password per task (`tasks`, or `poolTasks` while it is on another exit than the one in `TASKS`; remove one and restart the panel to get a new one). **Private.** |
| `gateway-open.json` | `{"open": [...]}` for the gateway's `openFile`: the tunnel path, the previous one during its grace period, and each device's `/s/<secret>`. Rewritten on every save. |
| `results.json` | Last exit test results. |
| `history.jsonl` | One line per exit test (time, exit, ok, ms, Mbps; no errors or addresses). Cut back to the newest 3,000 lines past 512 KB. |
| `device-stats.json` | Per device id: last seen, tunnels opened, bytes up and down. Saved once a minute when changed. |
| `proxy-health.json` | Last test of each proxy: result, exit address, country, response time, when it last worked. |
| `ads.srs`, `ads-allow.json` | The compiled blocklist and its exceptions, as sing-box reads them. A list that is missing or not the one the panel wrote is replaced by an empty one before sing-box starts, and downloaded again. |
| `blocklist.json` | The list's hash, number of names and age, and how much was refused in all. |
| `sing-box.json`, `torrc` | Generated configs. `sing-box.json` is rewritten when the default exit, a task's exit or the applied proxies change. |
| `remote-test.json` | Config of the throwaway client used by the remote test. `proxy-test.json` is the same for the proxies; it is there only while a test runs. |
| `server.log`, `sing-box.log`, `tor.log` | Logs (capped, see [Operations](#operations)). |
| `children.pids` | PIDs and exe paths of sing-box, Tor and the test client, so the next start can end any that survived. |
| `tor-data\` | Tor's data directory. |

## HTTP API

All routes are on `127.0.0.1:8850`. Apart from `/healthz` and the tunnel path, every route needs a valid gateway assertion for the owner.

| Method | Path | Auth | Purpose |
| --- | --- | --- | --- |
| `GET` | `/healthz` | none | `{"ok", "reason", "singbox", "tor", "torBootstrap", "warp", "remote", "failing"}`. `ok` is false while sing-box or Tor is down, Tor has not bootstrapped, or the last WARP test failed; `reason` says which in one line; `failing` names the exits whose last test failed. |
| `GET` | `/api/state` | any owner session | Status: default exit, health, processes, test results, traffic, profiles, devices (name, profile, use; no links), settings, `linksId`. |
| `GET` | `/api/history` | any owner session | The last 7 days of tests per exit: `[time ms, ok, ms, Mbps]`. |
| `GET` | `/api/links` | owner + `hwk` | Each device's `vless://` link and subscription address, the bridge lines, the ad blocker's exceptions, and `linksId`. |
| `GET` | `/api/proxies` | owner + `hwk` | Proxies (label, address, last test; no logins), pools, and what each task uses and stands on. |
| `GET` | `/s/<secret>` | the secret | A device's subscription: its link, base64 encoded, with `profile-update-interval: 6`. |
| `GET` | `/`, `/app.js`, `/style.css`, `/icon.svg`, `/qrcode.js` | owner + `hwk` | The control page. Served with an ETag and `Cache-Control: private, no-cache`. |
| `POST` | `/api/exit` | owner + `hwk` | `{"exit": "warp" \| "tor" \| "direct"}` sets the default exit. |
| `POST` | `/api/test` | owner + `hwk` | `{"exit": "all" \| "remote" \| "warp" \| "tor" \| "direct"}` starts tests (202). |
| `POST` | `/api/tor/newnym` | owner + `hwk` | Asks Tor for new circuits (503 until Tor has bootstrapped). |
| `POST` | `/api/rotate` | owner + `hwk` | `{"scope": "all"}` (default): new UUIDs and subscription addresses for every device and a new tunnel address, closing every tunnel. `{"scope": "path"}`: a new tunnel address; the old one works for a day. |
| `POST` | `/api/devices` | owner + `hwk` | `{"action": "add", "name", "profile"}`, `{"action": "rename", "id", "name"}`, `{"action": "renew", "id"}` (new UUID and subscription address), `{"action": "adblock", "id", "on": true \| false}` or `{"action": "remove", "id"}`. Renew, adblock and remove close the device's tunnels. |
| `POST` | `/api/settings` | owner + `hwk` | `{"pathRotation": "off" \| "daily" \| "weekly"}`, counted from now. |
| `POST` | `/api/blocklist` | owner + `hwk` | `{"allow": ["example.com", ...]}` sets the exceptions (up to 200). |
| `POST` | `/api/proxies` | owner + `hwk` | `{"action": ...}`: `add` (`text`, `kind`, `label`), `label`, `switch` (`on`), `remove`, `test` (`id`, or all without it), `apply`; `pool` (`id` to change one, `name`, `proxies`), `remove-pool`; `task` (`task`, `exit`: `warp`, `tor` or `pool:<id>`, `rotate`: `fixed`, `job` or `minutes`, `minutes`). |
| `POST` | `/api/tor` | owner + `hwk` | `{"countries": ["de", ...], "bridges": ["obfs4 ...", ...]}`; empty lists clear them. Refused if Tor refuses them. |
| `GET` (Upgrade) | `/t/<secret>` | VLESS UUID | The tunnel, piped to sing-box. A wrong path is a 404. |

## Deployment

| Part | Setup |
| --- | --- |
| **Service** | Scheduled task **SphereVPN**, registered by [`scripts/install-task.ps1`](scripts/install-task.ps1). It starts `dist\sphere-vpn.exe` directly from the repo folder at logon, plus a "start if not running" trigger every minute (`IgnoreNew`). `-NoStart` registers without starting. |
| **Gateway** | A site entry for `vpn.spherein.space` in the gateway's `sphere.config.json`: mode `enforce`, `"requireAmr": ["hwk"]` and `"openFile"` naming `gateway-open.json` in the data folder. |
| **Tunnel** | One ingress rule and DNS record for the host, pointing at the gateway. The gateway repo's `npm run tunnel-add -- vpn.spherein.space` adds both. It probes every other host before and after, and puts the ingress back if anything gets worse. `--dry-run` only looks, and `node scripts/tunnel-add.mjs remove vpn.spherein.space` undoes it. Credentials come from the `CLOUDFLARE_*` variables described there. |
| **Health** | `GET /healthz` needs no sign-in locally. |

## Operations

**Deploying a change.** From the live checkout, `scripts\deploy.ps1 -Stage` runs all tests, the leak test included, and builds `dist\sphere-vpn.next.exe`; it changes nothing live. `scripts\deploy.ps1 -Go -Change <name>` swaps that exe in, restarts the task and waits for `/healthz`, and puts the old exe back if it does not become ok. `-Rollback -Change <name>` undoes it later.

**Restarting.** Stop the process listening on `127.0.0.1:8850`; its sing-box and Tor are in the kill-on-close job and end with it. Wait for the task to finish, then start the task. `schtasks /End` alone leaves the panel running, and a `schtasks /Run` straight after a kill is dropped by `IgnoreNew`. A restart also restarts sing-box and Tor, so connected devices drop for a few seconds.

**Logs.** `server.log` becomes `server.log.1` past 1 MB. `sing-box.log` and `tor.log` move to `.1` past 2 MB, checked when their process starts and every 30 minutes while it runs.

**Crashes.** A crashed sing-box or Tor restarts with a backoff that resets after a minute of uptime. sing-box, Tor and the remote-test client run in a kill-on-close job, so they end with the panel however it ends. `children.pids` lets the next start end any that survived anyway, matched by PID and exe path.

## Binary integrity

[`bin.sha256`](bin.sha256) lists the SHA-256 of every binary in the `bin` folder that runs: `sing-box.exe`, `tor/tor.exe`, and the `lyrebird` and `conjure-client` transports Tor can launch, by path relative to that folder.

Before every start of sing-box, Tor or the remote-test client, the server hashes the file through a handle that lets nobody write, rename or delete it, and keeps that handle until the process has started. The file that was checked is therefore the file that runs. Tor starts its transports itself later, so for those the check is the hash alone.

On a mismatch, a missing file or a missing entry, the server logs a line starting with `INTEGRITY:` to `server.log` and does not start that process. `/healthz` turns not-ok, the page's process list shows the process as blocked, and the check runs again every 5 minutes.

> [!NOTE]
> This guards against a swapped, half-copied or accidentally replaced binary. It is not a defence against someone who can already write to this account's files.

After a deliberate upgrade (verify the download's signature or published checksum first):

1. Replace the files in `bin`.
2. From the `bin` folder in Git Bash, write the new hashes into the repo:
   ```sh
   sha256sum sing-box.exe tor/tor.exe tor/pluggable_transports/lyrebird.exe \
     tor/pluggable_transports/conjure-client.exe > <repo>/bin.sha256
   ```
   In PowerShell, `Get-FileHash -Algorithm SHA256` works too: write one `<hash>  <relative path>` line per file.
3. Update the versions under [Requirements](#requirements), commit `bin.sha256`, and restart the service.

## Project layout

```
.
├── rust/                  The server (dist\sphere-vpn.exe)
│   └── src/
│       ├── main.rs        HTTP server, routes, tunnel, supervisor, WARP registration, tests scheduler
│       ├── blocklist.rs   Ad blocking: list download and checks, exceptions, counter
│       ├── config.rs      Ports, paths, state.json, sing-box.json and torrc generation, vless links
│       ├── devices.rs     Devices, subscriptions, tunnel UUID/path rewrite, path moves
│       ├── proxies.rs     Proxies, pools, which exit each task uses, rotation
│       ├── history.rs     Test history (history.jsonl)
│       ├── leak_test.rs   The leak test (test builds only)
│       ├── tor.rs         Tor exit countries and bridges, control port
│       ├── probe.rs       Exit tests through each exit's SOCKS port, remote-path test
│       ├── auth.rs        Gateway assertion, guest refusal, hwk check, constant-time path compare
│       ├── owners.rs      Owner allowlist (SPHERE_OWNER_IDS or the gateway's allowedGithubIds)
│       ├── sphere_auth.rs Vendored gateway verifier (generated, do not edit here)
│       ├── sphere_kit.rs  Vendored atomic file writes (generated, do not edit here)
│       └── util.rs        Logging with rotation, ids, small helpers
├── public/                Control page: index.html, app.js, style.css, icon, vendor/qrcode.js
├── scripts/
│   ├── deploy.ps1         Tests, stages, swaps in and rolls back the panel's exe
│   ├── install-task.ps1   Registers the SphereVPN scheduled task (-NoStart)
│   ├── tor-lab.mjs        A private Tor network on loopback, for the optional real-Tor test
│   └── make-icon.py       Builds public/icon.svg and assets/icon.svg
├── assets/icon.svg        Project icon
├── bin.sha256             Pinned hashes of the binaries that run
└── dist/                  Build output (dist\sphere-vpn.exe; not committed)
```

`rust/src/sphere_auth.rs`, `rust/src/sphere_kit.rs` and `rust/src/sphere_build.rs` are generated from the gateway repo's `clients/` folder. Change them there, not here.

## Troubleshooting

| Symptom | Where to look |
| --- | --- |
| The panel exits right away | `server.log`. A `STATE:` line means `state.json` could not be read or parsed: fix or restore it, or move it away to start fresh (which issues new links and a new WARP key). `WARP registration failed` means the first-run registration could not reach Cloudflare. |
| sing-box or Tor shows as blocked | An `INTEGRITY:` line in `server.log`. The binary does not match `bin.sha256`; see [Binary integrity](#binary-integrity). |
| `/healthz` is not ok | Check `singbox`, `tor`, `torBootstrap` and `warp` in its answer, then `sing-box.log` and `tor.log`. |
| Every page request is 401 | No valid assertion: the gateway's public key file is missing, or the request did not come through the gateway with `Host: vpn.spherein.space`. |
| 401 even when signed in | No owner ids could be read (logged once), or the session's `sub` is not on the list. |
| 403 "Sign in with your security key." | The session was not made with a security key. Only `/api/state` works without one. |
| A test copy exits with code 2 | `SPHERE_VPN_TEST_PORTS` needs exactly eleven ports, none of them live ones, and `SPHERE_VPN_DATA` must name a separate folder. |
| A site or app breaks on one device | Turn its shield off to see whether the blocklist is the cause, then add the site under **Settings**, *Never block*. |
| A task gets nowhere | On the page, **Proxies**: *No proxy works: refused* means no proxy in its pool passed its last test, or the list was not applied. Its pool also needs WARP. |
| Remote devices are slow | Remote speed is capped by the home upload. Compare the remote test with the local WARP test on the page. |

## License

[MIT](LICENSE)
