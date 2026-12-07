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
download speed) at start and every 30 minutes, plus a full remote-path test that
connects through `vpn.spherein.space:443` like a phone does. Remote speed is limited by
the home connection's **upload**, since everything a remote device downloads leaves
the house upstream.

Each link carries its own UUID, and that UUID is what lets a device in. The websocket path
only keeps scanners out. **Replace all links…** issues new UUIDs.

## Running it

| | |
| --- | --- |
| Service | scheduled task **SphereVPN** (`scripts/install-task.ps1`, hidden via `scripts/sphere-vpn-hidden.vbs`); it starts and restarts sing-box and Tor itself |
| Binaries | `%LOCALAPPDATA%\sphere-vpn\bin`: sing-box 1.14.8 (sha256 checked against the GitHub release), Tor 0.4.9.17 from Tor Expert Bundle 16.0.3 (GPG signature checked against the Tor Browser signing key) |
| Data | `%LOCALAPPDATA%\sphere-vpn\`: `state.json` (WARP key, UUIDs, ws path, API secret: **private**), `results.json`, generated `sing-box.json` and `torrc`, `server.log`, `sing-box.log`, `tor.log`, ingress backups |
| Gateway | `vpn.spherein.space` in sphere-auth's `sphere.config.json`: `enforce`, `"openFile": "%LOCALAPPDATA%\\sphere-vpn\\gateway-open.json"` (written by this service on every save) |
| Tunnel | Needs `CLOUDFLARE_API_TOKEN`, `CLOUDFLARE_ACCOUNT_ID`, `CLOUDFLARE_ZONE_ID`, `CLOUDFLARE_TUNNEL_ID` (or `CLOUDFLARE_CONFIG` pointing at a JSON file with them). `npm run tunnel:add` adds one ingress rule and the DNS record, probes every other host before and after, and puts the ingress back if anything gets worse. `npm run tunnel:remove` undoes it |
| Status | `GET /healthz` (no sign-in needed locally; JSON with process and exit health) |

Restart: stop the node process listening on 127.0.0.1:8850, then `schtasks /Run /TN SphereVPN`
(`schtasks /End` alone leaves node running).
