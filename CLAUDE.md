# vpn

vpn.spherein.space: Cloudflare WARP and Tor exits (plus Direct) behind the sphere-auth gateway, reachable from
anywhere through the Cloudflare tunnel. The panel is Rust (`rust/`, built to `dist/`), run on Windows by a scheduled
task; it starts sing-box and Tor in a kill-on-close job and tests every exit. The Node panel in `src/` is the
fallback. README.md covers exits, ports, data folder and the test copy. Facts about this machine (task, ports,
paths) are in the owner's private notes (SPHERE.md).

## Build and test safely
- The live panel runs from `dist/`. Never build with `--release` or into `dist/` while checking a change: use
  `cargo build|clippy|test --manifest-path rust/Cargo.toml --target-dir rust/target/agent-check`.
- A test copy beside the live one needs `SPHERE_VPN_TEST_PORTS` and its own `SPHERE_VPN_DATA` (optionally
  `SPHERE_VPN_BIN`); without them it exits 2 rather than touching the live ports or data.
- `.githooks/pre-push` runs clippy and the unit tests (`SPHERE_CHECKS=off` skips it).

## Deploy and rollback
- Swap `dist/sphere-vpn.exe` by rename first (keep a `sphere-vpn.before-<change>.exe`), then restart the task with
  the restart script named in SPHERE.md. Only the owner deploys.

## Never
- An edit to the Node fallback in `src/` must also go into `rust/src/` (and the reverse when the fallback should
  keep up), or a fallback start brings old behaviour back. Devices, subscriptions, path moves, Tor settings and the
  history are Rust-only by decision; `node_fallback_matches` (cargo test) checks that both still write the same
  sing-box.json and torrc and that Node keeps the new state.json fields.
- Never hand out or log the internal UUIDs (`users`) or `internalPath`: devices get their own UUIDs, and the panel
  swaps them for the internal ones in each tunnel.
- Every restart of the panel restarts sing-box and Tor and drops connected devices for a few seconds: never restart
  it casually, and batch changes into one restart.
- Never mint new links when `state.json` cannot be read: the panel exits with a `STATE:` line instead, on purpose.
  Fix or restore the file.
- The page, `/api/links` and all POSTs need a security-key (`hwk`) session; other owner sessions get `/api/state`
  without links. Keep it that way.
- The local proxies refuse loopback destinations (no self-loop); sing-box is checked against `bin.sha256` before
  it starts.
- Never run install or restart scripts, or a server binary against live ports or data, while working on a change.

## Bugs and regressions
- Before fixing a bug, write a test that fails because of it, then fix it and watch the test pass. Keep the test.
- For a production incident, reproduce it locally from the live state (a copy of the data, never the live store) before changing code, and call it fixed only when that same reproduction is clean.
