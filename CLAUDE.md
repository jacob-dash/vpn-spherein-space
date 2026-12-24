# vpn

vpn.spherein.space: Cloudflare WARP and Tor exits (plus Direct) behind the sphere-auth gateway, reachable from
anywhere through the Cloudflare tunnel. The panel is Rust (`rust/`, built to `dist/`), run on Windows by a scheduled
task; it starts sing-box and Tor in a kill-on-close job and tests every exit. The original Node panel was removed on
2026-12-22 (git history has it); rollback is an older `dist/sphere-vpn.before-<change>.exe`. README.md covers exits, ports, data folder and the test copy. Facts about this machine (task, ports,
paths) are in the owner's private notes (SPHERE.md).

## Build and test safely
- The live panel runs from `dist/`. Never build with `--release` or into `dist/` while checking a change: use
  `cargo build|clippy|test --manifest-path rust/Cargo.toml --target-dir rust/target/agent-check`.
- A test copy beside the live one needs `SPHERE_VPN_TEST_PORTS` and its own `SPHERE_VPN_DATA` (optionally
  `SPHERE_VPN_BIN`); without them it exits 2 rather than touching the live ports or data.
- The leak test (`rust/src/leak_test.rs`, part of `cargo test`, about 90 s) runs the pinned sing-box on the generated
  configuration with fake exits and fails on any traffic that leaves by the wrong exit. Its `policy` table is the
  README's promise: change the two together. Any change to `sing_box_config` or `torrc` must pass it, and a new kind of
  traffic or profile gets a probe there first. It needs the binaries (`SPHERE_VPN_BIN`, else the live bin, read only).
- `.githooks/pre-push` runs clippy and the unit tests (`SPHERE_CHECKS=off` skips it).

## Deploy and rollback
- From the live checkout: `scripts/deploy.ps1 -Stage` (all tests, then `dist/sphere-vpn.next.exe`), then
  `-Go -Change <name>` (swap by rename, restart, health check, automatic way back); `-Rollback -Change <name>` undoes
  it. Only the owner deploys, so `-Go` and `-Rollback` need the owner's word.

## Never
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
