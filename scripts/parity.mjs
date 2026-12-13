// Parity check for the Node fallback (run by the Rust test `node_fallback_matches`): loads and
// saves the state.json in %LOCALAPPDATA%\sphere-vpn the way the Node panel does at start, then
// prints what it would write (sing-box.json, torrc) and the Default-exit link, for the Rust side
// to compare byte for byte.
//
// It refuses to run unless LOCALAPPDATA names a throwaway folder made for this check, so it can
// never load or rewrite the live state.json.
if (!/sphere-vpn-parity/.test(process.env.LOCALAPPDATA || '')) {
  console.error('parity.mjs: LOCALAPPDATA must be a sphere-vpn-parity test folder');
  process.exit(2);
}
const { PROFILES, loadState, saveState, singBoxConfig, torrc, vlessLink } = await import('../src/config.js');
const s = loadState();
saveState(s);
process.stdout.write(JSON.stringify({
  singBox: JSON.stringify(singBoxConfig(s), null, 2),
  torrc: torrc(s),
  link: vlessLink(s, PROFILES[0]),
}));
