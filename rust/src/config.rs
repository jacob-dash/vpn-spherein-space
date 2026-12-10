// Settings, secrets and the two generated configs (sing-box.json, torrc). A port of
// src/config.js: with the same state.json it writes the same bytes.
//
// Everything secret lives in state.json in the data folder (%LOCALAPPDATA%\sphere-vpn on
// Windows, /var/lib/sphere/vpn on Linux), never in the repo:
// the WARP WireGuard key, the per-profile VLESS UUIDs, the secret websocket path and
// the sing-box controller secret.
use std::fs;
use std::path::Path;

use serde_json::{json, Map, Value};

use crate::platform::SEP;
use crate::sphere_kit::write_atomic;
use crate::util::{b64url, pretty, rand_bytes, truthy, uuid_v4};

pub const HOST: &str = "vpn.spherein.space";
pub const EXITS: [&str; 3] = ["warp", "tor", "direct"];

pub struct Profile {
    pub name: &'static str,
    pub label: &'static str,
    pub note: &'static str,
}
pub const PROFILES: [Profile; 3] = [
    Profile { name: "auto", label: "Default exit", note: "Follows the default chosen on this page" },
    Profile { name: "warp", label: "Cloudflare WARP", note: "Fast, Cloudflare network, hides you from your network" },
    Profile { name: "tor", label: "Tor (over WARP)", note: "Anonymous, slower; sites see a Tor exit" },
];

#[derive(Clone, Copy)]
pub struct Ports {
    pub ui: u16,          // this server (the gateway sends vpn.spherein.space here)
    pub vless: u16,       // sing-box VLESS-over-websocket inbound; reached only through this server
    pub local: u16,       // SOCKS5 + HTTP proxy for this PC, follows the chosen default exit
    pub warp: u16,        // SOCKS5, always WARP (Tor's own upstream, and the WARP test)
    pub tor: u16,         // SOCKS5, always Tor (via sing-box, so it shows in the traffic counters)
    pub direct: u16,      // SOCKS5, always this PC's own connection (the baseline in the tests)
    pub tor_socks: u16,   // tor.exe's own SOCKS port
    pub tor_control: u16,
    pub api: u16,         // sing-box clash API (loopback, secret)
}

pub const LIVE_PORTS: Ports = Ports { ui: 8850, vless: 8851, local: 2080, warp: 2081, tor: 2082, direct: 2083, tor_socks: 9052, tor_control: 9053, api: 9095 };

impl Ports {
    /// SPHERE_VPN_TEST_PORTS (nine ports, comma separated, in the order above) is for a test
    /// copy next to the live panel; the bool says whether it is set. A list that isn't exactly
    /// nine ports is refused instead of quietly falling back to the live ones.
    pub fn load() -> Result<(Ports, bool), String> {
        match std::env::var("SPHERE_VPN_TEST_PORTS") {
            Err(_) => Ok((LIVE_PORTS, false)),
            Ok(v) => Ports::parse(&v).map(|p| (p, true)),
        }
    }
    pub fn parse(v: &str) -> Result<Ports, String> {
        let p: Vec<u16> = v.split(',').map(|x| x.trim().parse::<u16>()).collect::<Result<_, _>>()
            .map_err(|_| format!("SPHERE_VPN_TEST_PORTS={v:?} is not a list of ports"))?;
        if p.len() != 9 || p.contains(&0) {
            return Err(format!("SPHERE_VPN_TEST_PORTS needs nine ports, got {v:?}"));
        }
        let live = [8850, 8851, 2080, 2081, 2082, 2083, 9052, 9053, 9095];
        if let Some(x) = p.iter().find(|x| live.contains(x)) {
            return Err(format!("SPHERE_VPN_TEST_PORTS uses port {x}, which the live panel owns"));
        }
        Ok(Ports { ui: p[0], vless: p[1], local: p[2], warp: p[3], tor: p[4], direct: p[5], tor_socks: p[6], tor_control: p[7], api: p[8] })
    }
}

pub struct Paths {
    pub data: String,   // %LOCALAPPDATA%\sphere-vpn, /var/lib/sphere/vpn on Linux (SPHERE_VPN_DATA overrides)
    pub bin: String,    // <data>\bin (SPHERE_VPN_BIN overrides)
    pub root: String,   // the repo folder (public\, bin.sha256)
    pub gateway_open: Option<String>,   // SPHERE_VPN_GATEWAY_OPEN, else <data>\gateway-open.json
}

pub fn join(a: &str, b: &str) -> String {
    format!("{}{SEP}{}", a.trim_end_matches(SEP), b)
}

fn native_path(v: &str) -> String {
    let v = if cfg!(windows) { v.replace('/', "\\") } else { v.to_string() };
    let t = v.trim_end_matches(SEP);
    if t.is_empty() { v } else { t.to_string() }
}

fn env_path(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty()).map(|v| native_path(&v))
}

impl Paths {
    /// The live data folder: %LOCALAPPDATA%\sphere-vpn, or on Linux systemd's STATE_DIRECTORY,
    /// else /var/lib/sphere/vpn.
    pub fn live_data() -> String {
        crate::platform::default_data()
    }
    /// `test`: a test copy (SPHERE_VPN_TEST_PORTS) must name its own data folder in
    /// SPHERE_VPN_DATA, or it would rewrite the live state.json, sing-box.json and torrc.
    /// It may point SPHERE_VPN_BIN at the live bin folder: those files are only read and run.
    pub fn load(test: bool) -> Result<Paths, String> {
        let live = Paths::live_data();
        let data = env_path("SPHERE_VPN_DATA").unwrap_or_else(|| live.clone());
        if test && data.eq_ignore_ascii_case(&live) {
            return Err("a test copy (SPHERE_VPN_TEST_PORTS) needs its own data folder in SPHERE_VPN_DATA".into());
        }
        // The exe sits in <repo>\dist (<root>/dist on Linux too); SPHERE_VPN_ROOT overrides.
        let root = env_path("SPHERE_VPN_ROOT").unwrap_or_else(|| {
            std::env::current_exe().ok()
                .and_then(|e| e.parent().and_then(|d| d.parent()).map(|r| r.to_string_lossy().into_owned()))
                .unwrap_or_else(|| ".".into())
        });
        let bin = env_path("SPHERE_VPN_BIN").unwrap_or_else(|| join(&data, "bin"));
        let gateway_open = env_path("SPHERE_VPN_GATEWAY_OPEN");
        Ok(Paths { bin, data, root: native_path(&root), gateway_open })
    }
    pub fn state(&self) -> String { join(&self.data, "state.json") }
    /// Read by the gateway (its `openFile`). SPHERE_VPN_GATEWAY_OPEN can put it outside the data
    /// folder, so a gateway running as another user never needs to read the folder with state.json.
    pub fn gateway_open(&self) -> String { self.gateway_open.clone().unwrap_or_else(|| join(&self.data, "gateway-open.json")) }
    pub fn results(&self) -> String { join(&self.data, "results.json") }
    pub fn sing_box_json(&self) -> String { join(&self.data, "sing-box.json") }
    pub fn torrc(&self) -> String { join(&self.data, "torrc") }
    pub fn remote_test(&self) -> String { join(&self.data, "remote-test.json") }
    pub fn children(&self) -> String { join(&self.data, "children.pids") }
}

fn rand(n: usize) -> String {
    b64url(&rand_bytes(n))
}
pub fn new_ws_path() -> String {
    format!("/t/{}", rand(18))
}

/// The saved state, or None when there is none yet (first run). A file that exists but can't
/// be read or parsed is an error, never "no state": starting fresh would replace the WARP key,
/// every UUID and the websocket path, and lock every device out without a word.
pub fn read_state(file: &str) -> Result<Option<Map<String, Value>>, String> {
    let mut tries = 0;
    let text = loop {
        match fs::read(file) {
            Ok(b) => break b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            // A backup or virus scanner can hold the file for a moment.
            Err(e) if tries < 10 => { tries += 1; let _ = e; std::thread::sleep(std::time::Duration::from_millis(500)); }
            Err(e) => return Err(format!("cannot read {file}: {e}")),
        }
    };
    let text = String::from_utf8(text).map_err(|_| format!("{file} is not UTF-8"))?;
    match serde_json::from_str::<Value>(text.trim_start_matches('\u{feff}')) {
        Ok(Value::Object(m)) => Ok(Some(m)),
        Ok(_) => Err(format!("{file} is not a JSON object")),
        Err(e) => Err(format!("{file} is not valid JSON: {e}")),
    }
}

pub fn load_state(paths: &Paths) -> Result<Map<String, Value>, String> {
    let mut s = read_state(&paths.state())?.unwrap_or_default();
    // The WARP account token was never used; it only widened what a leaked state.json gives away.
    if let Some(Value::Object(w)) = s.get_mut("warp") { w.remove("token"); }
    if !truthy(s.get("wsPath")) {
        s.insert("wsPath".into(), Value::from(new_ws_path()));
    }
    if !truthy(s.get("apiSecret")) {
        s.insert("apiSecret".into(), Value::from(rand(24)));
    }
    if !matches!(s.get("users"), Some(Value::Object(_))) {
        s.insert("users".into(), Value::Object(Map::new()));
    }
    if let Some(Value::Object(users)) = s.get_mut("users") {
        for p in PROFILES.iter() {
            if !truthy(users.get(p.name)) {
                users.insert(p.name.into(), Value::from(uuid_v4()));
            }
        }
    }
    let exit = s.get("exit").and_then(Value::as_str).filter(|e| EXITS.contains(e)).unwrap_or("warp").to_string();
    s.insert("exit".into(), Value::from(exit));
    if matches!(s.get("torOverWarp"), None | Some(Value::Null)) {
        s.insert("torOverWarp".into(), Value::Bool(true));
    }
    Ok(s)
}

// The gateway lets the websocket path through without a portal session. It reads the
// path from gateway-open.json (its site entry's `openFile`), so the path never sits in its repo.
pub fn save_state(paths: &Paths, s: &Map<String, Value>) -> std::io::Result<()> {
    fs::create_dir_all(&paths.data)?;
    write_atomic(Path::new(&paths.state()), pretty(&Value::Object(s.clone())).as_bytes())?;
    let open = json!({ "open": [s.get("wsPath").cloned().unwrap_or(Value::Null)] });
    write_shared(Path::new(&paths.gateway_open()), (serde_json::to_string(&open).unwrap_or_default() + "\n").as_bytes())
}

/// write_atomic for the one file another account (the gateway) reads. On Linux the panel's umask
/// is 077 (state.json and the rest are its own), so this file is made 0644 before it is renamed
/// into place: the gateway never sees it unreadable. Its folder decides who can reach it.
fn write_shared(path: &Path, data: &[u8]) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::PermissionsExt;
        if let Some(dir) = path.parent() { fs::create_dir_all(dir)?; }
        let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let tmp = path.with_file_name(format!("{name}.{}.tmp", std::process::id()));
        let result = (|| {
            let mut f = fs::File::create(&tmp)?;
            f.set_permissions(fs::Permissions::from_mode(0o644))?;
            f.write_all(data)?;
            f.sync_all()?;
            fs::rename(&tmp, path)
        })();
        if result.is_err() { let _ = fs::remove_file(&tmp); }
        result
    }
    #[cfg(not(unix))]
    { write_atomic(path, data) }
}

fn str_of<'a>(m: &'a Map<String, Value>, k: &str) -> &'a str {
    m.get(k).and_then(Value::as_str).unwrap_or("")
}

// URLSearchParams serialisation (application/x-www-form-urlencoded).
fn form_encode(s: &str) -> String {
    let mut o = String::new();
    for &b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'*' | b'-' | b'.' | b'_' => o.push(b as char),
            b' ' => o.push('+'),
            _ => o.push_str(&format!("%{b:02X}")),
        }
    }
    o
}

// encodeURIComponent
fn uri_component(s: &str) -> String {
    let mut o = String::new();
    for &b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'!' | b'~' | b'*' | b'\'' | b'(' | b')' => o.push(b as char),
            _ => o.push_str(&format!("%{b:02X}")),
        }
    }
    o
}

pub fn vless_link(s: &Map<String, Value>, profile: &Profile) -> String {
    let path = format!("{}?ed=2048", str_of(s, "wsPath"));
    let q: Vec<String> = [("encryption", "none"), ("security", "tls"), ("sni", HOST), ("fp", "chrome"), ("alpn", "http/1.1"),
        ("type", "ws"), ("host", HOST), ("path", path.as_str())]
        .iter().map(|(k, v)| format!("{}={}", form_encode(k), form_encode(v))).collect();
    let uuid = s.get("users").and_then(|u| u.get(profile.name)).and_then(Value::as_str).unwrap_or("undefined");
    format!("vless://{uuid}@{HOST}:443?{}#{}", q.join("&"), uri_component(&format!("Spherein \u{b7} {}", profile.label)))
}

// Addresses a remote device must never reach: private, loopback, link-local, CGNAT,
// "this network", multicast and broadcast. ::ffff:0:0/96 (IPv4-mapped IPv6, e.g.
// ::ffff:127.0.0.1) is refused whole: an IPv4 range never matches its mapped form, and
// whether ip_is_private unmaps first is not something to rely on.
/// The inbounds for programs on this PC (`127.0.0.1:2080-2083`).
const LOCAL_INBOUNDS: [&str; 4] = ["local", "local-warp", "local-tor", "local-direct"];
/// The local inbounds whose names are resolved here (all but Tor-only).
const LOCAL_RESOLVED: [&str; 3] = ["local", "local-warp", "local-direct"];
/// This PC's own loopback, as the local proxies must never reach it.
const LOOPBACK: [&str; 5] = ["127.0.0.0/8", "::1/128", "::ffff:127.0.0.0/104", "0.0.0.0/32", "::/128"];

fn local_only() -> Vec<Value> {
    vec![
        json!({ "inbound": ["remote"], "ip_is_private": true, "action": "reject" }),
        json!({ "inbound": ["remote"], "ip_cidr": ["0.0.0.0/8", "100.64.0.0/10", "169.254.0.0/16", "224.0.0.0/3", "::/128", "::1/128", "::ffff:0:0/96",
            "fe80::/10", "fc00::/7", "ff00::/8"],
            "action": "reject" }),
    ]
}

// The outbound for remote UDP on the Default-exit profile, given the default exit.
pub fn udp_exit(exit: &str) -> &'static str {
    if exit == "tor" { "tor" } else { "warp" }
}

pub fn sing_box_config(s: &Map<String, Value>, ports: &Ports, paths: &Paths) -> Value {
    let empty = Map::new();
    let w = s.get("warp").and_then(Value::as_object).unwrap_or(&empty);
    let endpoint = w.get("endpoint").and_then(Value::as_str).filter(|e| !e.is_empty()).unwrap_or("engage.cloudflareclient.com:2408");
    let mut ep = endpoint.split(':');
    let host = ep.next().unwrap_or("");
    let port = ep.next().and_then(|p| p.trim().parse::<f64>().ok()).filter(|p| *p != 0.0 && p.is_finite()).unwrap_or(2408.0);
    let exit = str_of(s, "exit");
    let users: Vec<Value> = PROFILES.iter()
        .map(|p| json!({ "name": p.name, "uuid": s.get("users").and_then(|u| u.get(p.name)).cloned().unwrap_or(Value::Null) }))
        .collect();
    let field = |k: &str| w.get(k).and_then(Value::as_str).unwrap_or("undefined").to_string();

    let mut rules: Vec<Value> = vec![
        json!({ "action": "sniff" }),
        json!({ "protocol": "dns", "action": "hijack-dns" }),
    ];
    // Nothing that comes in over the tunnel may reach this PC or the home network.
    // Literal addresses are checked first; then the Tor profile leaves with its
    // hostname unresolved (the Tor exit resolves it and refuses private ranges);
    // everything else is resolved here and checked again, so a public name that
    // points at 127.0.0.1 or 192.168.x.x can't get through.
    rules.extend(local_only());
    // The proxies for this PC (2080-2083) have no password: any program here, or a web page
    // that makes the browser fetch http://127.0.0.1:2080/, can use them. They never carry a
    // connection back to this PC's own loopback, so a request can't loop through sing-box into
    // itself (or into another local service) over Direct. Nothing needs a proxy to reach localhost.
    rules.push(json!({ "inbound": LOCAL_INBOUNDS, "ip_cidr": LOOPBACK,
        "domain": ["localhost"], "domain_suffix": [".localhost"], "action": "reject" }));
    // That rule sees only what the program typed. A public name that points at 127.0.0.1 would
    // still get through Direct, so names are resolved here (over DoH through WARP) and the
    // address checked again. Tor-only (2082) keeps its names unresolved: the Tor exit resolves them.
    // The default-exit proxy (2080) resolves too, also while Tor is the default, like the
    // remote Default-exit profile does.
    rules.push(json!({ "inbound": LOCAL_RESOLVED, "action": "resolve" }));
    rules.push(json!({ "inbound": LOCAL_RESOLVED, "ip_cidr": LOOPBACK, "action": "reject" }));
    // sing-box routes a UDP association on its first packet only; later datagrams in
    // the same association may name any address. Through Direct that would let a
    // device reach 127.0.0.1 or the LAN, so remote UDP never takes Direct: it goes
    // through WARP (where private addresses lead nowhere), and the Tor profile,
    // which can't carry UDP, has it refused rather than sent around Tor.
    rules.push(json!({ "inbound": ["remote"], "network": "udp", "auth_user": ["tor"], "action": "reject" }));
    rules.push(json!({ "auth_user": ["tor"], "outbound": "tor" }));
    rules.push(json!({ "inbound": ["remote"], "action": "resolve" }));
    rules.extend(local_only());
    rules.push(json!({ "inbound": ["remote"], "network": "udp", "auth_user": ["auto"], "outbound": "udp-exit" }));
    rules.push(json!({ "inbound": ["remote"], "network": "udp", "outbound": "warp" }));
    rules.push(json!({ "inbound": ["local-warp"], "outbound": "warp" }));
    rules.push(json!({ "inbound": ["local-tor"], "outbound": "tor" }));
    rules.push(json!({ "inbound": ["local-direct"], "outbound": "direct" }));
    rules.push(json!({ "auth_user": ["warp"], "outbound": "warp" }));

    json!({
        "log": { "level": "warn", "timestamp": true, "output": join(&paths.data, "sing-box.log") },
        "dns": {
            // Lookups for WARP and Direct traffic go over DNS-over-HTTPS through WARP, so
            // the home network never sees them. Tor traffic is never resolved here: the
            // hostname goes to Tor as-is and the exit resolves it.
            "servers": [
                { "type": "https", "tag": "doh", "server": "1.1.1.1", "detour": "warp" },
                { "type": "local", "tag": "boot" },
            ],
            "final": "doh",
            "strategy": "prefer_ipv4",
        },
        "endpoints": [{
            "type": "wireguard", "tag": "warp", "system": false, "mtu": 1280,
            "address": [format!("{}/32", field("v4")), format!("{}/128", field("v6"))],
            "private_key": w.get("private_key").cloned().unwrap_or(Value::Null),
            "peers": [{ "address": host, "port": crate::util::js_num(port), "public_key": w.get("peer_public_key").cloned().unwrap_or(Value::Null),
                "allowed_ips": ["0.0.0.0/0", "::/0"], "reserved": w.get("reserved").cloned().unwrap_or(Value::Null), "persistent_keepalive_interval": 25 }],
            "domain_resolver": "boot",
        }],
        "inbounds": [
            { "type": "vless", "tag": "remote", "listen": "127.0.0.1", "listen_port": ports.vless,
              "users": users,
              "transport": { "type": "ws", "path": s.get("wsPath").cloned().unwrap_or(Value::Null), "max_early_data": 2048, "early_data_header_name": "Sec-WebSocket-Protocol" } },
            { "type": "mixed", "tag": "local", "listen": "127.0.0.1", "listen_port": ports.local },
            { "type": "socks", "tag": "local-warp", "listen": "127.0.0.1", "listen_port": ports.warp },
            { "type": "socks", "tag": "local-tor", "listen": "127.0.0.1", "listen_port": ports.tor },
            { "type": "socks", "tag": "local-direct", "listen": "127.0.0.1", "listen_port": ports.direct },
        ],
        "outbounds": [
            { "type": "socks", "tag": "tor", "server": "127.0.0.1", "server_port": ports.tor_socks, "version": "5" },
            { "type": "direct", "tag": "direct" },
            { "type": "selector", "tag": "exit", "outbounds": EXITS, "default": exit, "interrupt_exist_connections": false },
            // UDP from remote devices on the Default-exit profile. Never Direct (see the route
            // rules); the server switches it to 'tor' while Tor is the default, and Tor can't
            // carry UDP, so those datagrams fail instead of leaving another way.
            { "type": "selector", "tag": "udp-exit", "outbounds": ["warp", "tor"], "default": udp_exit(exit), "interrupt_exist_connections": false },
        ],
        "route": {
            "rules": rules,
            "final": "exit",
            "default_domain_resolver": "doh",
        },
        "experimental": {
            "clash_api": { "external_controller": format!("127.0.0.1:{}", ports.api), "secret": s.get("apiSecret").cloned().unwrap_or(Value::Null) },
            "cache_file": { "enabled": true, "path": join(&paths.data, "cache.db"), "store_fakeip": false },
        },
    })
}

pub fn torrc(s: &Map<String, Value>, ports: &Ports, paths: &Paths) -> String {
    let mut lines = vec![
        format!("SocksPort 127.0.0.1:{}", ports.tor_socks),
        format!("ControlPort 127.0.0.1:{}", ports.tor_control),
        "CookieAuthentication 1".to_string(),
        format!("DataDirectory {}", join(&paths.data, "tor-data")),
        format!("GeoIPFile {}", join(&join(&paths.bin, "tor-data"), "geoip")),
        format!("GeoIPv6File {}", join(&join(&paths.bin, "tor-data"), "geoip6")),
        "ClientOnly 1".to_string(),
        "AvoidDiskWrites 1".to_string(),
        format!("Log notice file {}", join(&paths.data, "tor.log")),
        "Log notice stdout".to_string(),
    ];
    // Tor reaches its guard through WARP: the home network sees only Cloudflare, and the
    // guard sees a Cloudflare address instead of the home one.
    if truthy(s.get("torOverWarp")) {
        lines.push(format!("Socks5Proxy 127.0.0.1:{}", ports.warp));
    }
    lines.join("\n") + "\n"
}

/// How private an exit is. A switch to a more private default closes the connections still
/// leaving through the less private ones.
pub fn privacy_rank(exit: &str) -> u8 {
    match exit { "tor" => 2, "warp" => 1, _ => 0 }
}

/// The selector changes for a new default exit, in the order to apply them, as
/// (selector, new, old). Moving to Tor sets UDP first; moving away from Tor sets TCP first.
/// Either way remote UDP is never on a less private exit than TCP while the switch is half done.
pub fn exit_plan(new: &str, old_exit: &str, old_udp: &str) -> Vec<(&'static str, String, String)> {
    let tcp = ("exit", new.to_string(), old_exit.to_string());
    let udp = ("udp-exit", udp_exit(new).to_string(), old_udp.to_string());
    let plan = if new == "tor" { vec![udp, tcp] } else { vec![tcp, udp] };
    plan.into_iter().filter(|(_, n, o)| n != o).collect()
}

/// A short fingerprint of the connection links, so the page knows when to fetch them again
/// without the links themselves riding along in every poll.
pub fn links_id(s: &Map<String, Value>) -> String {
    let all: Vec<String> = PROFILES.iter().map(|p| vless_link(s, p)).collect();
    let d = ring::digest::digest(&ring::digest::SHA256, all.join("\n").as_bytes());
    crate::util::hex(&d.as_ref()[..6])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("sphere-vpn-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn test_ports_must_be_nine_and_not_the_live_ones() {
        assert!(Ports::parse("18850,18851,12080,12081,12082,12083,19052,19053,19095").is_ok());
        assert!(Ports::parse("18850,18851").is_err());
        assert!(Ports::parse("18850,18851,12080,12081,12082,12083,19052,19053,x").is_err());
        assert!(Ports::parse("8850,18851,12080,12081,12082,12083,19052,19053,19095").is_err());
    }

    #[test]
    fn a_broken_state_file_is_an_error_not_a_first_run() {
        let d = dir("state");
        let f = d.join("state.json").to_string_lossy().into_owned();
        assert_eq!(read_state(&f).unwrap(), None);
        fs::write(&f, "{\"wsPath\":\"/t/x\"").unwrap();
        assert!(read_state(&f).is_err());
        fs::write(&f, "[1]").unwrap();
        assert!(read_state(&f).is_err());
        fs::write(&f, "\u{feff}{\"wsPath\":\"/t/x\"}").unwrap();
        assert_eq!(read_state(&f).unwrap().unwrap()["wsPath"], "/t/x");
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn load_state_drops_the_warp_token_and_keeps_secrets() {
        let d = dir("load");
        let paths = Paths { data: d.to_string_lossy().into_owned(), bin: String::new(), root: String::new(), gateway_open: None };
        fs::write(paths.state(), r#"{"wsPath":"/t/keep","apiSecret":"s","warp":{"id":"a","token":"t","private_key":"k"}}"#).unwrap();
        let s = load_state(&paths).unwrap();
        assert_eq!(s["wsPath"], "/t/keep");
        assert!(s["warp"].get("token").is_none());
        assert_eq!(s["warp"]["private_key"], "k");
        let _ = fs::remove_dir_all(&d);
    }

    // state.json is the panel's alone; gateway-open.json is readable by the gateway's account.
    #[cfg(unix)]
    #[test]
    fn state_is_private_and_the_gateway_file_is_readable() {
        use std::os::unix::fs::PermissionsExt;
        crate::platform::private_files();
        let d = dir("modes");
        let open = d.join("open").join("gateway-open.json").to_string_lossy().into_owned();
        let paths = Paths { data: d.to_string_lossy().into_owned(), bin: String::new(), root: String::new(), gateway_open: Some(open.clone()) };
        let s = load_state(&paths).unwrap();
        save_state(&paths, &s).unwrap();
        let mode = |p: &str| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&paths.state()), 0o600);
        assert_eq!(mode(&open), 0o644);
        let text = fs::read_to_string(&open).unwrap();
        assert!(text.contains(s["wsPath"].as_str().unwrap()));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn exit_switches_never_leave_udp_less_private_than_tcp() {
        assert_eq!(exit_plan("tor", "warp", "warp"), vec![("udp-exit", "tor".into(), "warp".into()), ("exit", "tor".into(), "warp".into())]);
        assert_eq!(exit_plan("warp", "tor", "tor"), vec![("exit", "warp".into(), "tor".into()), ("udp-exit", "warp".into(), "tor".into())]);
        assert_eq!(exit_plan("direct", "warp", "warp"), vec![("exit", "direct".into(), "warp".into())]);
        assert!(exit_plan("warp", "warp", "warp").is_empty());
        assert!(privacy_rank("tor") > privacy_rank("warp") && privacy_rank("warp") > privacy_rank("direct"));
    }

    #[test]
    fn local_proxies_resolve_names_before_the_loopback_check() {
        let paths = Paths { data: "d".into(), bin: "b".into(), root: "r".into(), gateway_open: None };
        let mut s = Map::new();
        s.insert("exit".into(), Value::from("warp"));
        let c = sing_box_config(&s, &LIVE_PORTS, &paths);
        let rules = c["route"]["rules"].as_array().unwrap();
        let resolve = rules.iter().position(|r| r["action"] == "resolve" && r["inbound"][0] == "local").unwrap();
        let reject = rules.iter().rposition(|r| r["action"] == "reject" && r["inbound"][0] == "local").unwrap();
        assert!(reject == resolve + 1);
        assert!(!rules[resolve]["inbound"].as_array().unwrap().iter().any(|i| i == "local-tor"));
        let to_direct = rules.iter().position(|r| r["outbound"] == "direct").unwrap();
        assert!(reject < to_direct);
    }
}
