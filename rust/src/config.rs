// Settings, secrets and the two generated configs (sing-box.json, torrc). A port of
// src/config.js: with the same state.json it writes the same bytes.
//
// Everything secret lives in %LOCALAPPDATA%\sphere-vpn\state.json, never in the repo:
// the WARP WireGuard key, the per-profile VLESS UUIDs, the secret websocket path and
// the sing-box controller secret.
use std::fs;
use std::path::Path;

use serde_json::{json, Map, Value};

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

impl Ports {
    // SPHERE_VPN_TEST_PORTS (nine ports, comma separated, in the order above) is for a test
    // copy next to the live panel. Unset, the ports are the fixed ones.
    pub fn load() -> Ports {
        let d = Ports { ui: 8850, vless: 8851, local: 2080, warp: 2081, tor: 2082, direct: 2083, tor_socks: 9052, tor_control: 9053, api: 9095 };
        let Ok(v) = std::env::var("SPHERE_VPN_TEST_PORTS") else { return d };
        let p: Vec<u16> = v.split(',').filter_map(|x| x.trim().parse().ok()).collect();
        if p.len() != 9 {
            return d;
        }
        Ports { ui: p[0], vless: p[1], local: p[2], warp: p[3], tor: p[4], direct: p[5], tor_socks: p[6], tor_control: p[7], api: p[8] }
    }
}

pub struct Paths {
    pub data: String,   // %LOCALAPPDATA%\sphere-vpn
    pub bin: String,    // <data>\bin
    pub root: String,   // the repo folder (public\, bin.sha256)
}

pub fn join(a: &str, b: &str) -> String {
    format!("{}\\{}", a.trim_end_matches('\\'), b)
}

impl Paths {
    pub fn load() -> Paths {
        let local = std::env::var("LOCALAPPDATA").ok().filter(|v| !v.is_empty()).unwrap_or_else(|| ".".into()).replace('/', "\\");
        let data = join(&local, "sphere-vpn");
        // The exe sits in <repo>\dist; SPHERE_VPN_ROOT overrides.
        let root = std::env::var("SPHERE_VPN_ROOT").ok().filter(|v| !v.is_empty()).unwrap_or_else(|| {
            std::env::current_exe().ok()
                .and_then(|e| e.parent().and_then(|d| d.parent()).map(|r| r.to_string_lossy().into_owned()))
                .unwrap_or_else(|| ".".into())
        });
        Paths { bin: join(&data, "bin"), data, root: root.replace('/', "\\") }
    }
    pub fn state(&self) -> String { join(&self.data, "state.json") }
    pub fn gateway_open(&self) -> String { join(&self.data, "gateway-open.json") }
    pub fn results(&self) -> String { join(&self.data, "results.json") }
    pub fn sing_box_json(&self) -> String { join(&self.data, "sing-box.json") }
    pub fn torrc(&self) -> String { join(&self.data, "torrc") }
}

fn rand(n: usize) -> String {
    b64url(&rand_bytes(n))
}
pub fn new_ws_path() -> String {
    format!("/t/{}", rand(18))
}

pub fn load_state(paths: &Paths) -> Map<String, Value> {
    let mut s = match fs::read_to_string(paths.state()).ok().and_then(|t| serde_json::from_str::<Value>(&t).ok()) {
        Some(Value::Object(m)) => m,
        _ => Map::new(),
    };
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
    s
}

// The gateway lets the websocket path through without a portal session. It reads the
// path from gateway-open.json (its site entry's `openFile`), so the path never sits in its repo.
pub fn save_state(paths: &Paths, s: &Map<String, Value>) -> std::io::Result<()> {
    fs::create_dir_all(&paths.data)?;
    write_atomic(Path::new(&paths.state()), pretty(&Value::Object(s.clone())).as_bytes())?;
    let open = json!({ "open": [s.get("wsPath").cloned().unwrap_or(Value::Null)] });
    write_atomic(Path::new(&paths.gateway_open()), (serde_json::to_string(&open).unwrap_or_default() + "\n").as_bytes())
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
    rules.push(json!({ "inbound": LOCAL_INBOUNDS, "ip_cidr": ["127.0.0.0/8", "::1/128", "::ffff:127.0.0.0/104", "0.0.0.0/32", "::/128"],
        "domain": ["localhost"], "domain_suffix": [".localhost"], "action": "reject" }));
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
