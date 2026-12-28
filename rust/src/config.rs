// Settings, secrets and the two generated configs (sing-box.json, torrc). Ported from the
// original Node panel's config.js (removed 2026-12-22; git history has it).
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

/// The profiles that can have ads and trackers blocked, and the internal user a device with the switch on
/// gets instead: the same exit, with the blocklist in front. sing-box tells devices apart only by these, so
/// the switch is per device without a restart. Tor devices are left alone: a Tor user who refuses what
/// others load stands out, and nothing here should look at their names.
pub const BLOCKING: [(&str, &str); 2] = [("auto", "auto-noads"), ("warp", "warp-noads")];

/// The internal user for a device on this profile.
pub fn user_for(profile: &str, adblock: bool) -> &str {
    BLOCKING.iter().find(|(p, _)| adblock && *p == profile).map(|(_, u)| *u).unwrap_or(profile)
}
/// Every internal user that leaves by this profile's exit. A rule that names a profile must name them all,
/// or a device with blocking on would fall through to another exit.
fn users_of(profile: &str) -> Vec<&str> {
    let mut u = vec![user_for(profile, false)];
    if user_for(profile, true) != profile { u.push(user_for(profile, true)); }
    u
}
/// All internal users: the profiles, then the ones with blocking.
pub fn internal_users() -> impl Iterator<Item = &'static str> {
    PROFILES.iter().map(|p| p.name).chain(BLOCKING.iter().map(|(_, u)| *u))
}

/// A program with a login of its own on the task port, and the exit it uses until the page says
/// otherwise (proxies.rs: WARP, Tor or a pool of proxies). The name is its user name there; its password
/// is in state.json under "tasks".
pub struct Task {
    pub name: &'static str,
    pub exit: &'static str,
}
pub const TASKS: [Task; 2] = [Task { name: "subdomainfinder", exit: "warp" }, Task { name: "relays", exit: "warp" }];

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
    pub tor_dns: u16,     // tor.exe's own DNSPort (UDP): lookups from the Tor profile
    pub task: u16,        // HTTP proxy with a password per task (TASKS); hostlink takes it to the cluster
    pub blocked: u16,     // the panel's own counter of what the blocklist refused; Windows picks it at each start.
                          // 0: there is none, and the configuration comes without the blocklist
    pub control: u16,     // where a task asks for its next proxy (proxies::Control); the same goes for it
}

pub const LIVE_PORTS: Ports = Ports { ui: 8850, vless: 8851, local: 2080, warp: 2081, tor: 2082, direct: 2083, tor_socks: 9052, tor_control: 9053, api: 9095, tor_dns: 9054, task: 2084, blocked: 0, control: 0 };

impl Ports {
    /// Every port with a fixed number.
    pub fn fixed(&self) -> [u16; 11] {
        [self.ui, self.vless, self.local, self.warp, self.tor, self.direct, self.tor_socks, self.tor_control, self.api, self.tor_dns, self.task]
    }
    /// SPHERE_VPN_TEST_PORTS (eleven ports, comma separated, in the order above) is for a test
    /// copy next to the live panel; the bool says whether it is set. A list that isn't exactly
    /// eleven ports is refused instead of quietly falling back to the live ones.
    pub fn load() -> Result<(Ports, bool), String> {
        match std::env::var("SPHERE_VPN_TEST_PORTS") {
            Err(_) => Ok((LIVE_PORTS, false)),
            Ok(v) => Ports::parse(&v).map(|p| (p, true)),
        }
    }
    pub fn parse(v: &str) -> Result<Ports, String> {
        let p: Vec<u16> = v.split(',').map(|x| x.trim().parse::<u16>()).collect::<Result<_, _>>()
            .map_err(|_| format!("SPHERE_VPN_TEST_PORTS={v:?} is not a list of ports"))?;
        if p.len() != 11 || p.contains(&0) {
            return Err(format!("SPHERE_VPN_TEST_PORTS needs eleven ports, got {v:?}"));
        }
        let live = [8850, 8851, 2080, 2081, 2082, 2083, 9052, 9053, 9095, 9054, 2084];
        if let Some(x) = p.iter().find(|x| live.contains(x)) {
            return Err(format!("SPHERE_VPN_TEST_PORTS uses port {x}, which the live panel owns"));
        }
        Ok(Ports { ui: p[0], vless: p[1], local: p[2], warp: p[3], tor: p[4], direct: p[5], tor_socks: p[6], tor_control: p[7], api: p[8], tor_dns: p[9], task: p[10], blocked: 0, control: 0 })
    }
}

pub struct Paths {
    pub data: String,   // %LOCALAPPDATA%\sphere-vpn (SPHERE_VPN_DATA overrides)
    pub bin: String,    // <data>\bin (SPHERE_VPN_BIN overrides)
    pub root: String,   // the repo folder (public\, bin.sha256)
}

pub fn join(a: &str, b: &str) -> String {
    format!("{}\\{}", a.trim_end_matches('\\'), b)
}

fn env_path(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty()).map(|v| v.replace('/', "\\").trim_end_matches('\\').to_string())
}

impl Paths {
    /// The live data folder, %LOCALAPPDATA%\sphere-vpn.
    pub fn live_data() -> String {
        join(&env_path("LOCALAPPDATA").unwrap_or_else(|| ".".into()), "sphere-vpn")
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
        // The exe sits in <repo>\dist; SPHERE_VPN_ROOT overrides.
        let root = env_path("SPHERE_VPN_ROOT").unwrap_or_else(|| {
            std::env::current_exe().ok()
                .and_then(|e| e.parent().and_then(|d| d.parent()).map(|r| r.to_string_lossy().into_owned()))
                .unwrap_or_else(|| ".".into())
        });
        let bin = env_path("SPHERE_VPN_BIN").unwrap_or_else(|| join(&data, "bin"));
        Ok(Paths { bin, data, root: root.replace('/', "\\") })
    }
    pub fn state(&self) -> String { join(&self.data, "state.json") }
    pub fn gateway_open(&self) -> String { join(&self.data, "gateway-open.json") }
    pub fn results(&self) -> String { join(&self.data, "results.json") }
    pub fn sing_box_json(&self) -> String { join(&self.data, "sing-box.json") }
    pub fn torrc(&self) -> String { join(&self.data, "torrc") }
    pub fn remote_test(&self) -> String { join(&self.data, "remote-test.json") }
    pub fn proxy_test(&self) -> String { join(&self.data, "proxy-test.json") }
    pub fn proxy_health(&self) -> String { join(&self.data, "proxy-health.json") }
    /// sing-box's cache file, written by versions before 2026-12-24.
    pub fn cache_db(&self) -> String { join(&self.data, "cache.db") }
    pub fn children(&self) -> String { join(&self.data, "children.pids") }
    pub fn history(&self) -> String { join(&self.data, "history.jsonl") }
    pub fn device_stats(&self) -> String { join(&self.data, "device-stats.json") }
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
        for u in internal_users() {
            if !truthy(users.get(u)) {
                users.insert(u.into(), Value::from(uuid_v4()));
            }
        }
    }
    for k in ["tasks", "poolTasks"] {
        if !matches!(s.get(k), Some(Value::Object(_))) { s.insert(k.into(), Value::Object(Map::new())); }
    }
    for t in TASKS.iter() {
        if crate::proxies::password(&s, t).is_none() { crate::proxies::set_password(&mut s, t, rand(24)); }
    }
    let exit = s.get("exit").and_then(Value::as_str).filter(|e| EXITS.contains(e)).unwrap_or("warp").to_string();
    s.insert("exit".into(), Value::from(exit));
    if matches!(s.get("torOverWarp"), None | Some(Value::Null)) {
        s.insert("torOverWarp".into(), Value::Bool(true));
    }
    crate::devices::migrate(&mut s, crate::util::unix_ms(std::time::SystemTime::now()));
    Ok(s)
}

// The gateway lets the websocket path (and the subscription addresses) through without a portal
// session. It reads them from gateway-open.json (its site entry's `openFile`), so they never sit
// in its repo, and it notices a change within about 2 s.
pub fn save_state(paths: &Paths, s: &Map<String, Value>) -> std::io::Result<()> {
    fs::create_dir_all(&paths.data)?;
    write_atomic(Path::new(&paths.state()), pretty(&Value::Object(s.clone())).as_bytes())?;
    let open = json!({ "open": crate::devices::open_paths(s, crate::util::unix_ms(std::time::SystemTime::now())) });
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

/// A vless:// link for this UUID on the public path, named "Spherein · <name>".
pub fn link(s: &Map<String, Value>, uuid: &str, name: &str) -> String {
    let path = format!("{}?ed=2048", str_of(s, "wsPath"));
    let q: Vec<String> = [("encryption", "none"), ("security", "tls"), ("sni", HOST), ("fp", "chrome"), ("alpn", "http/1.1"),
        ("type", "ws"), ("host", HOST), ("path", path.as_str())]
        .iter().map(|(k, v)| format!("{}={}", form_encode(k), form_encode(v))).collect();
    format!("vless://{uuid}@{HOST}:443?{}#{}", q.join("&"), uri_component(&format!("Spherein \u{b7} {name}")))
}

// Addresses a remote device or a task must never reach: private, loopback, link-local, CGNAT,
// "this network", multicast and broadcast. ::ffff:0:0/96 (IPv4-mapped IPv6, e.g.
// ::ffff:127.0.0.1) is refused whole: an IPv4 range never matches its mapped form, and
// whether ip_is_private unmaps first is not something to rely on.
/// The inbounds for programs on this PC (`127.0.0.1:2080-2083`).
const LOCAL_INBOUNDS: [&str; 4] = ["local", "local-warp", "local-tor", "local-direct"];
/// The local inbounds whose names are resolved here (all but Tor-only).
const LOCAL_RESOLVED: [&str; 3] = ["local", "local-warp", "local-direct"];
/// This PC's own loopback, as the local proxies must never reach it.
const LOOPBACK: [&str; 5] = ["127.0.0.0/8", "::1/128", "::ffff:127.0.0.0/104", "0.0.0.0/32", "::/128"];

fn no_way_home(inbound: &str) -> Vec<Value> {
    vec![
        json!({ "inbound": [inbound], "ip_is_private": true, "action": "reject" }),
        json!({ "inbound": [inbound], "ip_cidr": ["0.0.0.0/8", "100.64.0.0/10", "169.254.0.0/16", "224.0.0.0/3", "::/128", "::1/128", "::ffff:0:0/96",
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
    let users: Vec<Value> = internal_users()
        .map(|n| json!({ "name": n, "uuid": s.get("users").and_then(|u| u.get(n)).cloned().unwrap_or(Value::Null) }))
        .collect();
    // A task without a password (never after load_state) gets one nobody knows, not an open door.
    let tasks: Vec<Value> = TASKS.iter()
        .map(|t| json!({ "username": t.name, "password": crate::proxies::password(s, t).unwrap_or_else(|| rand(24)) }))
        .collect();
    let field = |k: &str| w.get(k).and_then(Value::as_str).unwrap_or("undefined").to_string();

    // What the blocklist names and the exceptions don't, for the devices that asked for it.
    let blocking: Vec<&str> = BLOCKING.iter().map(|(_, u)| *u).collect();
    let ads = |more: Value| {
        let mut r = json!({ "type": "logical", "mode": "and", "rules": [{ "auth_user": blocking, "rule_set": "ads" }, { "rule_set": "ads-allow", "invert": true }] });
        if let (Some(r), Value::Object(m)) = (r.as_object_mut(), more) { r.extend(m); }
        r
    };
    // TCP goes to the panel's counter, which ends it. UDP (QUIC) is refused here: the browser then tries TCP,
    // so it is counted once.
    let mut ads_udp = ads(json!({ "action": "reject", "no_drop": true }));
    ads_udp["rules"][0]["network"] = "udp".into();
    let ads_tcp = ads(json!({ "outbound": "blocked" }));

    let mut rules: Vec<Value> = vec![
        // The WARP endpoint is an inbound too: a packet to our own WARP address, from Cloudflare's
        // side or from a device's own tunnel, comes in here, and sing-box rewrites that address to
        // 127.0.0.1. Without this rule it would leave by the default exit, with Direct to this PC.
        json!({ "inbound": ["warp"], "action": "reject" }),
        // Before the sniffer: after it, a domain rule sees the Host or SNI in the request instead
        // of the name asked for, and "localhost" with another Host got through.
        json!({ "domain": ["localhost"], "domain_suffix": [".localhost"], "action": "reject" }),
        // By the name asked for, for the same reason. Missed here, it would be refused as a lookup further
        // down, and sing-box writes a failed lookup to its log, with the name.
        ads_udp.clone(),
        ads_tcp.clone(),
        json!({ "action": "sniff" }),
        // A device's own DNS packets (over UDP or TCP, to any resolver) are answered by the servers
        // under "dns" below, which its profile picks.
        json!({ "protocol": "dns", "action": "hijack-dns" }),
    ];
    // Tasks come first and leave no way on: each one by its own exit, whatever the default exit is, and
    // never to a private address, typed or behind a name. The last rule refuses what none matched, so
    // a task can't fall through to the rules for devices, which look at user names too.
    for t in TASKS.iter().filter(|_| ports.control != 0) {
        // A task asking the panel for its next proxy. sing-box signs in there as that task.
        rules.push(json!({ "inbound": ["tasks"], "auth_user": [t.name], "domain": [crate::proxies::CONTROL_HOST], "outbound": format!("control-{}", t.name) }));
    }
    rules.extend(no_way_home("tasks"));
    rules.push(json!({ "inbound": ["tasks"], "action": "resolve" }));
    rules.extend(no_way_home("tasks"));
    for t in TASKS.iter() {
        rules.push(json!({ "inbound": ["tasks"], "auth_user": [t.name], "outbound": crate::proxies::selector(t) }));
    }
    rules.push(json!({ "inbound": ["tasks"], "action": "reject" }));
    // Nothing that comes in over the tunnel may reach this PC or the home network.
    // Literal addresses are checked first; then the Tor profile leaves with its
    // hostname unresolved (the Tor exit resolves it and refuses private ranges);
    // everything else is resolved here and checked again, so a public name that
    // points at 127.0.0.1 or 192.168.x.x can't get through.
    rules.extend(no_way_home("remote"));
    // Ads and trackers again, by the name the sniffer found: a phone in VPN mode connects to addresses.
    rules.push(ads_udp);
    rules.push(ads_tcp);
    // The proxies for this PC (2080-2083) have no password: any program here, or a web page
    // that makes the browser fetch http://127.0.0.1:2080/, can use them. They never carry a
    // connection back to this PC's own loopback, so a request can't loop through sing-box into
    // itself (or into another local service) over Direct. Nothing needs a proxy to reach localhost.
    rules.push(json!({ "inbound": LOCAL_INBOUNDS, "ip_cidr": LOOPBACK, "action": "reject" }));
    // That rule sees only what the program typed. A public name that points at 127.0.0.1 would
    // still get through Direct, so names are resolved here (see "dns" below) and the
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
    rules.extend(no_way_home("remote"));
    rules.push(json!({ "inbound": ["remote"], "network": "udp", "auth_user": users_of("auto"), "outbound": "udp-exit" }));
    rules.push(json!({ "inbound": ["remote"], "network": "udp", "outbound": "warp" }));
    rules.push(json!({ "inbound": ["local-warp"], "outbound": "warp" }));
    rules.push(json!({ "inbound": ["local-tor"], "outbound": "tor" }));
    rules.push(json!({ "inbound": ["local-direct"], "outbound": "direct" }));
    rules.push(json!({ "auth_user": users_of("warp"), "outbound": "warp" }));

    let mut config = json!({
        "log": { "level": "warn", "timestamp": true, "output": join(&paths.data, "sing-box.log") },
        "dns": {
            // Lookups for WARP and Direct traffic go over DNS-over-HTTPS through WARP, so the home
            // network never sees them. Lookups that follow the default exit (the Default-exit
            // profile and 2080) take the udp-exit selector: Tor while Tor is the default, else
            // WARP. The Tor profile and 2082 pass hostnames to Tor as they are; the DNS packets
            // such a device sends itself go to Tor's own DNSPort, so a Tor exit resolves both.
            // No server stands in for another: while Tor is down, its lookups fail.
            "servers": [
                { "type": "https", "tag": "doh", "server": "1.1.1.1", "detour": "warp" },
                { "type": "https", "tag": "doh-default", "server": "1.1.1.1", "detour": "udp-exit" },
                { "type": "udp", "tag": "tor-dns", "server": "127.0.0.1", "server_port": ports.tor_dns },
                { "type": "local", "tag": "boot" },
                // The panel's counter: it knows no name, and answers so.
                { "type": "udp", "tag": "blocked", "server": "127.0.0.1", "server_port": ports.blocked },
            ],
            "rules": [
                // DNSPort knows only A, AAAA and PTR. "No such record" for the HTTPS and SVCB
                // records phones and browsers ask for with every name makes them use the address.
                { "auth_user": ["tor"], "query_type": ["HTTPS", "SVCB"], "action": "predefined", "rcode": "NOERROR" },
                { "inbound": ["local-tor"], "query_type": ["HTTPS", "SVCB"], "action": "predefined", "rcode": "NOERROR" },
                { "auth_user": ["tor"], "action": "route", "server": "tor-dns" },
                { "inbound": ["local-tor"], "action": "route", "server": "tor-dns" },
                // Onion names mean nothing to an ordinary resolver, and must not be shown to one.
                { "domain_suffix": [".onion"], "action": "predefined", "rcode": "NXDOMAIN" },
                ads(json!({ "action": "route", "server": "blocked", "disable_cache": true })),
                { "auth_user": users_of("auto"), "action": "route", "server": "doh-default" },
                { "inbound": ["local"], "action": "route", "server": "doh-default" },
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
              "transport": { "type": "ws", "path": crate::devices::internal_path(s), "max_early_data": 2048, "early_data_header_name": "Sec-WebSocket-Protocol" } },
            { "type": "mixed", "tag": "local", "listen": "127.0.0.1", "listen_port": ports.local },
            { "type": "socks", "tag": "local-warp", "listen": "127.0.0.1", "listen_port": ports.warp },
            { "type": "socks", "tag": "local-tor", "listen": "127.0.0.1", "listen_port": ports.tor },
            { "type": "socks", "tag": "local-direct", "listen": "127.0.0.1", "listen_port": ports.direct },
            // HTTP only, so there is no UDP to send. Nothing gets in without a task's name and password.
            { "type": "http", "tag": "tasks", "listen": "127.0.0.1", "listen_port": ports.task, "users": tasks },
        ],
        "outbounds": [
            { "type": "socks", "tag": "tor", "server": "127.0.0.1", "server_port": ports.tor_socks, "version": "5" },
            { "type": "direct", "tag": "direct" },
            // Not an exit: the panel's counter, which takes what the blocklist refuses and closes it.
            { "type": "socks", "tag": "blocked", "server": "127.0.0.1", "server_port": ports.blocked, "version": "5" },
            { "type": "selector", "tag": "exit", "outbounds": EXITS, "default": exit, "interrupt_exist_connections": false },
            // UDP from remote devices on the Default-exit profile. Never Direct (see the route
            // rules); the server switches it to 'tor' while Tor is the default, and Tor can't
            // carry UDP, so those datagrams fail instead of leaving another way.
            { "type": "selector", "tag": "udp-exit", "outbounds": ["warp", "tor"], "default": udp_exit(exit), "interrupt_exist_connections": false },
        ],
        "route": {
            "rules": rules,
            // Both files are watched: sing-box takes a new list or exception while it runs. A broken one
            // would keep it from starting, so blocklist::ensure() comes before every start.
            "rule_set": [
                { "type": "local", "tag": "ads", "format": "binary", "path": crate::blocklist::list_file(paths) },
                { "type": "local", "tag": "ads-allow", "format": "source", "path": crate::blocklist::allow_file(paths) },
            ],
            "final": "exit",
            "default_domain_resolver": "doh",
        },
        "experimental": {
            "clash_api": { "external_controller": format!("127.0.0.1:{}", ports.api), "secret": s.get("apiSecret").cloned().unwrap_or(Value::Null) },
            // No cache_file: it would remember the selectors' last position and prefer it to the
            // "default" here. This file is rewritten with every switch, so it alone decides
            // which exit a restarted sing-box starts on.
        },
    });
    if ports.blocked == 0 {
        // Better a VPN that lets ads through than none.
        let mut drop = |at: &str, is: &dyn Fn(&Value) -> bool| if let Some(l) = config.pointer_mut(at).and_then(Value::as_array_mut) { l.retain(|v| !is(v)); };
        let ads = |v: &Value| v["rules"][0]["rule_set"] == "ads";
        let counter = |v: &Value| v["tag"] == "blocked";
        drop("/route/rules", &ads);
        drop("/dns/rules", &ads);
        drop("/dns/servers", &counter);
        drop("/outbounds", &counter);
        drop("/route/rule_set", &|_| true);
    }
    if let Some(o) = config["outbounds"].as_array_mut() {
        o.extend(crate::proxies::outbounds(s));
        if ports.control != 0 { o.extend(TASKS.iter().map(|t| json!({ "type": "socks", "tag": format!("control-{}", t.name), "server": "127.0.0.1", "server_port": ports.control, "version": "5",
            "username": t.name, "password": s.get("controlSecret").cloned().unwrap_or(Value::Null) }))); }
    }
    config
}

pub fn save_sing_box(paths: &Paths, s: &Map<String, Value>, ports: &Ports) -> std::io::Result<()> {
    write_atomic(Path::new(&paths.sing_box_json()), pretty(&sing_box_config(s, ports, paths)).as_bytes())
}

pub fn torrc(s: &Map<String, Value>, ports: &Ports, paths: &Paths) -> String {
    let mut lines = vec![
        format!("SocksPort 127.0.0.1:{}", ports.tor_socks),
        format!("ControlPort 127.0.0.1:{}", ports.tor_control),
        // Answers the DNS packets of Tor-profile devices (sing-box sends them here).
        format!("DNSPort 127.0.0.1:{}", ports.tor_dns),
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
    lines.extend(crate::tor::torrc_lines(&crate::tor::from_state(s), paths));
    lines.join("\n") + "\n"
}

/// How private an exit is. A switch to a more private default closes the connections still
/// leaving through the less private ones.
pub fn privacy_rank(exit: &str) -> u8 {
    match exit { "tor" => 2, "warp" => 1, _ => 0 }
}

/// The ids of the connections (sing-box's /connections answer) that went out through the
/// default-exit selectors on an exit less private than `exit`.
pub fn less_private(connections: &Value, exit: &str) -> Vec<String> {
    let mut ids = Vec::new();
    for x in connections.get("connections").and_then(Value::as_array).into_iter().flatten() {
        let chains: Vec<&str> = x.get("chains").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).collect();
        let via_default = chains.iter().any(|c| *c == "exit" || *c == "udp-exit");
        let leaf = chains.first().copied().unwrap_or("");
        let Some(id) = x.get("id").and_then(Value::as_str) else { continue };
        if via_default && EXITS.contains(&leaf) && privacy_rank(leaf) < privacy_rank(exit)
            && !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') { ids.push(id.to_string()); }
    }
    ids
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
    fn test_ports_must_be_eleven_and_not_the_live_ones() {
        assert!(Ports::parse("18850,18851,12080,12081,12082,12083,19052,19053,19095,19054,12084").is_ok());
        assert!(Ports::parse("18850,18851,12080,12081,12082,12083,19052,19053,19095,19054,2084").is_err());
        assert!(Ports::parse("18850,18851,12080,12081,12082,12083,19052,19053,19095,19054").is_err());
        assert!(Ports::parse("18850,18851").is_err());
        assert!(Ports::parse("18850,18851,12080,12081,12082,12083,19052,19053,19095,19054,x").is_err());
        assert!(Ports::parse("8850,18851,12080,12081,12082,12083,19052,19053,19095,19054,12084").is_err());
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
        let paths = Paths { data: d.to_string_lossy().into_owned(), bin: String::new(), root: String::new() };
        fs::write(paths.state(), r#"{"wsPath":"/t/keep","apiSecret":"s","warp":{"id":"a","token":"t","private_key":"k"}}"#).unwrap();
        let s = load_state(&paths).unwrap();
        assert_eq!(s["wsPath"], "/t/keep");
        assert!(s["warp"].get("token").is_none());
        assert_eq!(s["warp"]["private_key"], "k");
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn every_task_gets_a_password_once_and_keeps_it() {
        let d = dir("tasks");
        let paths = Paths { data: d.to_string_lossy().into_owned(), bin: String::new(), root: String::new() };
        let s = load_state(&paths).unwrap();
        let p = s["tasks"]["subdomainfinder"].as_str().unwrap().to_string();
        assert!(p.len() >= 32);
        // A task added later gets its own, and the ones that were there keep theirs.
        let mut before = s.clone();
        before["tasks"].as_object_mut().unwrap().remove("relays");
        save_state(&paths, &before).unwrap();
        let s = load_state(&paths).unwrap();
        assert!(s["tasks"]["relays"].as_str().unwrap().len() >= 32 && s["tasks"]["relays"] != p.as_str());
        assert_eq!(s["tasks"]["subdomainfinder"], p.as_str());
        save_state(&paths, &s).unwrap();
        assert_eq!(load_state(&paths).unwrap()["tasks"], s["tasks"]);
        // Without one the port is not open to everybody.
        let c = sing_box_config(&Map::new(), &LIVE_PORTS, &paths);
        let i = c["inbounds"].as_array().unwrap().iter().find(|i| i["tag"] == "tasks").unwrap().clone();
        assert!(i["users"].as_array().unwrap().iter().all(|u| u["password"].as_str().unwrap().len() >= 32));
        // sing-box takes an empty list of users for "no password needed", and rules match by user name:
        // a task must not share one with a device profile.
        assert!(!TASKS.is_empty() && TASKS.iter().all(|t| internal_users().all(|u| u != t.name)));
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
    fn every_rule_for_a_profile_covers_its_devices_with_blocking() {
        let paths = Paths { data: "d".into(), bin: "b".into(), root: "r".into() };
        let c = sing_box_config(&Map::new(), &LIVE_PORTS, &paths);
        assert_eq!(c["inbounds"][0]["users"].as_array().unwrap().len(), PROFILES.len() + BLOCKING.len());
        for r in c["route"]["rules"].as_array().unwrap().iter().chain(c["dns"]["rules"].as_array().unwrap()) {
            let Some(users) = r["auth_user"].as_array() else { continue };
            for (p, u) in BLOCKING { assert_eq!(users.iter().any(|x| x == p), users.iter().any(|x| x == u), "{r}"); }
        }
        assert!(BLOCKING.iter().all(|(p, _)| *p != "tor"));
        assert_eq!((user_for("tor", true), user_for("warp", true), user_for("warp", false)), ("tor", "warp-noads", "warp"));
    }

    /// Without the counter nothing may point at it, or sing-box would not start.
    #[test]
    fn without_the_counter_the_configuration_has_no_blocklist() {
        let paths = Paths { data: "d".into(), bin: "b".into(), root: "r".into() };
        let of = |blocked| sing_box_config(&Map::new(), &Ports { blocked, ..LIVE_PORTS }, &paths);
        let (with, without) = (of(1), of(0));
        for w in ["\"blocked\"", "\"ads\"", "ads-allow"] { assert!(with.to_string().contains(w) && !without.to_string().contains(w), "{w}"); }
        let len = |c: &Value, at: &str| c.pointer(at).unwrap().as_array().unwrap().len();
        for (at, n) in [("/route/rules", 4), ("/dns/rules", 1), ("/dns/servers", 1), ("/outbounds", 1), ("/route/rule_set", 2)] { assert_eq!(len(&with, at) - len(&without, at), n, "{at}"); }
    }

    #[test]
    fn local_proxies_resolve_names_before_the_loopback_check() {
        let paths = Paths { data: "d".into(), bin: "b".into(), root: "r".into() };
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
