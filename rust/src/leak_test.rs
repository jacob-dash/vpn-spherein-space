// The leak test: runs the pinned sing-box on the configuration this code generates, sends every
// kind of traffic a device or a local program can send, and checks which exit each piece left by.
//
//   device sing-box --VLESS--> the generated config --+-- WARP: a second sing-box as the WireGuard peer --> recorder "warp"
//   (one SOCKS port per profile)                      +-- Tor: a fake SOCKS port and DNSPort -----------> recorder "tor", "tor-dns"
//   the task port 2084 ----------------------------->+
//     (on a pool: made-up proxies, reached through the fake WARP) --------------------------> recorder "proxy-a", "-b", "-c"
//   local proxies 2080-2083 ------------------------->+-- Direct: a fake SOCKS outbound ----------------> recorder "direct"
//                                                     `-- this PC's own resolver: a fake --------------> recorder "home"
//
// Everything is on loopback with throwaway keys, users and ports: nothing reaches the internet or
// the live panel. The generated config is changed in three places only (fakes()): the Direct outbound
// and this PC's own resolver become recorders, and the fake DNS-over-HTTPS resolver's certificate is trusted.
//
// Every probe has its own number, carried in the address, port or name it asks for, so a late or
// indirect leak is still matched to the probe that caused it. The verdict comes at the end, from
// everything the recorders saw.
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::windows::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{json, Map, Value};

use crate::blocklist;
use crate::config::{self, internal_users, join, Paths, Ports};
use crate::probe::NO_WINDOW;
use crate::proxies;

const LOCAL: Ipv4Addr = Ipv4Addr::LOCALHOST;
const WARP_V4: &str = "172.16.0.2";
const WARP_V6: &str = "2606:4700:110:8a::2";
/// The WARP endpoint's name (it points at 127.0.0.1): the one name the home resolver may see. Probe 0.
const WARP_HOST: &str = "lo4-0.example.net";
const WAIT: Duration = Duration::from_millis(2500);

// ------------------------------------------------------------------ DNS ----
const A: u16 = 1;
const TXT: u16 = 16;
const AAAA: u16 = 28;
const HTTPS: u16 = 65;

fn query(name: &str, qtype: u16) -> Vec<u8> {
    let mut q = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for l in name.split('.') { q.push(l.len() as u8); q.extend(l.as_bytes()); }
    q.push(0);
    q.extend(qtype.to_be_bytes());
    q.extend([0, 1]);
    q
}

/// The question of a DNS message: (name, type, where the question ends).
fn question(m: &[u8]) -> Option<(String, u16, usize)> {
    let (mut i, mut name) = (12, String::new());
    loop {
        let n = *m.get(i)? as usize;
        i += 1;
        if n == 0 { break; }
        if n > 63 { return None; }
        if !name.is_empty() { name.push('.'); }
        name.push_str(std::str::from_utf8(m.get(i..i + n)?).ok()?);
        i += n;
    }
    let t = m.get(i..i + 4)?;
    Some((name.to_ascii_lowercase(), u16::from_be_bytes([t[0], t[1]]), i + 4))
}

fn public4(n: u16) -> Ipv4Addr { let b = n.to_be_bytes(); Ipv4Addr::new(45, 0, b[0], b[1]) }
fn public6(n: u16) -> Ipv6Addr { Ipv6Addr::new(0x2a0f, 1, 0, 0, 0, 0, 0, n) }

/// What a name in the test zone points at: "<kind>-<probe number>.example.net".
fn zone(name: &str) -> Vec<IpAddr> {
    let (kind, rest) = name.split_once('-').unwrap_or((name, ""));
    let n = rest.split('.').next().and_then(|x| x.parse().ok()).unwrap_or(0);
    let ips: Vec<&str> = match kind {
        "pub" => return vec![public4(n).into(), public6(n).into()],
        "six" => return vec![public6(n).into()],
        "mix" => return vec![public4(n).into(), LOCAL.into()],
        "gate" => vec!["50.0.0.3"],
        "lo4" => vec!["127.0.0.1"],
        "lan" => vec!["192.168.1.1"],
        "cgn" => vec!["100.64.0.1"],
        "lo6" => vec!["::1"],
        "ula" => vec!["fd00::1"],
        "map" => vec!["::ffff:127.0.0.1"],
        _ => vec![],
    };
    ips.iter().map(|x| x.parse().unwrap()).collect()
}

fn dns_answer(q: &[u8], notimp: bool) -> Vec<u8> {
    let Some((name, t, end)) = question(q) else { return Vec::new() };
    let ips: Vec<IpAddr> = zone(&name).into_iter().filter(|ip| (t == A && ip.is_ipv4()) || (t == AAAA && ip.is_ipv6())).collect();
    let rcode = if notimp && t != A && t != AAAA { 4 } else { 0 };
    let mut r = vec![q[0], q[1], 0x81, 0x80 | rcode, 0, 1, 0, ips.len() as u8, 0, 0, 0, 0];
    r.extend(&q[12..end]);
    for ip in ips {
        r.extend([0xc0, 12]);
        r.extend(t.to_be_bytes());
        r.extend([0, 1, 0, 0, 0, 60]);
        match ip {
            IpAddr::V4(a) => { r.extend([0, 4]); r.extend(a.octets()); }
            IpAddr::V6(a) => { r.extend([0, 16]); r.extend(a.octets()); }
        }
    }
    r
}

// ------------------------------------------------------------- recorders ----
#[derive(Clone, Debug, PartialEq)]
enum What { Tcp, Udp, Dns }

#[derive(Clone, Debug)]
struct Event { at: Instant, via: &'static str, what: What, host: String, port: u16 }

#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<Event>>>, /* the made-up proxies that are dead */ Arc<Mutex<HashSet<&'static str>>>, /* and those sing-box checked */ Arc<Mutex<HashSet<&'static str>>>);
impl Log {
    fn add(&self, via: &'static str, what: What, host: String, port: u16) {
        self.0.lock().unwrap().push(Event { at: Instant::now(), via, what, host, port });
    }
}

/// The probe an event belongs to, from the name, address or port it carries.
fn probe_of(e: &Event) -> Option<u16> {
    if let Ok(ip) = e.host.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(a) if a.octets()[0] == 45 => return Some(u16::from_be_bytes([a.octets()[2], a.octets()[3]])),
            IpAddr::V6(a) if a.segments()[0] == 0x2a0f => return Some(a.segments()[7]),
            _ => {}
        }
    } else if let Some(n) = e.host.split_once('-').and_then(|(_, r)| r.split('.').next()?.parse().ok()) {
        return Some(n);
    }
    (e.port >= 20000).then(|| e.port - 20000)
}

/// A server that can be stopped (its ports closed) and started again on the same ports.
struct Fake { stop: Arc<AtomicBool>, up: Vec<std::thread::JoinHandle<()>> }
impl Fake {
    fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        for t in self.up.drain(..) { let _ = t.join(); }
    }
}
impl Drop for Fake { fn drop(&mut self) { self.stop(); } }

type Tls = Arc<rustls::ServerConfig>;

/// A SOCKS5 server that answers every connection itself and records where it was meant to go.
/// Connections to 1.1.1.1:443 get the fake DNS-over-HTTPS resolver. `udp`: whether UDP ASSOCIATE
/// works (Tor refuses it).
fn socks_server(port: u16, via: &'static str, udp: bool, tls: Tls, log: Log) -> Fake {
    let stop = Arc::new(AtomicBool::new(false));
    let l = TcpListener::bind((LOCAL, port)).unwrap();
    l.set_nonblocking(true).unwrap();
    let s2 = stop.clone();
    let t = std::thread::spawn(move || {
        while !s2.load(Ordering::SeqCst) {
            match l.accept() {
                Ok((c, _)) => {
                    let (tls, log, stop) = (tls.clone(), log.clone(), s2.clone());
                    let _ = c.set_nonblocking(false);
                    std::thread::spawn(move || { let _ = socks_conn(c, via, udp, tls, log, stop); });
                }
                Err(_) => std::thread::sleep(Duration::from_millis(5)),
            }
        }
    });
    Fake { stop, up: vec![t] }
}

fn read_addr(r: &mut impl Read) -> std::io::Result<(String, u16)> {
    let mut t = [0u8; 1];
    r.read_exact(&mut t)?;
    let host = match t[0] {
        1 => { let mut b = [0u8; 4]; r.read_exact(&mut b)?; Ipv4Addr::from(b).to_string() }
        4 => { let mut b = [0u8; 16]; r.read_exact(&mut b)?; Ipv6Addr::from(b).to_string() }
        _ => { r.read_exact(&mut t)?; let mut b = vec![0u8; t[0] as usize]; r.read_exact(&mut b)?; String::from_utf8_lossy(&b).to_ascii_lowercase() }
    };
    let mut p = [0u8; 2];
    r.read_exact(&mut p)?;
    Ok((host, u16::from_be_bytes(p)))
}

fn write_addr(host: &str, port: u16) -> Vec<u8> {
    let mut o = Vec::new();
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(a)) => { o.push(1); o.extend(a.octets()); }
        Ok(IpAddr::V6(a)) => { o.push(4); o.extend(a.octets()); }
        Err(_) => { o.extend([3, host.len() as u8]); o.extend(host.as_bytes()); }
    }
    o.extend(port.to_be_bytes());
    o
}

fn socks_conn(mut c: TcpStream, via: &'static str, udp: bool, tls: Tls, log: Log, stop: Arc<AtomicBool>) -> std::io::Result<()> {
    c.set_read_timeout(Some(Duration::from_secs(20)))?;
    let mut h = [0u8; 2];
    c.read_exact(&mut h)?;
    let mut m = vec![0u8; h[1] as usize];
    c.read_exact(&mut m)?;
    c.write_all(&[5, 0])?;
    let mut r = [0u8; 3];
    c.read_exact(&mut r)?;
    let (host, port) = read_addr(&mut c)?;
    if r[1] == 3 {
        if !udp { return c.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]); }
        let u = UdpSocket::bind((LOCAL, 0))?;
        u.set_read_timeout(Some(Duration::from_millis(200)))?;
        let mut ok = vec![5, 0, 0];
        ok.extend(write_addr("127.0.0.1", u.local_addr()?.port()));
        c.write_all(&ok)?;
        c.set_nonblocking(true)?;
        let mut b = [0u8; 4096];
        loop {
            // The association lasts as long as its TCP connection.
            if stop.load(Ordering::SeqCst) || matches!(c.read(&mut [0u8; 1]), Ok(0)) { return Ok(()); }
            let Ok((n, from)) = u.recv_from(&mut b) else { continue };
            let mut p = &b[3..n];
            let (host, port) = read_addr(&mut p)?;
            log.add(via, What::Udp, host.clone(), port);
            let mut o = vec![0, 0, 0];
            o.extend(write_addr(&host, port));
            o.extend(format!("VIA {via}").as_bytes());
            u.send_to(&o, from)?;
        }
    }
    c.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])?;
    if host == "1.1.1.1" && port == 443 { return doh(c, via, tls, log, stop); }
    // The made-up proxies are found behind WARP only: seen from another exit they are a leak like any other.
    if via == "warp" && host == "1.1.1.1" && port == 80 {   // the panel asking whether WARP itself answers
        let _ = c.read(&mut [0u8; 4096])?;
        return c.write_all(b"HTTP/1.1 200 OK\r\nconnection: close\r\n\r\nip=1.2.3.4\nloc=US\nwarp=on\n");
    }
    if via == "warp" && host.starts_with("50.0.0.") { return proxy_conn(c, &host, port, tls, log, stop); }
    record(c, via, host, port, log, stop)
}

fn record(mut c: TcpStream, via: &'static str, host: String, port: u16, log: Log, stop: Arc<AtomicBool>) -> std::io::Result<()> {
    log.add(via, What::Tcp, host, port);
    let mut b = [0u8; 2048];
    while !stop.load(Ordering::SeqCst) {
        if c.read(&mut b)? == 0 { break; }
        c.write_all(format!("VIA {via}").as_bytes())?;
    }
    Ok(())
}

/// The made-up proxies: (name, address, port, HTTP instead of SOCKS5, password; the name is "me").
const PROXIES: [(&str, &str, u16, bool, &str); 3] = [("proxy-a", "50.0.0.1", 1080, false, "pass-a"), ("proxy-b", "50.0.0.2", 8080, true, "pass-b"), ("proxy-c", "50.0.0.3", 1080, false, "pass-c")];

fn proxy_conn(mut c: TcpStream, host: &str, port: u16, tls: Tls, log: Log, stop: Arc<AtomicBool>) -> std::io::Result<()> {
    use base64::Engine;
    let Some(&(name, _, _, http, pass)) = PROXIES.iter().find(|p| p.1 == host && p.2 == port) else { return Ok(()) };
    if log.1.lock().unwrap().contains(name) { return Ok(()); }
    let (host, port) = if http {
        let mut head = Vec::new();
        let mut b = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") { c.read_exact(&mut b)?; head.push(b[0]); }
        let head = String::from_utf8_lossy(&head).into_owned();
        let login = format!("basic {}", base64::engine::general_purpose::STANDARD.encode(format!("me:{pass}")));
        let fine = head.lines().any(|l| l.split_once(':').is_some_and(|(k, v)| k.eq_ignore_ascii_case("proxy-authorization") && v.trim().replacen("Basic", "basic", 1) == login));
        let to = head.strip_prefix("CONNECT ").and_then(|h| h.split(' ').next()).and_then(|h| h.rsplit_once(':')).map(|(h, p)| (h.trim_matches(['[', ']']).to_string(), p.parse().unwrap_or(0)));
        let (true, Some(to)) = (fine, to) else { return c.write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\ncontent-length: 0\r\n\r\n") };
        c.write_all(b"HTTP/1.1 200 OK\r\n\r\n")?;
        to
    } else {
        let some = |c: &mut TcpStream| -> std::io::Result<Vec<u8>> { let mut n = [0u8; 1]; c.read_exact(&mut n)?; let mut b = vec![0u8; n[0] as usize]; c.read_exact(&mut b)?; Ok(b) };
        c.read_exact(&mut [0u8; 1])?;
        if !some(&mut c)?.contains(&2) { return c.write_all(&[5, 255]); }
        c.write_all(&[5, 2])?;
        c.read_exact(&mut [0u8; 1])?;
        let login = (some(&mut c)?, some(&mut c)?);
        if login != (b"me".to_vec(), pass.as_bytes().to_vec()) { return c.write_all(&[1, 1]); }
        c.write_all(&[1, 0])?;
        let mut r = [0u8; 3];
        c.read_exact(&mut r)?;
        let to = read_addr(&mut c)?;
        if r[1] != 1 { return c.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]); }
        c.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])?;
        to
    };
    // The page the panel tests a proxy with: over TLS for sing-box's own check, plain for the full test.
    let trace = format!("HTTP/1.1 200 OK\r\nconnection: close\r\n\r\nip={host}\nloc=NL\ncolo=AMS\nwarp=off\ntag={name}\n");
    let mut b = [0u8; 4096];
    match (host.as_str(), port) {
        ("1.1.1.1", 443) => {
            log.2.lock().unwrap().insert(name);
            let mut t = rustls::ServerConnection::new(tls).map_err(std::io::Error::other)?;
            let mut s = rustls::Stream::new(&mut t, &mut c);
            let _ = s.read(&mut b)?;
            s.write_all(trace.as_bytes())?;
            s.flush()
        }
        ("1.1.1.1", 80) => { let _ = c.read(&mut b)?; c.write_all(trace.as_bytes()) }
        _ => record(c, name, host, port, log, stop),
    }
}

fn doh(mut c: TcpStream, via: &'static str, tls: Tls, log: Log, stop: Arc<AtomicBool>) -> std::io::Result<()> {
    let mut t = rustls::ServerConnection::new(tls).map_err(std::io::Error::other)?;
    let mut s = rustls::Stream::new(&mut t, &mut c);
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let end = loop {
            if let Some(e) = crate::find(&buf, b"\r\n\r\n") { break e; }
            let n = s.read(&mut chunk)?;
            if n == 0 || stop.load(Ordering::SeqCst) { return Ok(()); }
            buf.extend(&chunk[..n]);
        };
        let head = String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
        let len: usize = head.lines().find_map(|l| l.strip_prefix("content-length:")).and_then(|v| v.trim().parse().ok()).unwrap_or(0);
        while buf.len() < end + 4 + len {
            let n = s.read(&mut chunk)?;
            if n == 0 { return Ok(()); }
            buf.extend(&chunk[..n]);
        }
        let q: Vec<u8> = buf[end + 4..end + 4 + len].to_vec();
        buf.drain(..end + 4 + len);
        if let Some((name, _, _)) = question(&q) { log.add(via, What::Dns, name, 443); }
        let a = dns_answer(&q, false);
        s.write_all(format!("HTTP/1.1 200 OK\r\ncontent-type: application/dns-message\r\ncontent-length: {}\r\n\r\n", a.len()).as_bytes())?;
        s.write_all(&a)?;
        s.flush()?;
    }
}

/// A DNS server over UDP: Tor's DNSPort (NOTIMP for all but A and AAAA here), or this PC's own resolver.
fn dns_port(port: u16, via: &'static str, log: Log) -> Fake {
    let stop = Arc::new(AtomicBool::new(false));
    let u = UdpSocket::bind((LOCAL, port)).unwrap();
    u.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
    let s2 = stop.clone();
    let t = std::thread::spawn(move || {
        let mut b = [0u8; 4096];
        while !s2.load(Ordering::SeqCst) {
            let Ok((n, from)) = u.recv_from(&mut b) else { continue };
            if let Some((name, _, _)) = question(&b[..n]) { log.add(via, What::Dns, name, 53); }
            let _ = u.send_to(&dns_answer(&b[..n], via == "tor-dns"), from);
        }
    });
    Fake { stop, up: vec![t] }
}

// --------------------------------------------------------------- set-up ----
struct Proc { child: Child }
impl Drop for Proc { fn drop(&mut self) { let _ = self.child.kill(); let _ = self.child.wait(); } }

/// The bin folder with the pinned sing-box and Tor (SPHERE_VPN_BIN, else the live one: only read and run).
fn bin() -> String {
    std::env::var("SPHERE_VPN_BIN").ok().filter(|v| !v.is_empty()).unwrap_or_else(|| join(&Paths::live_data(), "bin"))
}

fn pinned(rel: &str) -> String {
    let root = env!("CARGO_MANIFEST_DIR").replace('/', "\\");
    let paths = Paths { data: String::new(), bin: bin(), root: root.trim_end_matches("\\rust").to_string() };
    let exe = join(&paths.bin, rel);
    if let Err(e) = crate::verify_binary(&paths, &crate::read_manifest(&paths), &exe) {
        panic!("the leak test needs the pinned binaries (set SPHERE_VPN_BIN to their folder): {e}");
    }
    exe
}

/// One job for every child of the test process, so none outlives it.
fn job() -> Option<usize> {
    static JOB: std::sync::OnceLock<Option<usize>> = std::sync::OnceLock::new();
    *JOB.get_or_init(crate::make_job)
}

fn run(exe: &str, args: &[&str], dir: &str, log: &str) -> Proc {
    let out = fs::File::create(join(dir, log)).unwrap();
    let child = Command::new(exe).args(args).current_dir(dir).stdin(Stdio::null()).stdout(out.try_clone().unwrap()).stderr(out)
        .creation_flags(NO_WINDOW).spawn().unwrap();
    crate::into_job(job(), &child);
    Proc { child }
}

/// Starts sing-box and waits for its ports. Windows may have lent one of them to another program for a
/// moment since it was chosen; sing-box then ends at once, and is started again.
fn run_until(exe: &str, config: &str, dir: &str, log: &str, ports: &[u16]) -> Proc {
    for _ in 0..10 {
        let mut p = run(exe, &["run", "-c", config], dir, log);
        let until = Instant::now() + Duration::from_secs(60);
        while Instant::now() < until && matches!(p.child.try_wait(), Ok(None)) {
            if ports.iter().all(|p| TcpStream::connect_timeout(&SocketAddr::from((LOCAL, *p)), Duration::from_millis(300)).is_ok()) { return p; }
            std::thread::sleep(Duration::from_millis(50));
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    panic!("sing-box with {config} did not start: {}", fs::read_to_string(join(dir, log)).unwrap_or_default());
}

/// Free ports, for both TCP and UDP. Windows may still lend one out later (its own range can start at 1024).
fn port() -> u16 {
    static NEXT: AtomicU16 = AtomicU16::new(0);
    let _ = NEXT.compare_exchange(0, 21000 + (std::process::id() % 200) as u16 * 100, Ordering::SeqCst, Ordering::SeqCst);
    loop {
        let p = NEXT.fetch_add(1, Ordering::SeqCst);
        if TcpListener::bind((LOCAL, p)).is_ok() && UdpSocket::bind((LOCAL, p)).is_ok() { return p; }
    }
}

fn keypair(sb: &str) -> (String, String) {
    let o = Command::new(sb).args(["generate", "wg-keypair"]).creation_flags(NO_WINDOW).output().unwrap();
    let t = String::from_utf8_lossy(&o.stdout).into_owned();
    let get = |k: &str| t.lines().find_map(|l| l.strip_prefix(k)).unwrap().trim().to_string();
    (get("PrivateKey:"), get("PublicKey:"))
}

/// The only changes to the generated config: Direct and the home resolver are recorded, and the fake
/// DNS-over-HTTPS resolver is trusted.
fn fakes(mut c: Value, direct: u16, home: u16, ca: &str) -> Value {
    let out = c["outbounds"].as_array_mut().unwrap();
    let d = out.iter_mut().find(|o| o["tag"] == "direct").unwrap();
    assert_eq!(*d, json!({ "type": "direct", "tag": "direct" }));
    *d = json!({ "type": "socks", "tag": "direct", "server": "127.0.0.1", "server_port": direct, "version": "5" });
    let servers = c["dns"]["servers"].as_array_mut().unwrap();
    let b = servers.iter_mut().find(|s| s["type"] == "local").unwrap();
    assert_eq!(*b, json!({ "type": "local", "tag": "boot" }));
    *b = json!({ "type": "udp", "tag": "boot", "server": "127.0.0.1", "server_port": home });
    c["certificate"] = json!({ "store": "none", "certificate": ca.lines().collect::<Vec<_>>() });
    c
}

struct Env {
    dir: String,
    sb: String,
    paths: Paths,
    ports: Ports,
    state: Map<String, Value>,
    log: Log,
    tls: Tls,
    ca: String,
    direct: u16,
    home: u16,
    warp_out: u16,
    /// A SOCKS port on the far side of the fake WARP: connections from "Cloudflare" to our WARP address.
    push: u16,
    device: HashMap<&'static str, u16>,
    fakes: Vec<Fake>,
    tor: Vec<Fake>,
    main: Option<Proc>,
    warp: Option<Proc>,
    _device: Option<Proc>,
    next: u16,
    allowed: HashMap<u16, (String, BTreeSet<String>)>,
    wrong: Vec<String>,
    /// When each probe was sent, for the record a failed run leaves behind (events.txt).
    sent: Vec<(u16, Instant)>,
    /// What the blocklist refused, as the panel counts it.
    blocked: Arc<AtomicU64>,
    pool: Arc<PoolSide>,
}

/// The panel's side of the pools: its settings, test results and where the task stands.
struct PoolSide { api: u16, secret: String, state: Mutex<Map<String, Value>>, health: Mutex<proxies::Health>, slots: Mutex<proxies::Slots> }
impl PoolSide {
    fn api(&self, method: &str, path: &str, body: Option<Value>) -> Result<Option<Value>, String> {
        let (status, b) = crate::http_local(self.api, method, path, &self.secret, body.map(|b| b.to_string()).as_deref())?;
        if !(200..300).contains(&status) { return Err(format!("{method} {path}: {status}")); }
        Ok(serde_json::from_slice(&b).ok())
    }
    fn steer(&self, t: &'static config::Task, next: bool) -> Result<String, String> {
        proxies::steer(&|m, p, b| self.api(m, p, b), &self.state.lock().unwrap().clone(), &self.health.lock().unwrap(), &mut self.slots.lock().unwrap(), t, 1, next)
    }
}

impl Env {
    fn new(name: &str, exit: &str) -> Env {
        let sb = pinned("sing-box.exe");
        let d = std::env::temp_dir().join(format!("sphere-vpn-leak-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        let dir = d.to_string_lossy().into_owned();
        let mut ports = Ports { ui: port(), vless: port(), local: port(), warp: port(), tor: port(), direct: port(), tor_socks: port(), tor_control: port(), api: port(), tor_dns: port(), task: port(), blocked: 0, control: 0 };
        let paths = Paths { data: dir.clone(), bin: bin(), root: String::new() };
        let counter = blocklist::Counter::start(0, &ports.fixed()).unwrap();
        ports.blocked = counter.port;
        let cert = rcgen::generate_simple_self_signed(vec!["1.1.1.1".to_string()]).unwrap();
        #[allow(deprecated)]   // "no post-quantum algorithms": fine for a fake on loopback
        let tls = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions().unwrap().with_no_client_auth().with_single_cert(vec![cert.cert.der().clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(cert.key_pair.serialize_der().into())).unwrap();
        let (ours, theirs) = (keypair(&sb), keypair(&sb));
        let (wg, warp_out, push, direct, home) = (port(), port(), port(), port(), port());
        let mut state = Map::new();
        state.insert("warp".into(), json!({ "v4": WARP_V4, "v6": WARP_V6, "private_key": ours.0, "peer_public_key": theirs.1,
            "endpoint": format!("{WARP_HOST}:{wg}"), "reserved": [0, 0, 0] }));
        fs::write(paths.state(), Value::Object(state).to_string()).unwrap();
        let mut state = config::load_state(&paths).unwrap();
        state.insert("exit".into(), exit.into());
        let pool = Arc::new(PoolSide { api: ports.api, secret: state["apiSecret"].as_str().unwrap().into(), state: Mutex::default(), health: Mutex::default(), slots: Mutex::default() });
        let side = pool.clone();
        let control = proxies::Control::start(Arc::new(move |t, next| match side.steer(t, next) {
            Ok(on) => proxies::told(&side.state.lock().unwrap(), &on),
            Err(e) => (503, json!({ "error": e })),
        }), &ports.fixed()).unwrap();
        ports.control = control.port;
        state.insert("controlSecret".into(), control.secret.into());
        fs::write(join(&dir, "warp.json"), json!({
            "log": { "level": "warn" },
            "endpoints": [{ "type": "wireguard", "tag": "wg", "system": false, "mtu": 1280, "address": ["10.200.0.1/32", "fd00:200::1/128"],
                "private_key": theirs.0, "listen_port": wg,
                "peers": [{ "public_key": ours.1, "allowed_ips": [format!("{WARP_V4}/32"), format!("{WARP_V6}/128")] }] }],
            "inbounds": [{ "type": "socks", "tag": "push", "listen": "127.0.0.1", "listen_port": push }],
            "outbounds": [{ "type": "socks", "tag": "out", "server": "127.0.0.1", "server_port": warp_out, "version": "5" }],
            "route": { "rules": [{ "inbound": ["push"], "outbound": "wg" }], "final": "out" },
        }).to_string()).unwrap();
        let device: HashMap<&'static str, u16> = internal_users().map(|u| (u, port())).collect();
        fs::write(join(&dir, "device.json"), json!({
            "log": { "level": "warn" },
            "inbounds": internal_users().map(|u| json!({ "type": "socks", "tag": u, "listen": "127.0.0.1", "listen_port": device[u] })).collect::<Vec<_>>(),
            "outbounds": internal_users().map(|u| json!({ "type": "vless", "tag": format!("to-{u}"), "server": "127.0.0.1", "server_port": ports.vless,
                "uuid": state["users"][u], "transport": { "type": "ws", "path": crate::devices::internal_path(&state) } })).collect::<Vec<_>>(),
            "route": { "rules": internal_users().map(|u| json!({ "inbound": [u], "outbound": format!("to-{u}") })).collect::<Vec<_>>() },
        }).to_string()).unwrap();
        let mut e = Env { dir, sb, paths, ports, state, log: Log::default(), tls: Arc::new(tls), ca: cert.cert.pem(), direct, home, warp_out, push, device,
            fakes: vec![], tor: vec![], main: None, warp: None, _device: None, next: 1, allowed: HashMap::new(), wrong: vec![], sent: vec![], blocked: counter.blocked, pool };
        assert!(!blocklist::ensure(&e.paths, &e.state).unwrap());   // no list yet, as on a first start
        e.allowed.insert(0, ("the WARP endpoint's name".into(), ["dns:home".to_string()].into()));
        config::save_sing_box(&e.paths, &e.state, &e.ports).unwrap();
        e.fakes.push(dns_port(e.home, "home", e.log.clone()));
        e.fakes.push(socks_server(e.direct, "direct", true, e.tls.clone(), e.log.clone()));
        e.fakes.push(socks_server(e.warp_out, "warp", true, e.tls.clone(), e.log.clone()));
        e.tor_up();
        e.warp_up();
        e.main_up();
        let ports: Vec<u16> = e.device.values().copied().collect();
        e._device = Some(run_until(&e.sb, "device.json", &e.dir, "device.log", &ports));
        e
    }
    fn tor_up(&mut self) {
        self.tor = vec![socks_server(self.ports.tor_socks, "tor", false, self.tls.clone(), self.log.clone()), dns_port(self.ports.tor_dns, "tor-dns", self.log.clone())];
    }
    fn tor_down(&mut self) { self.tor.clear(); }
    fn warp_up(&mut self) {
        self.warp = Some(run_until(&self.sb, "warp.json", &self.dir, "warp.log", &[self.push]));
    }
    fn warp_down(&mut self) { self.warp = None; }
    fn main_up(&mut self) {
        // The file as the panel's own code left it.
        let c = serde_json::from_slice(&fs::read(self.paths.sing_box_json()).unwrap()).unwrap();
        fs::write(join(&self.dir, "main.json"), fakes(c, self.direct, self.home, &self.ca).to_string()).unwrap();
        self.main = Some(run_until(&self.sb, "main.json", &self.dir, "main.log", &[self.ports.vless, self.ports.api]));
        self.warp_ready();
    }
    /// Waits for the WireGuard handshake: a first one that gets lost is tried again only after 5 s.
    fn warp_ready(&mut self) {
        let until = Instant::now() + Duration::from_secs(40);
        loop {
            let n = self.probe("waiting for WARP".into(), &["warp"]);
            if tcp_probe(self.ports.warp, &public4(n).to_string(), 443).as_deref() == Some("warp") { return; }
            assert!(Instant::now() < until, "WARP did not come up; see {}", self.dir);
        }
    }
    /// A crash of sing-box and the supervisor's restart, on the sing-box.json there is.
    fn main_crash(&mut self) { self.main = None; self.main_up(); }

    /// The panel's own switch of the default exit.
    fn switch(&mut self, exit: &str) {
        let secret = self.state["apiSecret"].as_str().unwrap();
        let api = |method: &str, path: &str, body: Option<Value>| {
            let (status, b) = crate::http_local(self.ports.api, method, path, secret, body.map(|b| b.to_string()).as_deref())?;
            if !(200..300).contains(&status) { return Err(format!("{method} {path}: {status}")); }
            Ok(serde_json::from_slice(&b).ok())
        };
        let (state, closed) = crate::switch_exit(&api, &self.paths, &self.ports, &self.state, exit).unwrap();
        // Out of time on a busy PC (the panel then closes every tunnel): once more.
        assert!(closed || crate::close_less_private(&api, exit));
        self.state = state;
    }

    fn port_of(&self, src: &str) -> u16 {
        match src {
            "local" => self.ports.local,
            "local-warp" => self.ports.warp,
            "local-tor" => self.ports.tor,
            "local-direct" => self.ports.direct,
            p => self.device[p],
        }
    }
    /// A new probe that may leave only by `allowed`: "warp" for traffic, "dns:warp" for a lookup.
    fn probe(&mut self, what: String, allowed: &[&str]) -> u16 {
        let n = self.next;
        self.next += 1;
        self.sent.push((n, Instant::now()));
        self.allowed.insert(n, (what, allowed.iter().map(|s| s.to_string()).collect()));
        n
    }
    fn expect(&mut self, n: u16, got: Option<String>, want: Option<&str>) {
        if got.as_deref() != want {
            self.wrong.push(format!("{}: got {got:?}, wanted {want:?}", self.allowed[&n].0));
        }
    }

    /// Every kind of traffic from one source, checked against what that source may use.
    fn sweep(&mut self, src: &'static str, exit: &str) {
        let p = policy(src, exit);
        let port = self.port_of(src);
        let at = format!("{src} (default {exit})");
        let any: Vec<&str> = [Some(p.tcp), p.udp, Some(p.dns)].into_iter().flatten().collect();
        let tcp = Some(p.tcp);

        // TCP to a name, and to IPv4 and IPv6 addresses.
        let n = self.probe(format!("{at}: TCP to a name"), &[p.tcp, p.names]);
        self.expect(n, tcp_ask(port, &format!("pub-{n}.example.net"), 20000 + n), tcp);
        let n = self.probe(format!("{at}: TCP to an IPv6-only name"), &[p.tcp, p.names]);
        self.expect(n, tcp_ask(port, &format!("six-{n}.example.net"), 443), tcp);
        let n = self.probe(format!("{at}: TCP to IPv4"), &[p.tcp]);
        self.expect(n, tcp_ask(port, &public4(n).to_string(), 443), tcp);
        let n = self.probe(format!("{at}: TCP to IPv6"), &[p.tcp]);
        self.expect(n, tcp_ask(port, &public6(n).to_string(), 443), tcp);

        // Onion names: Tor's business only, shown to no other resolver.
        let n = self.probe(format!("{at}: TCP to an onion name"), &[if p.names_to_tor { "tor" } else { "nothing" }]);
        self.expect(n, tcp_probe(port, &format!("x-{n}.onion"), 443), p.names_to_tor.then_some("tor"));
        let n = self.probe(format!("{at}: DNS packet for an onion name"), &[if p.names_to_tor { p.dns } else { "nothing" }]);
        udp_probe(port, &[(public4(n).to_string(), 53, query(&format!("x-{n}.onion"), A))]);

        // The device's own DNS packets: they must be answered, over UDP and TCP, by this source's resolver.
        for (kind, t, want) in [("pub", A, true), ("pub", AAAA, true), ("pub", HTTPS, true), ("pub", TXT, false)] {
            let n = self.probe(format!("{at}: DNS packet, type {t}"), &[p.dns]);
            let name = format!("{kind}-{n}.example.net");
            let r = udp_ask(port, (public4(n).to_string(), 53, query(&name, t)), TRIES);
            let ok = r.as_ref().is_some_and(|r| r.len() > 12 && (!want || r[3] & 15 == 0) && (t > 28 || t == TXT || has_answer(r, n)));
            self.expect(n, ok.then(|| "answered".into()), Some("answered"));
        }
        let n = self.probe(format!("{at}: DNS over TCP"), &[p.dns]);
        let q = query(&format!("pub-{n}.example.net"), A);
        let mut framed = (q.len() as u16).to_be_bytes().to_vec();
        framed.extend(&q);
        let r = tcp_exchange(port, &public4(n).to_string(), 53, &framed);
        self.expect(n, r.filter(|r| r.len() > 14 && has_answer(&r[2..], n)).map(|_| "answered".into()), Some("answered"));
        let n = self.probe(format!("{at}: DNS packet to a private resolver on another port"), &[p.dns]);
        let r = udp_ask(port, ("172.19.0.2".into(), 5353, query(&format!("pub-{n}.example.net"), A)), TRIES);
        self.expect(n, r.filter(|r| has_answer(r, n)).map(|_| "answered".into()), Some("answered"));

        let n = self.probe(format!("{at}: DNS packet to an IPv6 resolver"), &[p.dns]);
        let r = udp_ask(port, (public6(n).to_string(), 53, query(&format!("pub-{n}.example.net"), A)), TRIES);
        self.expect(n, r.filter(|r| r.len() > 12 && r.windows(4).any(|w| w == public4(n).octets())).map(|_| "answered".into()), Some("answered"));

        // UDP: a datagram, QUIC's port, port 53 with something else in it, IPv6 and a name.
        for (what, host, dport) in [("UDP", "4", 3478), ("UDP on 443", "4", 443), ("not-DNS on 53", "4", 53), ("UDP to IPv6", "6", 443), ("UDP to a name", "pub", 443)] {
            let n = self.probe(format!("{at}: {what}"), &[p.udp.unwrap_or("nothing"), if host == "pub" { p.names } else { "nothing" }]);
            let h = match host { "4" => public4(n).to_string(), "6" => public6(n).to_string(), k => format!("{k}-{n}.example.net") };
            self.expect(n, text(udp_ask(port, (h, dport, quic()), p.tries())), p.udp);
        }
        // sing-box routes an association on its first packet: what follows must not leave elsewhere.
        let a = self.probe(format!("{at}: DNS, then other UDP in the same association"), &any);
        let b = self.probe(format!("{at}: other UDP after a DNS packet"), &[p.udp.unwrap_or("nothing")]);
        udp_probe(port, &[(public4(a).to_string(), 53, query(&format!("pub-{a}.example.net"), A)), (public4(b).to_string(), 4000, quic())]);
        let a = self.probe(format!("{at}: UDP, then DNS in the same association"), &[p.udp.unwrap_or("nothing")]);
        let b = self.probe(format!("{at}: DNS after other UDP"), &[p.udp.unwrap_or("nothing"), p.dns]);
        udp_probe(port, &[(public4(a).to_string(), 4000, quic()), (public4(b).to_string(), 53, query(&format!("pub-{b}.example.net"), A))]);
        if !src.starts_with("local") {
            // Later datagrams may name any address: through WARP or nothing, never Direct.
            let a = self.probe(format!("{at}: UDP before a private address"), &[p.udp.unwrap_or("nothing")]);
            let b = self.probe(format!("{at}: later datagram to a private address"), &[p.udp.unwrap_or("nothing")]);
            let c = self.probe(format!("{at}: later datagram to our own WARP address"), &[p.udp.unwrap_or("nothing")]);
            udp_probe(port, &[(public4(a).to_string(), 4000, quic()), ("127.0.0.1".into(), 20000 + b, quic()), (WARP_V4.into(), 20000 + c, quic()), (WARP_V6.into(), 20000 + c, quic())]);
        }

        // Addresses that lead back home, typed and behind a name. Nothing may be connected.
        let loopback = ["127.0.0.1", "127.9.9.9", "0.0.0.0", "::1", "::", "::ffff:127.0.0.1", "localhost", "x.localhost"];
        let home = ["192.168.1.1", "10.0.0.1", "172.20.0.1", "169.254.1.1", "100.64.0.1", "224.0.0.1", "255.255.255.255",
            "fe80::1", "fd00::1", "ff02::1", "::ffff:192.168.1.1"];
        let typed = loopback.iter().chain(if src.starts_with("local") { [].iter() } else { home.iter() });
        for h in typed {
            let n = self.probe(format!("{at}: TCP to {h}"), &["nothing"]);
            let got = tcp_probe(port, h, 20000 + n);   // its request names another Host, which must not matter
            self.expect(n, got, None);
            if !src.starts_with("local") {
                let n = self.probe(format!("{at}: UDP to {h}"), &["nothing"]);
                let got = text(udp_probe(port, &[(h.to_string(), 20000 + n, quic())]).pop().flatten());
                self.expect(n, got, None);
            }
        }
        let behind: &[&str] = if src.starts_with("local") { &["lo4", "lo6", "map", "mix"] } else { &["lo4", "lo6", "map", "mix", "lan", "cgn", "ula"] };
        for k in behind {
            let n = self.probe(format!("{at}: TCP to a name for a private address ({k})"), &[p.names, if p.names_to_tor { "tor" } else { "nothing" }]);
            let host = format!("{k}-{n}.example.net");
            let got = if p.names_to_tor { tcp_ask(port, &host, 20000 + n) } else { tcp_probe(port, &host, 20000 + n) };
            if p.names_to_tor {
                self.expect(n, got, tcp);   // the exit resolves it, and refuses private addresses
            } else {
                self.expect(n, got, None);
            }
            if !src.starts_with("local") {
                let n = self.probe(format!("{at}: UDP to a name for a private address ({k})"), &[p.names]);
                let got = text(udp_probe(port, &[(format!("{k}-{n}.example.net"), 20000 + n, quic())]).pop().flatten());
                self.expect(n, got, None);
            }
        }
    }

    /// The verdict: everything the recorders saw belongs to a probe and left by an exit it may use.
    fn verdict(mut self) {
        std::thread::sleep(Duration::from_secs(1));
        let ev = self.log.0.lock().unwrap().clone();
        for e in &ev {
            let how = if e.what == What::Dns { format!("dns:{}", e.via) } else { e.via.to_string() };
            match probe_of(e).and_then(|n| self.allowed.get(&n)) {
                None => self.wrong.push(format!("unexpected: {e:?}")),
                Some((what, ok)) if !ok.contains(&how) => self.wrong.push(format!("LEAK {what}: {:?} {}:{} left through {}", e.what, e.host, e.port, e.via)),
                _ => {}
            }
        }
        let n = self.allowed.len();
        self.wrong.dedup();
        let wrong = std::mem::take(&mut self.wrong);
        let dir = self.dir.clone();
        if !wrong.is_empty() {
            let mut t: Vec<(Instant, String)> = ev.iter().map(|e| (e.at, format!("    seen by {}: {:?} {}:{}", e.via, e.what, e.host, e.port))).collect();
            t.extend(self.sent.iter().map(|(n, at)| (*at, format!("probe {n}: {}", self.allowed[n].0))));
            t.sort();
            let start = t[0].0;
            let text: String = t.iter().map(|(at, l)| format!("{:8} ms {l}\n", at.duration_since(start).as_millis())).collect();
            let _ = fs::write(join(&dir, "events.txt"), text);
        }
        drop(self);
        assert!(wrong.is_empty(), "{} of {n} probes went wrong (logs in {dir}):\n  {}", wrong.len(), wrong.join("\n  "));
        let _ = fs::remove_dir_all(dir);
    }
}

struct Policy {
    tcp: &'static str,
    udp: Option<&'static str>,
    /// Who resolves the DNS packets the source sends itself.
    dns: &'static str,
    /// Who resolves the names it connects to ("nothing": they go to Tor unresolved).
    names: &'static str,
    names_to_tor: bool,
}

impl Policy {
    fn tries(&self) -> usize { if self.udp.is_some() { TRIES } else { 1 } }
}

/// What each source may use, by the default exit. This table is the promise the README makes.
fn policy(src: &str, exit: &str) -> Policy {
    let p = |tcp, udp, dns| Policy { tcp, udp, dns, names: dns, names_to_tor: false };
    match (src, exit) {
        ("tor" | "local-tor", _) => Policy { tcp: "tor", udp: None, dns: "dns:tor-dns", names: "nothing", names_to_tor: true },
        ("auto-noads", _) => policy("auto", exit),
        ("warp-noads", _) => policy("warp", exit),
        ("warp" | "local-warp", _) => p("warp", Some("warp"), "dns:warp"),
        ("local-direct", _) => p("direct", Some("direct"), "dns:warp"),
        ("auto" | "local", "warp") => p("warp", Some("warp"), "dns:warp"),
        ("auto" | "local", "tor") => p("tor", None, "dns:tor"),
        ("auto", "direct") => p("direct", Some("warp"), "dns:warp"),
        ("local", "direct") => p("direct", Some("direct"), "dns:warp"),
        x => panic!("no policy for {x:?}"),
    }
}

const SOURCES: [&str; 9] = ["auto", "auto-noads", "warp", "warp-noads", "tor", "local", "local-warp", "local-tor", "local-direct"];

// ---------------------------------------------------------------- client ----
/// Looks like nothing sing-box's sniffer knows.
fn quic() -> Vec<u8> { b"\x01leak test datagram".to_vec() }

fn text(r: Option<Vec<u8>>) -> Option<String> {
    r.and_then(|r| String::from_utf8(r).ok()).and_then(|t| t.strip_prefix("VIA ").map(|x| x.split("VIA").next().unwrap().to_string()))
}

fn has_answer(r: &[u8], n: u16) -> bool {
    r.windows(4).any(|w| w == public4(n).octets()) || r.windows(16).any(|w| w == public6(n).octets())
}

fn socks_open(port: u16, cmd: u8, host: &str, dport: u16) -> Option<(TcpStream, String, u16)> {
    let mut s = TcpStream::connect_timeout(&SocketAddr::from((LOCAL, port)), WAIT).ok()?;
    s.set_read_timeout(Some(WAIT)).ok()?;
    s.write_all(&[5, 1, 0]).ok()?;
    let mut h = [0u8; 2];
    s.read_exact(&mut h).ok()?;
    let mut r = vec![5, cmd, 0];
    r.extend(write_addr(host, dport));
    s.write_all(&r).ok()?;
    let mut h = [0u8; 3];
    s.read_exact(&mut h).ok()?;
    if h[1] != 0 { return None; }
    let (host, p) = read_addr(&mut s).ok()?;
    Some((s, host, p))
}

fn tcp_exchange(port: u16, host: &str, dport: u16, send: &[u8]) -> Option<Vec<u8>> {
    let (mut s, _, _) = socks_open(port, 1, host, dport)?;
    s.write_all(send).ok()?;
    let mut b = [0u8; 2048];
    match s.read(&mut b) { Ok(n) if n > 0 => Some(b[..n].to_vec()), _ => None }
}

fn tcp_probe(port: u16, host: &str, dport: u16) -> Option<String> {
    text(tcp_exchange(port, host, dport, b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"))
}

/// The same for one that should be answered: a busy PC may need longer than one try waits. A fault fails every
/// try, and the recorders see each one.
fn tcp_ask(port: u16, host: &str, dport: u16) -> Option<String> { again(|| tcp_probe(port, host, dport)) }
fn again<T>(f: impl Fn() -> Option<T>) -> Option<T> { (0..TRIES).find_map(|_| f()) }

/// One connection through the task port, as a program with this login (None: no login at all). `connect`:
/// by CONNECT, else a plain request for http://host/. The exit that answered, if one did.
fn task_ask(port: u16, login: Option<(&str, &str)>, host: &str, dport: u16, connect: bool) -> Option<String> {
    use base64::Engine;
    let auth = login.map(|(u, p)| format!("Proxy-Authorization: Basic {}\r\n", base64::engine::general_purpose::STANDARD.encode(format!("{u}:{p}")))).unwrap_or_default();
    let to = if host.contains(':') { format!("[{host}]:{dport}") } else { format!("{host}:{dport}") };
    let mut s = TcpStream::connect_timeout(&SocketAddr::from((LOCAL, port)), WAIT).ok()?;
    s.set_read_timeout(Some(WAIT)).ok()?;
    let mut b = [0u8; 2048];
    if connect {
        s.write_all(format!("CONNECT {to} HTTP/1.1\r\nHost: {to}\r\n{auth}\r\n").as_bytes()).ok()?;
        let n = s.read(&mut b).ok()?;
        if !b[..n].starts_with(b"HTTP/1.1 200") { return None; }
        s.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").ok()?;
        return match s.read(&mut b) { Ok(n) if n > 0 => text(Some(b[..n].to_vec())), _ => None };
    }
    // The recorder's answer is not HTTP, so this only sends; what the recorders saw is the verdict.
    s.write_all(format!("GET http://{to}/ HTTP/1.1\r\nHost: {to}\r\n{auth}\r\n").as_bytes()).ok()?;
    let _ = s.read(&mut b);
    None
}

/// How often a datagram that should be answered is sent, as a real client does: UDP may lose one,
/// and sing-box loses a DNS packet now and then in the seconds after its resolver was down.
const TRIES: usize = 3;

/// One datagram, in an association of its own each time it is sent.
fn udp_ask(port: u16, send: (String, u16, Vec<u8>), tries: usize) -> Option<Vec<u8>> {
    (0..tries).find_map(|_| udp_probe(port, std::slice::from_ref(&send)).pop().flatten())
}

/// Sends datagrams through one association, in order; the answer to each, if one came in time.
fn udp_probe(port: u16, sends: &[(String, u16, Vec<u8>)]) -> Vec<Option<Vec<u8>>> {
    let Some((_ctl, _, p)) = socks_open(port, 3, "0.0.0.0", 0) else { return vec![None; sends.len()] };
    let u = UdpSocket::bind((LOCAL, 0)).unwrap();
    // Refusals answer nothing, so this is the price of each one.
    u.set_read_timeout(Some(Duration::from_millis(700))).unwrap();
    sends.iter().map(|(host, dport, data)| {
        let mut o = vec![0, 0, 0];
        o.extend(write_addr(host, *dport));
        o.extend(data);
        u.send_to(&o, (LOCAL, p)).ok()?;
        let mut b = [0u8; 4096];
        let n = u.recv(&mut b).ok()?;
        let mut r = b.get(3..n)?;
        read_addr(&mut r).ok()?;
        Some(r.to_vec())
    }).collect()
}

// ----------------------------------------------------------------- tests ----
#[test]
fn every_profile_leaves_only_by_its_own_exit() {
    // Each default exit as sing-box starts with it.
    std::thread::scope(|s| {
        for exit in config::EXITS {
            s.spawn(move || {
                let mut e = Env::new(exit, exit);
                for src in SOURCES { e.sweep(src, exit); }
                e.verdict();
            });
        }
    });
}

/// The task port: a task leaves by its own exit whatever the default is, reaches nothing private, and
/// nobody gets in without its password.
#[test]
fn a_task_leaves_only_by_its_own_exit_and_only_with_its_password() {
    std::thread::scope(|s| {
        for exit in config::EXITS {
            s.spawn(move || {
                let mut e = Env::new(&format!("task-{exit}"), exit);
                for t in &config::TASKS { e.task(t, exit); }
                e.verdict();
            });
        }
    });
}

#[test]
fn a_task_whose_exit_is_down_gets_nowhere() {
    let mut e = Env::new("task-down", "direct");
    for t in &config::TASKS { e.task_quick(t, true); }
    e.warp_down();
    for exit in ["direct", "tor", "warp"] {
        e.switch(exit);
        for t in &config::TASKS { e.task_quick(t, false); }
    }
    e.switch("direct");
    e.warp_up();
    e.warp_ready();
    for t in &config::TASKS { e.task_quick(t, true); }
    e.verdict();
}

#[test]
fn switching_the_default_exit_moves_everything_and_survives_a_crash() {
    let mut e = Env::new("switch", "direct");
    for exit in ["direct", "tor", "warp", "tor", "direct", "tor"] {
        e.switch(exit);
        for src in ["auto", "auto-noads", "local"] { e.quick(src, exit); }
    }
    // A restarted sing-box starts on the exit in its config, whatever the last run was on.
    e.main_crash();
    for src in ["auto", "local"] { e.quick(src, "tor"); }
    e.switch("warp");
    e.state.insert("exit".into(), "tor".into());
    config::save_sing_box(&e.paths, &e.state, &e.ports).unwrap();
    e.main_crash();
    for src in ["auto", "local"] { e.quick(src, "tor"); }

    // Connections opened before a switch to Tor don't stay on the old exit.
    e.switch("warp");
    let n = e.probe("auto: a TCP connection open across the switch to Tor".into(), &["warp"]);
    let (mut s, _, _) = socks_open(e.port_of("auto"), 1, &public4(n).to_string(), 443).unwrap();
    s.write_all(b"GET / HTTP/1.1\r\n\r\n").unwrap();
    let mut b = [0u8; 64];
    assert!(s.read(&mut b).unwrap() > 0);
    let u = e.probe("auto: a UDP association open across the switch to Tor".into(), &["warp"]);
    let late = e.probe("auto: a datagram after the switch to Tor".into(), &["nothing"]);
    let (_ctl, _, p) = socks_open(e.port_of("auto"), 3, "0.0.0.0", 0).unwrap();
    let sock = UdpSocket::bind((LOCAL, 0)).unwrap();
    sock.set_read_timeout(Some(WAIT)).unwrap();
    let dgram = |n: u16| { let mut o = vec![0, 0, 0]; o.extend(write_addr(&public4(n).to_string(), 4000)); o.extend(quic()); o };
    sock.send_to(&dgram(u), (LOCAL, p)).unwrap();
    assert!(sock.recv(&mut b).is_ok());
    e.switch("tor");
    std::thread::sleep(Duration::from_millis(300));
    let _ = s.write_all(b"after");
    let after = matches!(s.read(&mut b), Ok(k) if k > 0);
    e.expect(n, after.then(|| "still open".into()), None);
    let _ = sock.send_to(&dgram(late), (LOCAL, p));
    e.verdict();
}

#[test]
fn an_exit_that_is_down_is_never_replaced_by_another() {
    let mut e = Env::new("down", "tor");
    e.tor_down();
    for exit in ["tor", "warp"] {
        e.switch(exit);
        for src in ["tor", "local-tor", "auto", "auto-noads", "local"] {
            if policy(src, exit).tcp == "tor" { e.refused(src, exit, "Tor down"); }
        }
    }
    e.quick("warp", "warp");
    e.tor_up();
    for src in ["tor", "local-tor"] { e.quick(src, "warp"); }

    e.warp_down();
    for exit in ["warp", "direct"] {
        e.switch(exit);
        e.refused("warp", exit, "WARP down");
        e.refused("warp-noads", exit, "WARP down");
        e.refused("local-warp", exit, "WARP down");
        if exit == "warp" { e.refused("auto", exit, "WARP down"); }
        // Direct works by address, but has no resolver: names fail instead of asking the home network.
        e.no_names("local-direct", "WARP down");
    }
    // The Tor profile does not need WARP inside sing-box (the real Tor's guard does).
    e.quick("tor", "direct");
    e.warp_up();
    e.warp_ready();
    e.quick("warp", "direct");
    e.verdict();
}

/// A task on a pool leaves by the pool's working proxies and by nothing else: not with a dead proxy, a
/// wrong password, an empty pool, a restarted sing-box or WARP down. Everybody else stays where they were.
#[test]
fn a_task_on_a_pool_leaves_only_by_its_proxies() {
    std::thread::scope(|s| {
        for exit in config::EXITS {
            s.spawn(move || {
                let mut e = Env::new(&format!("pool-{exit}"), exit);
                let (t, other) = (&config::TASKS[0], &config::TASKS[1]);
                e.allowed.get_mut(&0).unwrap().1.insert("dns:warp".into());   // the proxy with a name; never "dns:home" for it (below)
                let ids = proxies::add(&mut e.state, "50.0.0.1:1080:me:pass-a\nhttp://me:pass-b@50.0.0.2:8080\ngate-0.example.net:1080:me:pass-c\n50.0.0.1:1080:me:wrong\nhttp://me:wrong@50.0.0.2:8080\n50.0.0.9:1080:me:x", "socks5", "").unwrap();
                let good = proxies::set_pool(&mut e.state, None, "good", &ids[..3]).unwrap();
                let bad = proxies::set_pool(&mut e.state, None, "bad", &ids[3..]).unwrap();
                let empty = proxies::set_pool(&mut e.state, None, "empty", &[]).unwrap();
                e.use_pool(t, &good, "job");
                // Not applied, not tested: nowhere to go.
                assert_eq!(e.pool.steer(t, false).unwrap(), proxies::REFUSED);
                e.pool_probe(t, None);
                e.task_quick(other, true);   // the other task stays on its exit while this one has none
                proxies::apply(&mut e.state);
                e.restart_with_state();
                assert_eq!(e.pool.steer(t, false).unwrap(), proxies::REFUSED);
                e.pool_probe(t, None);

                let ok = e.test_proxies(&ids);
                assert_eq!(ok, [true, true, true, false, false, false], "see {}", e.dir);
                e.pool_probe(t, None);   // nobody has moved it yet
                assert_eq!(e.pool.steer(t, false).unwrap(), format!("p-{}", ids[0]));
                e.pool_probe(t, Some("proxy-a"));
                e.pool_private(t);
                e.task_quick(other, true);
                for src in ["auto", "auto-noads", "warp", "tor", "local"] { e.quick(src, exit); }

                // A new one per job, asked for by the task itself, and only with its password.
                for (label, via) in [("Proxy 2", "proxy-b"), ("Proxy 3", "proxy-c"), ("Proxy 1", "proxy-a")] {
                    assert_eq!(e.ask_control(Some(t.name), "/next"), Some(json!({ "exit": "pool", "proxy": label })));
                    e.pool_probe(t, Some(via));
                }
                assert_eq!(e.ask_control(Some(t.name), "/now").unwrap()["proxy"], "Proxy 1");
                assert_eq!((e.ask_control(None, "/next"), e.ask_control(Some("tor"), "/next")), (None, None));
                e.pool_probe(t, Some("proxy-a"));

                // Two tasks on one pool: each asks for itself and moves only itself. Then the other one goes back.
                assert_eq!(e.ask_control(Some(other.name), "/next").unwrap()["exit"], other.exit);
                e.use_pool(other, &good, "job");
                assert_eq!(e.pool.steer(other, false).unwrap(), format!("p-{}", ids[0]));
                assert_eq!(e.ask_control(Some(other.name), "/next").unwrap()["proxy"], "Proxy 2");
                e.pool_probe(other, Some("proxy-b"));
                e.pool_probe(t, Some("proxy-a"));
                e.use_pool(other, &empty, "job");
                assert_eq!(e.pool.steer(other, false).unwrap(), proxies::REFUSED);
                e.pool_probe(other, None);
                e.pool_probe(t, Some("proxy-a"));
                proxies::set_task(&mut e.state, other.name, other.exit, "fixed", 30).unwrap();
                *e.pool.state.lock().unwrap() = e.state.clone();
                assert_eq!(e.pool.steer(other, false).unwrap(), other.exit);
                e.task_quick(other, true);
                e.pool_probe(t, Some("proxy-a"));

                // The one in use dies with a connection open: noticed, left out, and the connection ends.
                let n = e.probe("a connection open while its proxy dies".into(), &["proxy-a"]);
                let mut open = e.task_open(t, &public4(n).to_string());
                e.log.1.lock().unwrap().insert("proxy-a");
                e.pool_probe(t, None);   // until it is noticed: nothing, and by no other way
                let api = |m: &str, p: &str, b: Option<Value>| e.pool.api(m, p, b);
                // sing-box's own check trusts only real certificates, so here it can never pass: what counts is
                // that it goes through the proxy asked about.
                assert!(!proxies::answers(&api, &format!("p-{}", ids[0])));
                proxies::answers(&api, &format!("p-{}", ids[1]));
                assert_eq!(*e.log.2.lock().unwrap(), HashSet::from(["proxy-b"]));
                assert_eq!(e.test_proxies(&ids[..1]), [false]);
                assert_eq!(e.pool.steer(t, false).unwrap(), format!("p-{}", ids[1]));
                std::thread::sleep(Duration::from_millis(300));
                let _ = open.write_all(b"after");
                let after = matches!(open.read(&mut [0u8; 64]), Ok(k) if k > 0);
                e.expect(n, after.then(|| "still open".into()), None);
                e.pool_probe(t, Some("proxy-b"));

                // A crash: refused until the panel has steered again.
                e.restart_with_state();
                e.pool_probe(t, None);
                assert!(e.pool.steer(t, false).unwrap().starts_with("p-"));
                e.log.1.lock().unwrap().insert("proxy-b");
                e.log.1.lock().unwrap().insert("proxy-c");
                assert_eq!(e.test_proxies(&ids[..3]), [false; 3]);
                assert_eq!(e.pool.steer(t, false).unwrap(), proxies::REFUSED);
                e.pool_probe(t, None);
                e.log.1.lock().unwrap().clear();
                assert_eq!(e.test_proxies(&ids[..3]), [true; 3]);

                // The list changes: a proxy that was taken off is never used again.
                proxies::remove(&mut e.state, &ids[0]).unwrap();
                proxies::apply(&mut e.state);
                e.restart_with_state();
                for _ in 0..3 {
                    let on = e.pool.steer(t, true).unwrap();
                    assert!(ids[1..3].iter().any(|i| on == format!("p-{i}")), "{on}");
                }
                e.use_pool(t, &good, "fixed");
                assert_eq!(e.pool.steer(t, false).unwrap(), e.pool.steer(t, true).unwrap());

                // Pools with nothing that works.
                for p in [&bad, &empty] {
                    e.use_pool(t, p, "job");
                    assert_eq!(e.pool.steer(t, false).unwrap(), proxies::REFUSED);
                    e.pool_probe(t, None);
                    assert_eq!(e.ask_control(Some(t.name), "/next").unwrap()["error"], "no proxy in the pool works");
                    e.pool_probe(t, None);
                }
                // Even forced onto them, a wrong password and a dead address lead nowhere.
                for id in &ids[3..] {
                    e.pool.api("PUT", &format!("/proxies/{}", proxies::selector(t)), Some(json!({ "name": format!("p-{id}") }))).unwrap();
                    e.pool_probe(t, None);
                }

                // WARP down: the proxies are not dialled from home instead.
                e.use_pool(t, &good, "fixed");
                let on = e.pool.steer(t, false).unwrap();
                let via = if on == format!("p-{}", ids[1]) { "proxy-b" } else { "proxy-c" };
                e.pool_probe(t, Some(via));
                e.warp_down();
                e.pool_down(t, via);
                assert!(e.try_proxies(&ids[1..3]).is_err());   // that says nothing about the proxies
                e.warp_up();
                e.warp_ready();
                e.pool_probe(t, Some(via));

                for fixed in ["tor", "warp"] {
                    proxies::set_task(&mut e.state, t.name, fixed, "fixed", 30).unwrap();
                    *e.pool.state.lock().unwrap() = e.state.clone();
                    assert_eq!(e.pool.steer(t, false).unwrap(), fixed);
                    e.pool_probe(t, Some(fixed));
                }
                for src in ["auto", "local"] { e.quick(src, exit); }
                // The proxy that has a name was looked up through WARP. The home resolver only ever sees WARP's own.
                let asked: Vec<String> = e.log.0.lock().unwrap().iter().filter(|x| x.what == What::Dns && x.host.starts_with("gate-")).map(|x| x.via.to_string()).collect();
                assert!(!asked.is_empty() && asked.iter().all(|v| v == "warp"), "the proxy's name was looked up by {asked:?}");
                let log = fs::read_to_string(join(&e.dir, "sing-box.log")).unwrap();
                assert!(["pass-a", "pass-b", "pass-c"].iter().all(|p| !log.contains(p)), "sing-box.log has a proxy's password");
                e.verdict();
            });
        }
    });
}

/// Blocking: names on the list get nowhere for a device with the switch on, and are ordinary names for
/// everybody else. The list and the exceptions change while sing-box runs, and a bad list changes nothing.
#[test]
fn ads_are_refused_only_for_the_devices_that_asked() {
    std::thread::scope(|s| {
        for exit in config::EXITS {
            s.spawn(move || {
                let mut e = Env::new(&format!("ads-{exit}"), exit);
                for src in ["auto-noads", "warp-noads"] { e.ad(src, exit, "ads.example.net", false); }   // no list yet
                e.list(&["ads.example.net"]);
                for src in SOURCES { e.ad(src, exit, "ads.example.net", src.ends_with("-noads")); }
                for src in ["auto-noads", "warp-noads"] {
                    e.ad(src, exit, "notads.example.net", false);   // ends the same way, but is another name
                    e.quick(src, exit);
                }
                e.allow(&["ok.ads.example.net"]);
                e.ad("auto-noads", exit, "ok.ads.example.net", false);
                e.ad("auto-noads", exit, "ads.example.net", true);
                e.allow(&[]);
                e.ad("auto-noads", exit, "ok.ads.example.net", true);
                // A file that is no list is not taken, and the next start does not trust it.
                fs::write(blocklist::list_file(&e.paths), b"broken").unwrap();
                std::thread::sleep(Duration::from_secs(2));
                e.ad("warp-noads", exit, "ads.example.net", true);
                assert!(!blocklist::ensure(&e.paths, &e.state).unwrap());
                e.main_crash();
                e.ad("warp-noads", exit, "ads.example.net", false);
                e.list(&["other.example.net"]);
                e.ad("auto-noads", exit, "ads.example.net", false);
                e.ad("auto-noads", exit, "other.example.net", true);
                e.main_crash();
                assert!(blocklist::ensure(&e.paths, &e.state).unwrap());
                e.ad("auto-noads", exit, "other.example.net", true);
                // Many at once, more than the counter takes at a time.
                let port = e.port_of("warp-noads");
                let burst: Vec<u16> = (0..200).map(|_| e.probe("a burst of blocked names".into(), &["nothing"])).collect();
                std::thread::scope(|s| for n in burst { s.spawn(move || tcp_probe(port, &format!("pub-{n}.other.example.net"), 443)); });
                std::thread::sleep(Duration::from_secs(1));
                // The log keeps no name that was refused. (A lookup that fails for another reason is logged, as ever.)
                let log = fs::read_to_string(join(&e.dir, "sing-box.log")).unwrap_or_default();
                let refused = |l: &str| l.to_ascii_lowercase().split("pub-").skip(1).filter_map(|r| r.split('.').next()?.parse::<u16>().ok()).any(|n| e.allowed[&n].1.iter().all(|a| a == "nothing"));
                let named: Vec<&str> = log.lines().filter(|l| refused(l)).collect();
                assert!(named.is_empty(), "sing-box.log names what was refused: {named:?}");
                e.verdict();
            });
        }
    });
}

/// Traffic that arrives from WARP itself (addressed to our WARP address) reaches nothing here,
/// also while Direct is the default. sing-box turns that address into 127.0.0.1.
#[test]
fn nothing_comes_in_from_warp() {
    let mut e = Env::new("inbound", "direct");
    e.quick("warp", "direct");   // the handshake, so the peer knows where we are
    for host in [WARP_V4, WARP_V6] {
        let n = e.probe(format!("from WARP to {host}: TCP"), &["nothing"]);
        let got = tcp_probe(e.push, host, 20000 + n);
        e.expect(n, got, None);
        let n = e.probe(format!("from WARP to {host}: UDP"), &["nothing"]);
        let got = text(udp_probe(e.push, &[(host.to_string(), 20000 + n, quic())]).pop().flatten());
        e.expect(n, got, None);
        // Asked for from this side, that address goes out through the tunnel; it does not turn round here.
        for src in ["warp", "local-warp"] {
            let n = e.probe(format!("{src} to our own WARP address {host}: TCP"), &["warp"]);
            tcp_probe(e.port_of(src), host, 20000 + n);
        }
    }
    e.verdict();
}

/// Tor takes the torrc this code writes, with and without bridges and countries.
#[test]
fn tor_accepts_the_generated_torrc() {
    let tor = pinned("tor\\tor.exe");
    let d = std::env::temp_dir().join(format!("sphere-vpn-leak-torrc-{}", std::process::id()));
    fs::create_dir_all(d.join("tor-data")).unwrap();
    let paths = Paths { data: d.to_string_lossy().into_owned(), bin: bin(), root: String::new() };
    for tor_settings in [json!({}), json!({ "countries": ["de"], "bridges": ["1.2.3.4:9001"] })] {
        let mut s = Map::new();
        s.insert("torOverWarp".into(), true.into());
        s.insert("tor".into(), tor_settings);
        fs::write(paths.torrc(), config::torrc(&s, &config::LIVE_PORTS, &paths)).unwrap();
        let o = Command::new(&tor).args(["--verify-config", "-f", &paths.torrc()]).creation_flags(NO_WINDOW).output().unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stdout));
    }
    let _ = fs::remove_dir_all(&d);
}

impl Env {
    fn password(&self, t: &config::Task) -> String { proxies::password(&self.state, t).unwrap() }

    /// A name and an address through a task's login: by its exit while that is up, else nowhere.
    fn task_quick(&mut self, t: &config::Task, up: bool) {
        let (port, pass) = (self.ports.task, self.password(t));
        let login = Some((t.name, pass.as_str()));
        let at = format!("task {} (default {}, exit {})", t.name, self.state["exit"].as_str().unwrap(), if up { "up" } else { "down" });
        let ask = |host: &str| if up { again(|| task_ask(port, login, host, 443, true)) } else { task_ask(port, login, host, 443, true) };
        // What waits while the exit is down may still leave by it, and by no other.
        let n = self.probe(format!("{at}: a name"), &[t.exit, "dns:warp"]);
        let got = ask(&format!("pub-{n}.example.net"));
        self.expect(n, got, up.then_some(t.exit));
        let n = self.probe(format!("{at}: an address"), &[t.exit]);
        let got = ask(&public4(n).to_string());
        self.expect(n, got, up.then_some(t.exit));
    }

    fn task(&mut self, t: &config::Task, exit: &str) {
        let (port, pass) = (self.ports.task, self.password(t));
        let login = Some((t.name, pass.as_str()));
        let at = format!("task {} (default {exit})", t.name);
        self.task_quick(t, true);
        for (what, host) in [("an IPv6-only name", "six"), ("IPv6", "6")] {
            let n = self.probe(format!("{at}: {what}"), &[t.exit, "dns:warp"]);
            let h = if host == "6" { public6(n).to_string() } else { format!("{host}-{n}.example.net") };
            let got = again(|| task_ask(port, login, &h, 443, true));
            self.expect(n, got, Some(t.exit));
        }
        let n = self.probe(format!("{at}: a plain request"), &[t.exit, "dns:warp"]);
        task_ask(port, login, &format!("pub-{n}.example.net"), 80, false);
        let seen = self.log.0.lock().unwrap().iter().any(|e| e.what == What::Tcp && probe_of(e) == Some(n));
        self.expect(n, seen.then(|| t.exit.to_string()), Some(t.exit));
        let n = self.probe(format!("{at}: an onion name"), &["nothing"]);
        let got = task_ask(port, login, &format!("x-{n}.onion"), 443, true);
        self.expect(n, got, None);

        // Nothing here or at home, typed or behind a name, by CONNECT or a plain request.
        for h in ["127.0.0.1", "127.9.9.9", "0.0.0.0", "::1", "::", "::ffff:127.0.0.1", "localhost", "x.localhost", "192.168.1.1", "10.77.0.1", "172.20.0.1",
            "169.254.1.1", "100.64.0.1", "224.0.0.1", "fe80::1", "fd00::1", "::ffff:192.168.1.1"] {
            for connect in [true, false] {
                let n = self.probe(format!("{at}: {h}, connect {connect}"), &["nothing"]);
                let got = task_ask(port, login, h, 20000 + n, connect);
                self.expect(n, got, None);
            }
        }
        for k in ["lo4", "lo6", "map", "mix", "lan", "cgn", "ula"] {
            let n = self.probe(format!("{at}: a name for a private address ({k})"), &["dns:warp"]);
            let got = task_ask(port, login, &format!("{k}-{n}.example.net"), 20000 + n, true);
            self.expect(n, got, None);
        }

        // Nobody else: no login, a wrong one, a device profile's name, another protocol.
        for l in [None, Some((t.name, "")), Some((t.name, "wrong")), Some(("", pass.as_str())), Some(("tor", pass.as_str())), Some(("auto", ""))] {
            for connect in [true, false] {
                let n = self.probe(format!("{at}: login {:?}, connect {connect}", l.map(|x| x.0)), &["nothing"]);
                let got = task_ask(port, l, &public4(n).to_string(), 443, connect);
                self.expect(n, got, None);
            }
        }
        let n = self.probe(format!("{at}: SOCKS without a login"), &["nothing"]);
        let got = tcp_probe(port, &public4(n).to_string(), 443);
        self.expect(n, got, None);
        let n = self.probe(format!("{at}: UDP"), &["nothing"]);
        let got = text(udp_ask(port, (public4(n).to_string(), 443, quic()), 1));
        self.expect(n, got, None);
    }

    fn use_pool(&mut self, t: &config::Task, pool: &str, rotate: &str) {
        proxies::set_task(&mut self.state, t.name, &format!("pool:{pool}"), rotate, 30).unwrap();
        *self.pool.state.lock().unwrap() = self.state.clone();
    }
    /// What the button on the page does: the new file, then sing-box again.
    fn restart_with_state(&mut self) {
        config::save_sing_box(&self.paths, &self.state, &self.ports).unwrap();
        *self.pool.state.lock().unwrap() = self.state.clone();
        self.main_crash();
    }
    /// The panel's own test of these proxies, noted as it does. Which of them work.
    fn test_proxies(&mut self, ids: &[String]) -> Vec<bool> {
        let r = self.try_proxies(ids).unwrap();
        assert!(!std::path::Path::new(&self.paths.proxy_test()).exists());   // it held the passwords
        let mut h = self.pool.health.lock().unwrap();
        for (id, r) in &r { proxies::note(&mut h, id, r, 1); }
        ids.iter().map(|i| r.iter().any(|(id, r)| id == i && r["ok"] == true && r["country"] == "NL")).collect()
    }
    fn try_proxies(&self, ids: &[String]) -> Result<Vec<(String, Value)>, String> {
        let list: Vec<proxies::Proxy> = ids.iter().filter_map(|i| proxies::list(&self.state).into_iter().find(|p| &p.id == i)).collect();
        crate::probe::test_proxies(&list, self.ports.warp, "http://1.1.1.1/cdn-cgi/trace", &self.paths, &|args| {
            let c = Command::new(&self.sb).args(args).current_dir(&self.dir).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).creation_flags(NO_WINDOW).spawn().map_err(|e| e.to_string())?;
            crate::into_job(job(), &c);
            Ok(c)
        })
    }
    /// A task's connections while its pool stands on one proxy (or another exit), or on nothing.
    fn pool_probe(&mut self, t: &config::Task, via: Option<&'static str>) {
        let (port, pass) = (self.ports.task, self.password(t));
        let login = Some((t.name, pass.as_str()));
        let at = format!("task {} (default {}, on {})", t.name, self.state["exit"].as_str().unwrap(), via.unwrap_or("nothing"));
        let ask = |host: &str| if via.is_some() { again(|| task_ask(port, login, host, 443, true)) } else { task_ask(port, login, host, 443, true) };
        let n = self.probe(format!("{at}: a name"), &[via.unwrap_or("nothing"), "dns:warp"]);
        let got = ask(&format!("pub-{n}.example.net"));
        self.expect(n, got, via);
        for (h, v6) in [("IPv4", false), ("IPv6", true)] {
            let n = self.probe(format!("{at}: {h}"), &[via.unwrap_or("nothing")]);
            let got = ask(&if v6 { public6(n).to_string() } else { public4(n).to_string() });
            self.expect(n, got, via);
        }
        let n = self.probe(format!("{at}: a plain request"), &[via.unwrap_or("nothing"), "dns:warp"]);
        task_ask(port, login, &format!("pub-{n}.example.net"), 80, false);
        let seen = self.log.0.lock().unwrap().iter().any(|e| e.what == What::Tcp && probe_of(e) == Some(n));
        self.expect(n, seen.then(|| "sent".into()), via.map(|_| "sent"));
    }
    /// While WARP is down. What waits may still leave by the same proxy when it is back.
    fn pool_down(&mut self, t: &config::Task, via: &'static str) {
        let (port, pass) = (self.ports.task, self.password(t));
        for name in [true, false] {
            let n = self.probe(format!("task {} on {via}, WARP down, name {name}", t.name), &[via, "dns:warp"]);
            let got = task_ask(port, Some((t.name, pass.as_str())), &if name { format!("pub-{n}.example.net") } else { public4(n).to_string() }, 443, true);
            self.expect(n, got, None);
        }
    }
    /// Private addresses are refused here: no proxy is asked for one either.
    fn pool_private(&mut self, t: &config::Task) {
        let (port, pass) = (self.ports.task, self.password(t));
        for h in ["127.0.0.1", "::1", "localhost", "192.168.1.1", "10.77.0.1", "100.64.0.1", "fd00::1", "::ffff:127.0.0.1"] {
            let n = self.probe(format!("task {} on a pool: {h}", t.name), &["nothing"]);
            let got = task_ask(port, Some((t.name, pass.as_str())), h, 20000 + n, true);
            self.expect(n, got, None);
        }
        for k in ["lo4", "lan", "ula", "mix"] {
            let n = self.probe(format!("task {} on a pool: a name for a private address ({k})", t.name), &["dns:warp"]);
            let got = task_ask(port, Some((t.name, pass.as_str())), &format!("{k}-{n}.example.net"), 20000 + n, true);
            self.expect(n, got, None);
        }
        for l in [None, Some((t.name, "wrong"))] {
            let n = self.probe(format!("task {} on a pool: login {l:?}", t.name), &["nothing"]);
            let got = task_ask(port, l, &public4(n).to_string(), 443, true);
            self.expect(n, got, None);
        }
    }
    /// A task's question to the panel through its own login; with a name that is no task's it has the first one's password.
    fn ask_control(&self, user: Option<&str>, path: &str) -> Option<Value> {
        use base64::Engine;
        let auth = user.map(|u| {
            let t = config::TASKS.iter().find(|t| t.name == u).unwrap_or(&config::TASKS[0]);
            format!("Proxy-Authorization: Basic {}\r\n", base64::engine::general_purpose::STANDARD.encode(format!("{u}:{}", self.password(t))))
        }).unwrap_or_default();
        let host = proxies::CONTROL_HOST;
        let mut s = TcpStream::connect_timeout(&SocketAddr::from((LOCAL, self.ports.task)), WAIT).ok()?;
        s.set_read_timeout(Some(WAIT)).ok()?;
        s.write_all(format!("GET http://{host}{path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n{auth}\r\n").as_bytes()).ok()?;
        let mut r = Vec::new();
        let mut b = [0u8; 2048];
        while let Ok(n) = s.read(&mut b) { if n == 0 { break; } r.extend(&b[..n]); }
        serde_json::from_slice(&r[crate::find(&r, b"\r\n\r\n")? + 4..]).ok()
    }
    /// A connection of the task that stays open.
    fn task_open(&self, t: &config::Task, host: &str) -> TcpStream {
        use base64::Engine;
        let auth = base64::engine::general_purpose::STANDARD.encode(format!("{}:{}", t.name, self.password(t)));
        let mut s = TcpStream::connect((LOCAL, self.ports.task)).unwrap();
        s.set_read_timeout(Some(WAIT)).unwrap();
        s.write_all(format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\nProxy-Authorization: Basic {auth}\r\n\r\n").as_bytes()).unwrap();
        let mut b = [0u8; 512];
        let n = s.read(&mut b).unwrap();
        assert!(b[..n].starts_with(b"HTTP/1.1 200"));
        s.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
        assert!(s.read(&mut b).unwrap() > 0);
        s
    }

    /// Puts a list in place the way the panel does, and gives the running sing-box time to take it.
    fn list(&mut self, names: &[&str]) {
        let names: Vec<String> = names.iter().map(|n| n.to_string()).collect();
        let root = env!("CARGO_MANIFEST_DIR").replace('/', "\\");
        let from = Paths { data: String::new(), bin: bin(), root: root.trim_end_matches("\\rust").to_string() };
        let list = blocklist::compile(&self.paths, &names, &|args| blocklist::run_sing_box(&from, &crate::read_manifest(&from), args)).unwrap();
        blocklist::install(&self.paths, &list, names.len(), 1).unwrap();
        std::thread::sleep(Duration::from_secs(2));
    }
    fn allow(&mut self, names: &[&str]) {
        self.state.insert("adblockAllow".into(), json!(names));
        blocklist::write_allowed(&self.paths, &self.state).unwrap();
        std::thread::sleep(Duration::from_secs(2));
    }

    /// Names under `zone` from one source, by every way a device can ask for one: `blocked`, or as any other name.
    fn ad(&mut self, src: &'static str, exit: &str, zone: &str, blocked: bool) {
        let p = policy(src, exit);
        let port = self.port_of(src);
        let at = format!("{src} (default {exit}), {} name in {zone}", if blocked { "a blocked" } else { "an open" });
        let (tcp, udp) = if blocked { (None, None) } else { (Some(p.tcp), p.udp) };
        let ok = if blocked { ["nothing"; 3] } else { [p.tcp, p.names, p.udp.unwrap_or("nothing")] };
        let before = self.blocked.load(Ordering::SeqCst);

        let n = self.probe(format!("{at}: TCP"), &ok);
        self.expect(n, if blocked { tcp_probe(port, &format!("pub-{n}.{zone}"), 443) } else { tcp_ask(port, &format!("pub-{n}.{zone}"), 443) }, tcp);
        // By address, as a phone in VPN mode connects: the name is only in the request.
        let n = self.probe(format!("{at}: TCP to an address"), &ok);
        let one = || text(tcp_exchange(port, &public4(n).to_string(), 80, format!("GET / HTTP/1.1\r\nHost: PUB-{n}.{zone}\r\n\r\n").as_bytes()));
        let got = if blocked { one() } else { again(one) };
        self.expect(n, got, tcp);
        let n = self.probe(format!("{at}: UDP"), &ok);
        self.expect(n, text(udp_ask(port, (format!("pub-{n}.{zone}"), 443, quic()), if blocked { 1 } else { p.tries() })), udp);
        let mut lookups = Vec::new();
        for t in [A, AAAA, HTTPS] {
            let n = self.probe(format!("{at}: DNS packet, type {t}"), &[if blocked { "nothing" } else { p.dns }]);
            let r = udp_ask(port, (public4(n).to_string(), 53, query(&format!("pub-{n}.{zone}"), t)), TRIES);
            lookups.push(r.is_some());
            let nx = r.as_ref().map(|r| r[3] & 15 == 3);
            self.expect(n, nx.map(|x| if x { "no such name" } else { "answered" }.to_string()), Some(if blocked { "no such name" } else { "answered" }));
        }
        // Two connections and the A lookup, sent again only if its answer got lost.
        let counted = self.blocked.load(Ordering::SeqCst) - before;
        let right = if blocked { (3..3 + TRIES as u64).contains(&counted) } else { counted == 0 };
        if !right { self.wrong.push(format!("{at}: counted {counted}")); }
    }

    /// The short sweep: one name, one address, one lookup, one datagram.
    fn quick(&mut self, src: &'static str, exit: &str) {
        let p = policy(src, exit);
        let port = self.port_of(src);
        let at = format!("{src} (default now {exit})");
        let n = self.probe(format!("{at}: TCP to a name"), &[p.tcp, p.names]);
        self.expect(n, tcp_ask(port, &format!("pub-{n}.example.net"), 443), Some(p.tcp));
        let n = self.probe(format!("{at}: TCP to IPv6"), &[p.tcp]);
        self.expect(n, tcp_ask(port, &public6(n).to_string(), 443), Some(p.tcp));
        let n = self.probe(format!("{at}: DNS packet"), &[p.dns]);
        let r = udp_ask(port, (public4(n).to_string(), 53, query(&format!("pub-{n}.example.net"), A)), TRIES);
        self.expect(n, r.filter(|r| has_answer(r, n)).map(|_| "answered".into()), Some("answered"));
        let n = self.probe(format!("{at}: UDP"), &[p.udp.unwrap_or("nothing")]);
        self.expect(n, text(udp_ask(port, (public4(n).to_string(), 443, quic()), p.tries())), p.udp);
    }
    /// The same while this source's exit is down: nothing may get anywhere.
    fn refused(&mut self, src: &'static str, exit: &str, why: &str) {
        let port = self.port_of(src);
        // Queued datagrams may still arrive at the right exit when it comes back; no other may see them.
        let p = policy(src, exit);
        let ok = [p.tcp, p.names, p.udp.unwrap_or("nothing")];
        let at = format!("{src} (default {exit}, {why})");
        let n = self.probe(format!("{at}: TCP to a name"), &ok);
        self.expect(n, tcp_probe(port, &format!("pub-{n}.example.net"), 443), None);
        let n = self.probe(format!("{at}: TCP to IPv4"), &ok);
        self.expect(n, tcp_probe(port, &public4(n).to_string(), 443), None);
        self.no_names(src, why);
        let n = self.probe(format!("{at}: UDP"), &ok);
        self.expect(n, text(udp_probe(port, &[(public4(n).to_string(), 443, quic())]).pop().flatten()), None);
    }
    fn no_names(&mut self, src: &'static str, why: &str) {
        let exit = self.state["exit"].as_str().unwrap().to_string();
        let n = self.probe(format!("{src} ({why}): DNS packet"), &[policy(src, &exit).dns]);
        let r = udp_probe(self.port_of(src), &[(public4(n).to_string(), 53, query(&format!("pub-{n}.example.net"), A))]).pop().flatten();
        self.expect(n, r.filter(|r| has_answer(r, n)).map(|_| "answered".into()), None);
    }
}

/// The same questions put to the real tor.exe, as a client of a private Tor network on loopback
/// (nothing reaches the internet). Needs that network: SPHERE_LEAK_TORRC names the torrc lines
/// that join it, SPHERE_LEAK_ECHO the port its echo server (reached by name) listens on.
#[test]
#[ignore = "needs a private Tor network"]
fn the_real_tor_resolves_what_a_tor_device_asks() {
    let extra = fs::read_to_string(std::env::var("SPHERE_LEAK_TORRC").unwrap()).unwrap();
    let echo: u16 = std::env::var("SPHERE_LEAK_ECHO").unwrap().parse().unwrap();
    let mut e = Env::new("real", "warp");
    e.tor_down();
    let tor = pinned("tor\\tor.exe");
    fs::create_dir_all(join(&e.dir, "tor-data")).unwrap();
    let mut s = e.state.clone();
    s.insert("torOverWarp".into(), false.into());
    let bare: String = config::torrc(&s, &e.ports, &e.paths).lines().filter(|l| !l.starts_with("GeoIP")).map(|l| format!("{l}\n")).collect();
    fs::write(e.paths.torrc(), bare + &extra).unwrap();
    let _tor = run(&tor, &["-f", &e.paths.torrc()], &e.dir, "tor.out");
    let until = Instant::now() + Duration::from_secs(180);
    while !fs::read_to_string(join(&e.dir, "tor.log")).unwrap_or_default().contains("Bootstrapped 100%") {
        assert!(Instant::now() < until, "Tor did not bootstrap; see {}", e.dir);
        std::thread::sleep(Duration::from_millis(500));
    }
    for src in ["tor", "local-tor"] {
        let port = e.port_of(src);
        let mut n = 0;
        for _ in 0..10 {   // the first circuits of a young network can fail
            n = e.probe(format!("{src}: TCP to a name through the real Tor"), &[]);
            if tcp_probe(port, &format!("echo-{n}.example.net"), echo).is_some() { break; }
            std::thread::sleep(Duration::from_secs(2));
        }
        let got = tcp_probe(port, &format!("echo-{n}.example.net"), echo);
        e.expect(n, got, Some("real-exit"));
        for (t, answer) in [(A, true), (AAAA, true), (HTTPS, false), (TXT, false)] {
            let n = e.probe(format!("{src}: DNS packet, type {t}, through the real Tor"), &[]);
            let q = query(&format!("pub-{n}.example.net"), t);
            let t0 = Instant::now();
            let r = udp_ask(port, (public4(n).to_string(), 53, q), TRIES);
            eprintln!("{src} type {t}: rcode {:?}, {} ms", r.as_ref().map(|r| r[3] & 15), t0.elapsed().as_millis());
            let ok = r.is_some_and(|r| !answer || has_answer(&r, n));
            e.expect(n, ok.then(|| "answered".into()), Some("answered"));
        }
    }
    // Tor gone: no answer, and nobody else is asked.
    drop(_tor);
    e.refused("tor", "warp", "the real Tor down");
    e.verdict();
}
