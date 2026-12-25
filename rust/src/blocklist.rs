// Ad and tracker blocking, for the devices that have it switched on.
//
// sing-box refuses the names on a list (see the "ads" rule-sets in config.rs), so it works on a phone
// without an extra app. The list is HaGeZi's Multi LIGHT, the variant made to break nothing. It is
// fetched through WARP once a day, checked, and compiled by the pinned sing-box into its compact binary
// form: loading the same names as JSON costs about 50 MB more. sing-box watches both files and takes a
// new one while it runs, so neither a refresh nor a new exception restarts anything.
//
// Files in the data folder:
//   ads.srs          the compiled list
//   ads-allow.json   the exceptions, written from state.json ("adblockAllow")
//   blocklist.json   ads.srs's hash, entries, when it was fetched, and how much was refused
//
// A sing-box that finds a broken rule-set does not start at all, which would take the VPN down with it.
// So ensure() runs before every start: a list that is missing or not the one written here is replaced by
// an empty one until the next download.
//
// What was refused is only counted, never listed: refused lookups and connections are sent to the two
// little servers in Counter, which look at no name and keep none.
use std::fs;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, Shutdown, TcpListener, TcpStream, UdpSocket};
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Map, Value};

use crate::config::{join, Paths};
use crate::sphere_kit::write_atomic;
use crate::util::spawn_thread;

const URL: &str = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/light-onlydomains.txt";
/// The list has about 104,000 names. Far fewer means a cut or wrong file, far more would cost memory.
const MIN_ENTRIES: usize = 30_000;
const MAX_ENTRIES: usize = 300_000;
/// Refused connections being ended at one time; more than that are simply closed.
const MAX_TAKEN: u64 = 64;
const MAX_BYTES: u64 = 12 << 20;
pub const MAX_ALLOWED: usize = 200;
pub const EVERY_MS: u64 = 86_400_000;
/// Never blocked, whatever the list says.
const ALWAYS: &str = "spherein.space";
/// An empty rule-set is not allowed, so "no list" is this compiled one with a single name that cannot exist
/// (blocklist-not-loaded.invalid).
const EMPTY: &[u8] = include_bytes!("ads-empty.srs");

pub fn list_file(paths: &Paths) -> String { join(&paths.data, "ads.srs") }
pub fn allow_file(paths: &Paths) -> String { join(&paths.data, "ads-allow.json") }
fn meta_file(paths: &Paths) -> String { join(&paths.data, "blocklist.json") }

fn sha(b: &[u8]) -> String { crate::util::hex(ring::digest::digest(&ring::digest::SHA256, b).as_ref()) }

pub fn read_meta(paths: &Paths) -> Map<String, Value> {
    fs::read(meta_file(paths)).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok()).and_then(|v| v.as_object().cloned()).unwrap_or_default()
}
pub fn write_meta(paths: &Paths, m: &Map<String, Value>) -> std::io::Result<()> {
    write_atomic(Path::new(&meta_file(paths)), Value::Object(m.clone()).to_string().as_bytes())
}

// ------------------------------------------------------------- names ----
/// A host name in lower case, or None: letters, digits, hyphens and underscores, at least two labels.
/// Two labels, so no line can block (and no exception can open) a whole top-level domain.
pub fn clean_domain(raw: &str) -> Option<String> {
    let d = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    let ok = d.len() <= 253 && d.contains('.') && d.parse::<Ipv4Addr>().is_err()
        && d.split('.').all(|l| !l.is_empty() && l.len() <= 63 && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'));
    ok.then_some(d)
}

/// What the owner typed as exceptions: names or pasted addresses, as clean names without doubles.
pub fn clean_allowed(raw: &[String]) -> Result<Vec<String>, &'static str> {
    let mut out: Vec<String> = Vec::new();
    for r in raw {
        let r = r.trim();
        if r.is_empty() { continue; }
        let host = r.split_once("://").map(|(_, x)| x).unwrap_or(r);
        let host = host.split(['/', '?', '#']).next().unwrap_or("");
        let host = host.split(':').next().unwrap_or("").trim_start_matches("*.");
        let d = clean_domain(host).ok_or("An exception must be a site name, such as example.com")?;
        if !out.contains(&d) { out.push(d); }
    }
    if out.len() > MAX_ALLOWED { return Err("Too many exceptions"); }
    Ok(out)
}

pub fn allowed(s: &Map<String, Value>) -> Vec<String> {
    s.get("adblockAllow").and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_str).filter_map(clean_domain).collect()).unwrap_or_default()
}

/// Writes the exceptions; a running sing-box takes them at once. A domain_suffix without a leading dot is the
/// name itself and everything under it, and not other names that end the same way.
pub fn write_allowed(paths: &Paths, s: &Map<String, Value>) -> std::io::Result<()> {
    let mut l = vec![ALWAYS.to_string()];
    l.extend(allowed(s));
    write_atomic(Path::new(&allow_file(paths)), json!({ "version": 2, "rules": [{ "domain_suffix": l }] }).to_string().as_bytes())
}

/// The names in a downloaded list, or why it is not to be trusted.
fn parse(text: &str) -> Result<Vec<String>, String> {
    let promised = text.lines().take(40).find_map(|l| l.strip_prefix("# Number of entries:")).and_then(|n| n.trim().parse::<usize>().ok());
    let mut names = Vec::new();
    let mut bad = 0;
    for l in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
        match clean_domain(l) { Some(d) => names.push(d), None => bad += 1 }
    }
    if names.len() < MIN_ENTRIES || names.len() > MAX_ENTRIES { return Err(format!("{} names is not a plausible list", names.len())); }
    if bad * 100 > names.len() { return Err(format!("{bad} lines are not names")); }
    match promised {
        Some(n) if (names.len() + bad) * 100 >= n * 99 => Ok(names),
        Some(n) => Err(format!("cut short: {} of {n} names", names.len())),
        None => Err("it does not say how many names it has".into()),
    }
}

// -------------------------------------------------------------- files ----
/// Makes sure sing-box can load both files. True when a real list is in place.
pub fn ensure(paths: &Paths, s: &Map<String, Value>) -> std::io::Result<bool> {
    write_allowed(paths, s)?;
    let want = read_meta(paths).get("sha256").and_then(Value::as_str).unwrap_or("").to_string();
    let have = fs::read(list_file(paths)).ok();
    if have.is_some_and(|b| sha(&b) == want) { return Ok(true); }
    write_atomic(Path::new(&list_file(paths)), EMPTY)?;
    // Forgotten, so that the next download is due at once.
    let mut m = read_meta(paths);
    if m.remove("sha256").is_some() | m.remove("entries").is_some() { write_meta(paths, &m)?; }
    Ok(false)
}

/// Compiles names with the pinned sing-box (`run`), checks that it can read the result, and puts it in
/// place. On any error the list there was stays.
pub fn install(paths: &Paths, names: &[String], now_ms: u64, run: &dyn Fn(&[&str]) -> Result<String, String>) -> Result<(), String> {
    let (src, new) = (join(&paths.data, "ads.build.json"), join(&paths.data, "ads.build.srs"));
    let done = (|| {
        let first = names.first().ok_or("no names")?;
        fs::write(&src, json!({ "version": 2, "rules": [{ "domain_suffix": names }] }).to_string()).map_err(|e| e.to_string())?;
        run(&["rule-set", "compile", "--output", &new, &src])?;
        run(&["rule-set", "match", "-f", "binary", &new, first])?;   // fails on a file it cannot read
        let b = fs::read(&new).map_err(|e| e.to_string())?;
        // The list first: until blocklist.json names it too, ensure() would replace it, never trust it.
        write_atomic(Path::new(&list_file(paths)), &b).map_err(|e| e.to_string())?;
        let mut m = read_meta(paths);
        m.insert("sha256".into(), sha(&b).into());
        m.insert("entries".into(), names.len().into());
        m.insert("fetched".into(), now_ms.into());
        write_meta(paths, &m).map_err(|e| e.to_string())
    })();
    let _ = fs::remove_file(&src);
    let _ = fs::remove_file(&new);
    done
}

/// Fetches the list through the proxy on `port` (WARP: the home network does not see it) and checks it.
pub fn fetch(paths: &Paths, port: u16) -> Result<Vec<String>, String> {
    let file = join(&paths.data, "ads.download.txt");
    let via = format!("127.0.0.1:{port}");
    let r = crate::probe::curl(&["-f", "--proto", "=https", "--max-filesize", &MAX_BYTES.to_string(), "--socks5-hostname", &via, "-o", &file, URL], 180);
    let text = if r.ok { fs::read_to_string(&file).map_err(|e| e.to_string()) } else { Err(r.err) };
    let _ = fs::remove_file(&file);
    parse(&text?)
}

/// Runs the pinned sing-box for install(). The PC can be busy: compiling takes under a
/// second of CPU, but has taken half a minute.
pub fn run_sing_box(paths: &Paths, pinned: &[(String, String)], args: &[&str]) -> Result<String, String> {
    let exe = join(&paths.bin, "sing-box.exe");
    let guard = crate::verify_binary(paths, pinned, &exe)?;
    let mut cmd = Command::new(&exe);
    cmd.args(args);
    let r = crate::probe::run_cmd(cmd, Duration::from_secs(600));
    drop(guard);
    if r.ok { Ok(r.out) } else { Err(r.err) }
}

// ------------------------------------------------------------ counting ----
/// Where sing-box sends what it refuses: a DNS server that knows no name, and a SOCKS server that takes a
/// connection and closes it. Both on one loopback port that Windows picks at each start.
pub struct Counter {
    pub port: u16,
    pub blocked: Arc<AtomicU64>,
}

impl Counter {
    pub fn start(so_far: u64) -> std::io::Result<Counter> {
        let mut tries = 0;
        let (tcp, udp, port) = loop {
            let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
            let port = tcp.local_addr()?.port();
            match UdpSocket::bind((Ipv4Addr::LOCALHOST, port)) {
                Ok(udp) => break (tcp, udp, port),
                Err(e) if tries >= 20 => return Err(e),
                Err(_) => tries += 1,
            }
        };
        let blocked = Arc::new(AtomicU64::new(so_far));
        let (a, b) = (blocked.clone(), blocked.clone());
        let ok = spawn_thread("blocked-dns", 64 * 1024, move || {
            let mut q = [0u8; 2048];
            loop {
                let Ok((n, from)) = udp.recv_from(&mut q) else { continue };
                let Some((r, first)) = no_such_name(&q[..n]) else { continue };
                // A device asks for A, AAAA and HTTPS at once: one refusal, so one count.
                if first { a.fetch_add(1, Ordering::Relaxed); }
                let _ = udp.send_to(&r, from);
            }
        }) && spawn_thread("blocked-tcp", 64 * 1024, move || {
            let busy = Arc::new(AtomicU64::new(0));
            for c in tcp.incoming() {
                let Ok(c) = c else { continue };
                b.fetch_add(1, Ordering::Relaxed);
                if busy.load(Ordering::Relaxed) >= MAX_TAKEN { continue; }   // dropped: just as refused
                busy.fetch_add(1, Ordering::Relaxed);
                let done = busy.clone();
                if !spawn_thread("blocked", 64 * 1024, move || { let _ = take(c); done.fetch_sub(1, Ordering::Relaxed); }) { busy.fetch_sub(1, Ordering::Relaxed); }
            }
        });
        if ok { Ok(Counter { port, blocked }) } else { Err(std::io::Error::other("no thread")) }
    }
}

/// NXDOMAIN for a DNS question, and whether it asks for an A record.
fn no_such_name(q: &[u8]) -> Option<(Vec<u8>, bool)> {
    if q.len() < 12 || q[4..6] != [0, 1] { return None; }
    let mut i = 12;
    while *q.get(i)? != 0 {
        if q[i] > 63 { return None; }
        i += q[i] as usize + 1;
    }
    let end = i + 5;
    let kind = q.get(i + 1..end)?;
    let mut r = vec![q[0], q[1], 0x80 | (q[2] & 0x79), 0x83, 0, 1, 0, 0, 0, 0, 0, 0];
    r.extend_from_slice(&q[12..end]);
    Some((r, kind[..2] == [0, 1]))
}

/// Accepts one SOCKS5 connection and ends it. A refusal would be an error to sing-box, which writes errors
/// to its log with the name in them; a connection that closes is not.
fn take(mut c: TcpStream) -> std::io::Result<()> {
    c.set_read_timeout(Some(Duration::from_secs(2)))?;
    c.set_write_timeout(Some(Duration::from_secs(2)))?;
    let mut b = [0u8; 256];
    c.read_exact(&mut b[..2])?;
    let n = b[1] as usize;
    c.read_exact(&mut b[..n])?;
    c.write_all(&[5, 0])?;
    c.read_exact(&mut b[..4])?;
    let len = match b[3] { 1 => 4, 4 => 16, _ => { c.read_exact(&mut b[..1])?; b[0] as usize } };
    c.read_exact(&mut b[..len])?;
    c.read_exact(&mut b[..2])?;
    c.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])?;
    // What the device already sent is read first: closing over it would be a reset, an error too.
    c.shutdown(Shutdown::Write)?;
    c.set_read_timeout(Some(Duration::from_millis(300)))?;
    for _ in 0..64 { if c.read(&mut b)? == 0 { break; } }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(n: usize, promised: usize) -> String {
        format!("# Title: x\n# Number of entries: {promised}\n#\n{}", (0..n).map(|i| format!("ad{i}.example.com\n")).collect::<String>())
    }

    #[test]
    fn only_a_whole_plausible_list_is_taken() {
        assert_eq!(parse(&list(40_000, 40_000)).unwrap().len(), 40_000);
        assert!(parse(&list(35_000, 40_000)).unwrap_err().contains("cut short"));
        assert!(parse(&list(100, 100)).is_err());
        assert!(parse(&list(MAX_ENTRIES + 1, MAX_ENTRIES + 1)).is_err());
        assert!(parse("<html>sorry</html>").is_err());
        assert!(parse(&list(40_000, 40_000).replace("# Number", "# number")).is_err());
        assert!(parse(&(list(40_000, 40_000) + &"<b>\n".repeat(500))).is_err());
        // A line that would block a whole top-level domain is not a name.
        assert!(!parse(&(list(40_000, 40_000) + "com\n")).unwrap().contains(&"com".to_string()));
    }

    #[test]
    fn exceptions_are_site_names() {
        let ok = |l: &[&str]| clean_allowed(&l.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert_eq!(ok(&[" https://Shop.Example.com/cart?x=1 ", "*.cdn.net", "example.org:8443", "", "cdn.net."]).unwrap(), ["shop.example.com", "cdn.net", "example.org"]);
        for bad in ["com", "a b.com", "1.2.3.4", "x..com", "\"},{.com"] { assert!(ok(&[bad]).is_err(), "{bad}"); }
        assert!(clean_allowed(&(0..=MAX_ALLOWED).map(|i| format!("a{i}.com")).collect::<Vec<_>>()).is_err());
    }

    #[test]
    fn a_list_that_is_missing_or_changed_is_replaced_by_an_empty_one() {
        let d = std::env::temp_dir().join(format!("sphere-vpn-ads-{}", std::process::id()));
        fs::create_dir_all(&d).unwrap();
        let paths = Paths { data: d.to_string_lossy().into_owned(), bin: String::new(), root: String::new() };
        let s = Map::new();
        assert!(!ensure(&paths, &s).unwrap());
        assert_eq!(fs::read(list_file(&paths)).unwrap(), EMPTY);
        fs::write(list_file(&paths), b"a list").unwrap();
        write_meta(&paths, json!({ "sha256": sha(b"a list"), "entries": 5, "blocked": 7 }).as_object().unwrap()).unwrap();
        assert!(ensure(&paths, &s).unwrap());
        fs::write(list_file(&paths), b"a li").unwrap();
        assert!(!ensure(&paths, &s).unwrap());
        assert_eq!(fs::read(list_file(&paths)).unwrap(), EMPTY);
        assert_eq!(Value::Object(read_meta(&paths)), json!({ "blocked": 7 }));
        // A failed install leaves the list alone.
        assert!(install(&paths, &["a.com".into()], 1, &|_| Err("no".into())).is_err());
        assert_eq!(fs::read(list_file(&paths)).unwrap(), EMPTY);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn a_refused_lookup_says_there_is_no_such_name() {
        let mut q = vec![7, 9, 1, 0, 0, 1, 0, 0, 0, 0, 0, 1, 2, b'a', b'd', 3, b'c', b'o', b'm', 0, 0, 1, 0, 1];
        let end = q.len();
        q.extend([0, 0, 41, 2, 0, 0, 0, 0, 0, 0, 0]);   // an EDNS record, which is not repeated
        let (r, first) = no_such_name(&q).unwrap();
        assert!(first);
        assert_eq!((&r[..2], r[2] & 0x80, r[3] & 15, &r[4..12]), (&[7u8, 9][..], 0x80, 3, &[0u8, 1, 0, 0, 0, 0, 0, 0][..]));
        assert_eq!(r[12..], q[12..end]);
        q[21] = 28;
        assert!(!no_such_name(&q).unwrap().1);
        for n in 0..end { assert!(no_such_name(&q[..n]).is_none()); }
    }
}
