// Tor settings the page can change: exit countries and bridges. They are written to torrc for
// the next start and applied to the running Tor through its control port (SETCONF), so a change
// never restarts Tor or sing-box.
//
// Bridges: only transports that can go through Tor's upstream proxy (Tor still reaches the
// bridge through WARP): obfs4, webtunnel and meek_lite, all run by the pinned lyrebird.exe, and
// plain bridges (an address and a fingerprint). snowflake can't use an upstream proxy.
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use serde_json::{json, Map, Value};

use crate::config::{join, Paths};

pub const TRANSPORTS: [&str; 3] = ["obfs4", "webtunnel", "meek_lite"];
const MAX_COUNTRIES: usize = 10;
const MAX_BRIDGES: usize = 10;

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Settings {
    pub countries: Vec<String>,
    pub bridges: Vec<String>,
}

pub fn from_state(s: &Map<String, Value>) -> Settings {
    let t = s.get("tor");
    let strings = |k: &str| -> Vec<String> { t.and_then(|t| t.get(k)).and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect()).unwrap_or_default() };
    // Re-checked on every read: a hand edit to state.json can't put a bad line in torrc.
    validate(&strings("countries"), &strings("bridges")).unwrap_or_default()
}

pub fn to_state(s: &mut Map<String, Value>, t: &Settings) {
    if t == &Settings::default() { s.remove("tor"); } else {
        s.insert("tor".into(), json!({ "countries": t.countries, "bridges": t.bridges }));
    }
}

pub fn validate(countries: &[String], bridges: &[String]) -> Result<Settings, &'static str> {
    let mut c: Vec<String> = Vec::new();
    for x in countries {
        let x = x.trim().to_ascii_lowercase();
        if x.is_empty() { continue; }
        if x.len() != 2 || !x.bytes().all(|b| b.is_ascii_lowercase()) { return Err("Countries are two-letter codes, like us or de"); }
        if !c.contains(&x) { c.push(x); }
    }
    if c.len() > MAX_COUNTRIES { return Err("At most 10 countries"); }
    let mut b: Vec<String> = Vec::new();
    for line in bridges {
        let line = line.trim();
        let line = line.strip_prefix("Bridge ").unwrap_or(line).trim();
        if line.is_empty() { continue; }
        if line.len() > 600 || !line.bytes().all(|x| (0x20..0x7f).contains(&x) && x != b'"' && x != b'\\') {
            return Err("A bridge line has characters Tor does not take");
        }
        let first = line.split(' ').next().unwrap_or("");
        let plain = first.contains(':') && first.bytes().all(|x| x.is_ascii_hexdigit() || b".:[]".contains(&x));
        if !plain && !TRANSPORTS.contains(&first) {
            return Err("Bridges must be obfs4, webtunnel, meek_lite or plain ones (snowflake can't go through WARP)");
        }
        if !b.iter().any(|x| x == line) { b.push(line.to_string()); }
    }
    if b.len() > MAX_BRIDGES { return Err("At most 10 bridges"); }
    Ok(Settings { countries: c, bridges: b })
}

pub fn lyrebird(paths: &Paths) -> String {
    format!("{}\\tor\\pluggable_transports\\lyrebird.exe", paths.bin)
}

fn exit_nodes(t: &Settings) -> String {
    t.countries.iter().map(|c| format!("{{{c}}}")).collect::<Vec<_>>().join(",")
}

/// The torrc lines for these settings (none when nothing is set, so torrc stays as it was).
pub fn torrc_lines(t: &Settings, paths: &Paths) -> Vec<String> {
    let mut l = Vec::new();
    if !t.countries.is_empty() {
        l.push(format!("ExitNodes {}", exit_nodes(t)));
        l.push("StrictNodes 1".into());
    }
    if !t.bridges.is_empty() {
        l.push("UseBridges 1".into());
        l.push(format!("ClientTransportPlugin {} exec {}", TRANSPORTS.join(","), lyrebird(paths)));
        for b in &t.bridges { l.push(format!("Bridge {b}")); }
    }
    l
}

// A control-port QuotedString.
fn quoted(v: &str) -> String {
    format!("\"{}\"", v.replace('\\', "\\\\").replace('"', "\\\""))
}

/// The control-port commands that make a running Tor match these settings.
pub fn control_commands(t: &Settings, paths: &Paths) -> Vec<String> {
    let mut c = Vec::new();
    if t.countries.is_empty() { c.push("RESETCONF ExitNodes StrictNodes".to_string()); }
    else { c.push(format!("SETCONF ExitNodes={} StrictNodes=1", quoted(&exit_nodes(t)))); }
    if t.bridges.is_empty() { c.push("RESETCONF UseBridges Bridge ClientTransportPlugin".to_string()); }
    else {
        let mut s = format!("SETCONF UseBridges=1 ClientTransportPlugin={}", quoted(&format!("{} exec {}", TRANSPORTS.join(","), lyrebird(paths))));
        for b in &t.bridges { s.push_str(&format!(" Bridge={}", quoted(b))); }
        c.push(s);
    }
    // New circuits, so the change shows at once.
    c.push("SIGNAL NEWNYM".into());
    c
}

/// Sends commands to Tor's control port (cookie auth) and waits for a 250 answer to each.
pub fn control(paths: &Paths, port: u16, cmds: &[String]) -> Result<(), String> {
    let cookie = std::fs::read(join(&join(&paths.data, "tor-data"), "control_auth_cookie")).map_err(|e| e.to_string())?;
    let mut s = TcpStream::connect_timeout(&SocketAddr::from(([127, 0, 0, 1], port)), Duration::from_secs(5)).map_err(|e| e.to_string())?;
    let timed = |e: std::io::Error| match e.kind() {
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => "Tor control port timed out".to_string(),
        _ => e.to_string(),
    };
    let _ = s.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = s.set_write_timeout(Some(Duration::from_secs(5)));
    let mut text = format!("AUTHENTICATE {}\r\n", crate::util::hex(&cookie));
    for c in cmds { text.push_str(c); text.push_str("\r\n"); }
    s.write_all(text.as_bytes()).map_err(timed)?;
    let want = cmds.len() + 1;
    let mut out = String::new();
    let mut chunk = [0u8; 1024];
    loop {
        let n = s.read(&mut chunk).map_err(timed)?;
        if n == 0 { return Err("Tor control port closed the connection".into()); }
        out.push_str(&String::from_utf8_lossy(&chunk[..n]));
        if let Some(e) = refusal(&out) { return Err(e); }
        if out.lines().filter(|l| l.starts_with("250 ")).count() >= want { return Ok(()); }
        if out.len() > 65_536 { return Err("Tor control port answered too much".into()); }
    }
}

// A 4xx or 5xx reply line ("552 Unrecognized option" and the like).
fn refusal(out: &str) -> Option<String> {
    out.lines().find(|l| {
        let b = l.as_bytes();
        b.len() >= 4 && (b[0] == b'5' || b[0] == b'4') && b[1].is_ascii_digit() && b[2].is_ascii_digit() && b[3] == b' '
    }).map(|l| l.trim().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn paths() -> Paths { Paths { data: "D".into(), bin: "C:\\b".into(), root: "R".into() } }
    fn v(x: &[&str]) -> Vec<String> { x.iter().map(|s| s.to_string()).collect() }

    #[test]
    fn countries_and_bridges_are_checked() {
        let t = validate(&v(&["US", " de", "us", ""]), &v(&["Bridge obfs4 1.2.3.4:443 ABCD cert=x iat-mode=0", "1.2.3.4:9001 FFFF"])).unwrap();
        assert_eq!(t.countries, v(&["us", "de"]));
        assert_eq!(t.bridges, v(&["obfs4 1.2.3.4:443 ABCD cert=x iat-mode=0", "1.2.3.4:9001 FFFF"]));
        assert!(validate(&v(&["usa"]), &[]).is_err());
        assert!(validate(&v(&["u1"]), &[]).is_err());
        assert!(validate(&[], &v(&["snowflake 192.0.2.3:80 FFFF"])).is_err());
        assert!(validate(&[], &v(&["obfs4 x\" SETCONF y"])).is_err());
        assert!(validate(&[], &v(&["obfs4 a\nb"])).is_err());
    }

    #[test]
    fn nothing_set_leaves_torrc_and_state_as_they_were() {
        let t = Settings::default();
        assert!(torrc_lines(&t, &paths()).is_empty());
        let mut s = Map::new();
        to_state(&mut s, &t);
        assert!(s.get("tor").is_none());
        assert_eq!(control_commands(&t, &paths())[0], "RESETCONF ExitNodes StrictNodes");
    }

    #[test]
    fn settings_become_torrc_lines_and_quoted_setconf() {
        let t = validate(&v(&["us", "nl"]), &v(&["obfs4 1.2.3.4:443 AB cert=c iat-mode=0"])).unwrap();
        let l = torrc_lines(&t, &paths());
        assert_eq!(l[0], "ExitNodes {us},{nl}");
        assert_eq!(l[1], "StrictNodes 1");
        assert_eq!(l[2], "UseBridges 1");
        assert_eq!(l[3], "ClientTransportPlugin obfs4,webtunnel,meek_lite exec C:\\b\\tor\\pluggable_transports\\lyrebird.exe");
        assert_eq!(l[4], "Bridge obfs4 1.2.3.4:443 AB cert=c iat-mode=0");
        let c = control_commands(&t, &paths());
        assert_eq!(c[0], "SETCONF ExitNodes=\"{us},{nl}\" StrictNodes=1");
        assert!(c[1].contains("exec C:\\\\b\\\\tor"));
        assert!(c[1].ends_with(" Bridge=\"obfs4 1.2.3.4:443 AB cert=c iat-mode=0\""));
        let mut s = Map::new();
        to_state(&mut s, &t);
        assert_eq!(from_state(&s), t);
    }

    #[test]
    fn a_refusal_is_found_in_the_reply() {
        assert_eq!(refusal("250 OK\r\n552 Unrecognized option\r\n").as_deref(), Some("552 Unrecognized option"));
        assert!(refusal("250 OK\r\n250 OK\r\n").is_none());
    }
}
